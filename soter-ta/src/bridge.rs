//! Private, inherited channels between the native SoterServer hook and its root
//! local identity broker. Package discovery and private keys remain outside the
//! Android app. There is no filesystem socket, remote relay, or SDK emulation.

use crate::{
    dispatch::{self, Outcome, Request},
    identities, remote,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

const MAX_FRAME: usize = 4 * 1024 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(2);
const CALL_TIMEOUT: Duration = Duration::from_secs(25);
const UNAVAILABLE: i32 = -20;
const NO_SESSION: i32 = -1000;
const SESSION_TTL: Duration = Duration::from_secs(120);
// Process-local diagnostic state only: never retain credentials or write a file.
static LAST_GATE: Mutex<&'static str> = Mutex::new("");

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    uids: Vec<u32>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Call {
    uid: u32,
    tx: u32,
    request: Request,
}

/// One broker exchange. The HAL path and the service-boundary path share the
/// channel but never share a frame shape, so a malformed frame cannot be
/// mistaken for the other path.
#[derive(Deserialize, Serialize)]
enum CallFrame {
    Hal(Call),
    Service { uid: u32, tx: u32, request: Vec<u8> },
}

#[derive(Deserialize, Serialize)]
enum ReplyFrame {
    Hal(Outcome),
    Service { reply: Option<Vec<u8>> },
}
struct Authorization {
    selection: Selection,
    fresh: bool,
}

/// Diagnostic metadata only. No free-form strings or request contents can cross
/// this logging channel, even if the injected host supplies a malformed event.
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub enum NativeReason {
    NoSdkScope,
    UnsupportedCaller,
    NotSelected,
    UnsupportedShape,
    UnsupportedTx,
    DecodeFailed,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub enum Observation {
    Sdk {
        uid: i32,
        wire_tx: u32,
        oneway: bool,
        eligible: bool,
        selected: bool,
    },
    Native {
        uid: Option<u32>,
        wire_tx: u32,
        contract: crate::hal::Contract,
        reason: NativeReason,
    },
    HalReply {
        uid: u32,
        wire_tx: u32,
        tx: u32,
        contract: crate::hal::Contract,
        code: i32,
        elapsed_ms: u64,
    },
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observations {
    events: [Option<Observation>; 32],
    dropped: u64,
}

#[derive(Default)]
struct Diagnostics {
    pending: Mutex<Observations>,
    dropped: AtomicU64,
}

impl Diagnostics {
    fn observe(&self, event: Observation) {
        if let Ok(mut pending) = self.pending.try_lock() {
            if let Some(slot) = pending.events.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(event);
                return;
            }
        }
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn take(&self) -> Observations {
        let mut events =
            std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        events.dropped = self.dropped.swap(0, Ordering::Relaxed);
        events
    }
}

impl Observations {
    fn publish(&self) {
        for event in self.events.iter().flatten() {
            match event {
                Observation::Sdk { uid, wire_tx, oneway, eligible, selected } => {
                    log::info!(target: "omk_soter_local", "event=soter path=native_local stage=sdk uid={uid} wire_tx={wire_tx} oneway={oneway} eligible={eligible} selected={selected}");
                }
                Observation::Native { uid, wire_tx, contract, reason } => {
                    let route = if matches!(reason, NativeReason::DecodeFailed) {
                        "error"
                    } else {
                        "native"
                    };
                    log::info!(target: "omk_soter_local", "event=soter path=native_local stage=route uid={uid:?} hal={contract:?} wire_tx={wire_tx} route={route} reason={reason:?}");
                }
                Observation::HalReply { uid, wire_tx, tx, contract, code, elapsed_ms } => {
                    log::info!(target: "omk_soter_local", "event=soter path=native_local stage=hal_reply uid={uid} hal={contract:?} wire_tx={wire_tx} tx={tx} result={code} elapsed_ms={elapsed_ms}");
                }
            }
        }
        if self.dropped != 0 {
            log::info!(target: "omk_soter_local", "event=soter path=native_local stage=observe dropped={}", self.dropped);
        }
    }
}

pub struct Client {
    authorization: Arc<Mutex<Authorization>>,
    calls: Mutex<Option<UnixStream>>,
    diagnostics: Arc<Diagnostics>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn read_frame<T: serde::de::DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size > MAX_FRAME {
        return Err(invalid("SOTER frame exceeds limit"));
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|_| invalid("invalid SOTER frame"))
}
fn write_frame<T: Serialize>(stream: &mut impl Write, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.len() > MAX_FRAME {
        return Err(invalid("SOTER frame exceeds limit"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)
}
fn timeout(stream: &UnixStream, duration: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(duration))?;
    stream.set_write_timeout(Some(duration))
}

impl Client {
    pub fn new(mut auth: UnixStream, calls: UnixStream) -> io::Result<Self> {
        timeout(&auth, AUTH_TIMEOUT)?;
        timeout(&calls, CALL_TIMEOUT)?;
        let selection = query_selection(&mut auth, None).inspect_err(|error| {
            log::warn!(target: "omk_soter_local",
                "event=soter path=native_local stage=authorization state=unavailable reason={:?} action=initialization_failed",
                error.kind());
        })?;
        log::info!(target: "omk_soter_local",
            "event=soter path=native_local stage=authorization state=ready selected_uids={}",
            selection.uids.len());
        let authorization = Arc::new(Mutex::new(Authorization { selection, fresh: true }));
        let snapshot = Arc::downgrade(&authorization);
        let diagnostics = Arc::new(Diagnostics::default());
        let pending = Arc::clone(&diagnostics);
        std::thread::Builder::new()
            .name("omk-soter-auth".into())
            .spawn(move || loop {
                std::thread::sleep(Duration::from_millis(750));
                let Some(snapshot) = snapshot.upgrade() else {
                    return;
                };
                let events = pending.take();
                match query_selection(&mut auth, Some(&events)) {
                    Ok(selection) => {
                        let mut current = snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        if current.selection.uids != selection.uids {
                            log::info!(target: "omk_soter_local",
                                "event=soter path=native_local stage=authorization state=changed selected_uids={}",
                                selection.uids.len());
                        }
                        *current = Authorization {
                            selection,
                            fresh: true,
                        }
                    }
                    Err(error) => {
                        snapshot.lock().unwrap_or_else(|e| e.into_inner()).fresh = false;
                        log::warn!(target: "omk_soter_local",
                            "event=soter path=native_local stage=authorization state=unavailable reason={:?} action=fail_closed",
                            error.kind());
                        return;
                    }
                }
            })?;
        Ok(Self { authorization, calls: Mutex::new(Some(calls)), diagnostics })
    }

    pub fn observe(&self, event: Observation) {
        self.diagnostics.observe(event);
    }

    pub fn selected(&self, uid: u32) -> bool {
        self.authorization
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .selection
            .uids
            .binary_search(&uid)
            .is_ok()
    }

    pub fn forward(&self, uid: u32, tx: u32, request: Request) -> Outcome {
        let authorization = self.authorization.lock().unwrap_or_else(|e| e.into_inner());
        if !authorization.fresh || authorization.selection.uids.binary_search(&uid).is_err() {
            let reason =
                if authorization.fresh { "uid_not_selected" } else { "stale_authorization" };
            log::warn!(target: "omk_soter_local",
                "event=soter path=native_local stage=broker_call uid={uid} tx={tx} reason={reason} result={UNAVAILABLE}");
            return Outcome::Code(UNAVAILABLE);
        }
        drop(authorization);
        // Local key generation must not queue every Binder worker behind a mutex.
        let Ok(mut channels) = self.calls.try_lock() else {
            log::warn!(target: "omk_soter_local",
                "event=soter path=native_local stage=broker_call uid={uid} tx={tx} reason=busy result={UNAVAILABLE}");
            return Outcome::Code(UNAVAILABLE);
        };
        let Some(stream) = channels.as_mut() else {
            log::warn!(target: "omk_soter_local",
                "event=soter path=native_local stage=broker_call uid={uid} tx={tx} reason=channel_closed result={UNAVAILABLE}");
            return Outcome::Code(UNAVAILABLE);
        };
        match write_frame(stream, &CallFrame::Hal(Call { uid, tx, request }))
            .and_then(|()| read_frame::<ReplyFrame>(stream))
        {
            Ok(ReplyFrame::Hal(outcome)) => outcome,
            Ok(ReplyFrame::Service { .. }) => {
                *channels = None;
                Outcome::Code(UNAVAILABLE)
            }
            Err(error) => {
                *channels = None;
                log::warn!(target: "omk_soter_local",
                    "event=soter path=native_local stage=broker_call uid={uid} tx={tx} reason={:?} result={UNAVAILABLE}",
                    error.kind());
                Outcome::Code(UNAVAILABLE)
            }
        }
    }
}

impl Client {
    /// Answer one `ISoterService` transaction from the local ledger.
    ///
    /// The service boundary carries raw parcel bytes in both directions, so the
    /// hook can hand out a like-for-like reply without parsing vendor layouts.
    /// `None` means "no local answer": keep the original route.
    pub fn forward_service(&self, uid: u32, tx: u32, request: &[u8]) -> Option<Vec<u8>> {
        let authorization = self.authorization.lock().unwrap_or_else(|e| e.into_inner());
        if !authorization.fresh || authorization.selection.uids.binary_search(&uid).is_err() {
            return None;
        }
        drop(authorization);
        let Ok(mut channels) = self.calls.try_lock() else {
            return None;
        };
        let stream = channels.as_mut()?;
        let reply = write_frame(stream, &CallFrame::Service { uid, tx, request: request.to_vec() })
            .and_then(|()| read_frame::<ReplyFrame>(stream));
        match reply {
            Ok(ReplyFrame::Service { reply }) => reply,
            Ok(ReplyFrame::Hal(_)) | Err(_) => {
                *channels = None;
                None
            }
        }
    }
}

fn query_selection(
    stream: &mut UnixStream,
    observations: Option<&Observations>,
) -> io::Result<Selection> {
    if let Some(events) = observations
        .filter(|events| events.dropped != 0 || events.events.iter().any(Option::is_some))
    {
        stream.write_all(&[2])?;
        write_frame(stream, events)?;
    } else {
        stream.write_all(&[1])?;
    }
    let selection: Selection = read_frame(stream)?;
    if selection.uids.len() > 512
        || selection.uids.iter().any(|uid| !(10000..20000).contains(&(uid % 100000)))
        || selection.uids.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(invalid("invalid SOTER UID selection"));
    }
    Ok(selection)
}

/// Which SOTER backend is currently active. The remote relay is preferred;
/// local identities serve only while the relay is not ready. Both may stay
/// configured at once, so enabling the relay never silently discards the local
/// identity set.
pub enum Mode {
    Local(identities::Config),
    Remote(remote::Config),
}

fn log_gate(reason: &'static str) {
    let mut previous = LAST_GATE.lock().unwrap_or_else(|error| error.into_inner());
    if *previous != reason {
        log::info!(target: "omk_soter_remote",
            "event=soter path=native_remote stage=config reason={reason}");
        *previous = reason;
    }
}

fn remote_active_reason(config: &remote::Config, beta_enabled: bool) -> &'static str {
    if !config.app_enabled {
        "app_mode_disabled"
    } else if !config.enabled {
        "relay_disabled"
    } else if beta_enabled {
        "tencent_beta_enabled"
    } else {
        "ready"
    }
}

fn local_active(config: &identities::Config) -> bool {
    config.enabled && !config.apps.is_empty()
}

/// The relay wins whenever it is ready; local identities are the fallback.
pub fn active_config() -> Result<Option<Mode>, String> {
    let local = identities::load().ok().filter(local_active);
    let remote_config = match remote::Config::load() {
        Ok(config) => Some(config),
        Err(_) => {
            log_gate("config_unreadable");
            None
        }
    };
    if let Some(config) = remote_config {
        let beta_enabled = if config.app_enabled && config.enabled {
            match pif_common::soter::read() {
                Ok(enabled) => enabled,
                Err(_) => {
                    log_gate("beta_config_unreadable");
                    return Ok(local.map(Mode::Local));
                }
            }
        } else {
            false
        };
        let reason = remote_active_reason(&config, beta_enabled);
        if reason == "ready" {
            log_gate(reason);
            return Ok(Some(Mode::Remote(config)));
        }
        if let Some(local) = local {
            log_gate("local_identities_active");
            return Ok(Some(Mode::Local(local)));
        }
        log_gate(reason);
        return Ok(None);
    }
    if let Some(local) = local {
        log_gate("local_identities_active");
        return Ok(Some(Mode::Local(local)));
    }
    Ok(None)
}

/// Local identities that may answer while the relay leads for its own apps.
fn local_identity_config() -> Option<identities::Config> {
    identities::load().ok().filter(local_active)
}

/// The SOTER service boundary is a local-identity feature: the relay has no
/// service-side answer, so this path ignores relay priority and keeps local
/// identities active even while the relay serves the HAL boundary.
fn local_service_config() -> Result<Option<identities::Config>, String> {
    let config = identities::load()?;
    Ok(local_active(&config).then_some(config))
}

/// Private root-created channels handed only to the exact SoterServer process.
pub fn serve(mut auth: UnixStream, mut calls: UnixStream) -> io::Result<()> {
    auth.set_write_timeout(Some(AUTH_TIMEOUT))?;
    calls.set_write_timeout(Some(CALL_TIMEOUT))?;
    std::thread::Builder::new().name("omk-soter-allow".into()).spawn(move || {
        let mut run = || -> io::Result<()> {
            loop {
                let mut op = [0];
                auth.read_exact(&mut op)?;
                let observations = if op == [2] {
                    Some(read_frame::<Observations>(&mut auth)?)
                } else if op == [1] {
                    None
                } else {
                    return Err(invalid("Invalid SOTER authorization request"));
                };
                let uids = match active_config() {
                    Ok(Some(Mode::Local(config))) => {
                        identities::app_uids(&config).map_err(io::Error::other)?
                    }
                    Ok(Some(Mode::Remote(config))) => {
                        // The relay serves only its own app list, but local
                        // identities still answer the remaining apps, so both
                        // sets must stay authorized while the relay is ahead.
                        let mut uids = remote::app_uids(&config).map_err(io::Error::other)?;
                        if let Ok(local) = identities::load() {
                            if local_active(&local) {
                                uids.extend(
                                    identities::app_uids(&local).map_err(io::Error::other)?,
                                );
                            }
                        }
                        uids.sort_unstable();
                        uids.dedup();
                        uids
                    }
                    Ok(None) => Vec::new(),
                    Err(error) => return Err(io::Error::other(error)),
                };
                write_frame(&mut auth, &Selection { uids })?;
                if let Some(events) = observations {
                    events.publish();
                }
            }
        };
        if let Err(error) = run() {
            log::info!("SOTER authorization channel closed: {:?}", error.kind());
        }
    })?;
    std::thread::Builder::new().name("omk-soter-call".into()).spawn(move || {
        let mut sessions = Sessions::default();
        while let Ok(frame) = read_frame::<CallFrame>(&mut calls) {
            let started = Instant::now();
            let reply = match frame {
                CallFrame::Hal(call) => {
                    let uid = call.uid;
                    let tx = call.tx;
                    let outcome = match active_config() {
                        Ok(Some(Mode::Local(_))) => {
                            identities::answer(uid, tx, call.request).unwrap_or_else(|error| {
                                log::warn!("Local SOTER uid={uid} tx={tx} refused: {error}");
                                Outcome::Code(UNAVAILABLE)
                            })
                        }
                        Ok(Some(Mode::Remote(config))) => match remote::app_uids(&config) {
                            Ok(uids) if uids.binary_search(&uid).is_ok() => {
                                sessions.answer(&config, call, |uid, tx, request| {
                                    remote::forward_app(&config, uid, tx, request)
                                })
                            }
                            // Apps outside the relay list keep their local
                            // identity answer: the relay leads, it does not
                            // blank the local set for uncovered apps.
                            _ => match local_identity_config() {
                                Some(local) => identities::answer(uid, tx, call.request)
                                    .unwrap_or_else(|error| {
                                        log::warn!("Local SOTER uid={uid} tx={tx} refused: {error}");
                                        Outcome::Code(UNAVAILABLE)
                                    }),
                                None => {
                                    log::warn!(target: "omk_soter_remote",
                                        "event=soter path=native_remote stage=broker_authorize uid={uid} tx={tx} reason=uid_not_selected result={UNAVAILABLE}");
                                    Outcome::Code(UNAVAILABLE)
                                }
                            },
                        },
                        _ => Outcome::Code(UNAVAILABLE),
                    };
                    let code = match &outcome {
                        Outcome::Code(code)
                        | Outcome::Buffer { code, .. }
                        | Outcome::Init { code, .. }
                        | Outcome::Exception { code, .. } => *code,
                    };
                    log::info!(
                        "event=soter stage=hal uid={uid} tx={tx} result={code} elapsed_ms={}",
                        started.elapsed().as_millis()
                    );
                    ReplyFrame::Hal(outcome)
                }
                CallFrame::Service { uid, tx, request } => {
                    // The service boundary is a local-identity feature only;
                    // remote mode has no service-side answer and keeps the route.
                    let reply = match local_service_config() {
                        Ok(Some(_)) => {
                            identities::answer_service(uid, tx, &request).unwrap_or_else(|error| {
                                log::warn!("Local SOTER service uid={uid} tx={tx} refused: {error}");
                                None
                            })
                        }
                        _ => None,
                    };
                    log::info!(
                        "event=soter stage=service uid={uid} tx={tx} reply={} elapsed_ms={}",
                        reply.as_ref().map_or(0, Vec::len),
                        started.elapsed().as_millis()
                    );
                    ReplyFrame::Service { reply }
                }
            };
            if write_frame(&mut calls, &reply).is_err() {
                break;
            }
        }
    })?;
    Ok(())
}

struct Session {
    uid: u32,
    remote: u64,
    config: remote::Config,
    opened: Instant,
}

#[derive(Default)]
struct Sessions {
    next: u64,
    entries: BTreeMap<u64, Session>,
}

impl Sessions {
    fn answer(
        &mut self,
        config: &remote::Config,
        call: Call,
        send: impl FnOnce(u32, u32, &Request) -> Result<Outcome, String>,
    ) -> Outcome {
        self.entries.retain(|_, entry| entry.opened.elapsed() < SESSION_TTL);
        let Call { uid, tx, mut request } = call;
        if !dispatch::handles(tx) || dispatch::ATTK_TRANSACTIONS.contains(&tx) {
            log::warn!(target: "omk_soter_remote",
                "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=unsupported_transaction result=-22");
            return Outcome::Code(-22);
        }
        match &mut request {
            Request::Uid(arg)
            | Request::UidKey { uid: arg, .. }
            | Request::InitSign { uid: arg, .. } => {
                if *arg != 0 && *arg != uid {
                    log::warn!(target: "omk_soter_remote",
                        "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=uid_argument_mismatch result=-22");
                    return Outcome::Code(-22);
                }
                *arg = uid;
            }
            Request::Session(id) if tx == dispatch::TX_FINISH_SIGN => {
                let Some(entry) = self.entries.get(id) else {
                    log::warn!(target: "omk_soter_remote",
                        "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=missing_or_expired result={NO_SESSION}");
                    return Outcome::Code(NO_SESSION);
                };
                if entry.uid != uid || entry.config != *config {
                    log::warn!(target: "omk_soter_remote",
                        "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=owner_or_config_mismatch result={NO_SESSION}");
                    return Outcome::Code(NO_SESSION);
                }
                *id = self.entries.remove(id).unwrap().remote;
            }
            Request::None if tx == dispatch::TX_GET_DEVICE_ID => {}
            _ => {
                log::warn!(target: "omk_soter_remote",
                    "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=invalid_request_shape result=-22");
                return Outcome::Code(-22);
            }
        }
        if tx == dispatch::TX_INIT_SIGN && self.entries.len() >= 64 {
            log::warn!(target: "omk_soter_remote",
                "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=capacity result={NO_SESSION}");
            return Outcome::Code(NO_SESSION);
        }
        let outcome = match send(uid, tx, &request) {
            Ok(outcome) => outcome,
            Err(_) => {
                log::warn!(target: "omk_soter_remote",
                    "event=soter path=native_remote stage=forward uid={uid} tx={tx} reason=remote_request_failed result={UNAVAILABLE}");
                return Outcome::Code(UNAVAILABLE);
            }
        };
        if let Outcome::Init { code: 0, session } = outcome {
            if tx != dispatch::TX_INIT_SIGN || session == 0 {
                log::warn!(target: "omk_soter_remote",
                    "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=invalid_remote_session result={NO_SESSION}");
                return Outcome::Code(NO_SESSION);
            }
            self.next = match self.next.checked_add(1) {
                Some(id) if id <= i64::MAX as u64 => id,
                _ => {
                    log::warn!(target: "omk_soter_remote",
                        "event=soter path=native_remote stage=session uid={uid} tx={tx} reason=id_exhausted result={NO_SESSION}");
                    return Outcome::Code(NO_SESSION);
                }
            };
            self.entries.insert(
                self.next,
                Session { uid, remote: session, config: config.clone(), opened: Instant::now() },
            );
            Outcome::Init { code: 0, session: self.next }
        } else {
            outcome
        }
    }
}
