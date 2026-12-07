//! Observed foreground state for the opt-in Duck diagnostic signer.
//!
//! One helper-owned collector may block in an OEM Binder dump. Its last result
//! expires against CLOCK_BOOTTIME; it never blocks the helper request loop or
//! starts replacement collectors. No foreground state is written to disk.

use std::{
    collections::BTreeSet,
    io::Read,
    os::unix::net::UnixStream,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use rsbinder::hub;

const DUCK_PACKAGE: &str = "com.eltavine.duckdetector";
const USER_OFFSET: u32 = kmr_common::consts::AID_USER_OFFSET;
const SNAPSHOT_TTL_MS: u64 = 3_000;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const DUMP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DUMP_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Foreground {
    user: u32,
    package: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Observation {
    Missing,
    Unknown,
    Known(Foreground),
}

#[derive(Default)]
struct Snapshot {
    captured_ms: u64,
    duck_user: Option<u32>,
}

static MONITOR: OnceLock<Arc<Mutex<Snapshot>>> = OnceLock::new();

pub(super) fn is_ordinary_app(uid: u32) -> bool {
    (10_000..20_000).contains(&(uid % USER_OFFSET))
}

pub(super) fn is_duck_caller(uid: u32, packages: &[String]) -> bool {
    is_ordinary_app(uid)
        && !packages.is_empty()
        && packages.iter().all(|package| package == DUCK_PACKAGE)
}

fn boottime_ms() -> Option<u64> {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 {
        return None;
    }
    u64::try_from(time.tv_sec)
        .ok()?
        .checked_mul(1_000)?
        .checked_add(u64::try_from(time.tv_nsec).ok()? / 1_000_000)
}

fn fresh(captured_ms: u64, now_ms: u64) -> bool {
    now_ms.checked_sub(captured_ms).is_some_and(|age| age <= SNAPSHOT_TTL_MS)
}

pub(super) fn parse_response(response: &str, caller_user: u32) -> bool {
    let mut fields = response.split('\t');
    if fields.next() != Some("OK") {
        return false;
    }
    let user = fields.next().and_then(|value| value.parse::<u32>().ok());
    let captured_ms = fields.next().and_then(|value| value.parse::<u64>().ok());
    fields.next().is_none()
        && user == Some(caller_user)
        && captured_ms.zip(boottime_ms()).is_some_and(|(captured, now)| fresh(captured, now))
}

pub(super) fn helper_response(user: &str) -> Result<String> {
    let user = user.parse::<u32>().context("invalid foreground Android user")?;
    let state = MONITOR.get_or_init(|| {
        let state = Arc::new(Mutex::new(Snapshot::default()));
        let published = Arc::clone(&state);
        if let Err(error) = std::thread::Builder::new()
            .name("omk-foreground".into())
            .spawn(move || monitor(published))
        {
            log::warn!("failed to start foreground collector: {error}");
        }
        state
    });
    let snapshot = state.lock().map_err(|_| anyhow!("foreground snapshot lock poisoned"))?;
    if snapshot.duck_user == Some(user)
        && boottime_ms().is_some_and(|now| fresh(snapshot.captured_ms, now))
    {
        Ok(format!("OK\t{user}\t{}\n", snapshot.captured_ms))
    } else {
        Ok("NONE\n".to_string())
    }
}

fn monitor(state: Arc<Mutex<Snapshot>>) {
    loop {
        // Timestamp the start so a slow or suspended capture cannot look fresh.
        let captured_ms = boottime_ms();
        let observed = collect_foreground().ok();
        let duck_user = match observed {
            Some(Observation::Known(foreground)) if foreground.package == DUCK_PACKAGE => {
                Some(foreground.user)
            }
            _ => None,
        };
        if let Ok(mut snapshot) = state.lock() {
            *snapshot = Snapshot { captured_ms: captured_ms.unwrap_or(0), duck_user };
            if captured_ms.is_none() {
                snapshot.duck_user = None;
            }
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn collect_foreground() -> Result<Observation> {
    let activity = dump_service("activity", "android.app.IActivityManager", "activities")?;
    let observation = parse_activity(&activity);
    if observation != Observation::Missing {
        return Ok(observation);
    }
    let windows = dump_service("window", "android.view.IWindowManager", "windows")?;
    Ok(parse_fields(&windows, &["mCurrentFocus", "mFocusedApp"]))
}

fn dump_service(service: &str, descriptor: &str, argument: &str) -> Result<String> {
    rsbinder::ProcessState::init_default()
        .map_err(|error| anyhow!("failed to initialize foreground Binder: {error}"))?;
    let binder = super::require_binder_service(service, hub::try_get_service(service))?;
    if binder.descriptor() != descriptor {
        bail!("foreground service descriptor mismatch");
    }
    let proxy = binder.as_proxy().context("foreground Binder was unexpectedly local")?;
    let (reader, writer) = UnixStream::pair().context("foreground dump socketpair failed")?;
    let receiver = std::thread::Builder::new()
        .name("omk-foreground-read".into())
        .spawn(move || read_dump(reader))
        .context("foreground dump reader failed to start")?;
    // This stable transaction avoids version-dependent ActivityManager method IDs.
    // The collector, rather than the helper request loop, owns this synchronous call.
    let result = proxy.dump(writer, &[argument.to_string()]);
    let output = receiver.join().map_err(|_| anyhow!("foreground dump reader panicked"))?;
    result.context("foreground Binder dump failed")?;
    output
}

fn read_dump(mut reader: UnixStream) -> Result<String> {
    let deadline = Instant::now() + DUMP_TIMEOUT;
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let remaining = deadline.checked_duration_since(Instant::now());
        let remaining = remaining
            .filter(|duration| !duration.is_zero())
            .context("foreground dump exceeded its deadline")?;
        reader.set_read_timeout(Some(remaining))?;
        let count = reader.read(&mut buffer).context("foreground dump read failed")?;
        if count == 0 {
            return String::from_utf8(bytes).context("foreground dump was not UTF-8");
        }
        if bytes.len() + count > MAX_DUMP_BYTES {
            bail!("foreground dump exceeded its byte limit");
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
}

fn parse_activity(text: &str) -> Observation {
    // ActivityTaskManager's summary is system-wide. Task-local top records may
    // describe multiple resumed tasks or displays, including background apps.
    let resumed = parse_fields(text, &["ResumedActivity"]);
    if resumed != Observation::Missing {
        return resumed;
    }
    let top = parse_fields(text, &["topResumedActivity", "mTopResumedActivity"]);
    if top != Observation::Missing {
        return top;
    }
    parse_fields(text, &["mResumedActivity", "ResumedActivity"])
}

fn parse_fields(text: &str, labels: &[&str]) -> Observation {
    let mut seen = false;
    let mut identities = BTreeSet::new();
    for line in text.lines() {
        let Some((label, record)) = line.trim().split_once(['=', ':']) else {
            continue;
        };
        if !labels.contains(&label.trim()) {
            continue;
        }
        seen = true;
        let Some(identity) = parse_record(record.trim()) else {
            return Observation::Unknown;
        };
        identities.insert(identity);
    }
    if !seen {
        Observation::Missing
    } else if identities.len() == 1 {
        Observation::Known(identities.into_iter().next().unwrap())
    } else {
        Observation::Unknown
    }
}

fn parse_record(record: &str) -> Option<Foreground> {
    let body = record.strip_prefix("ActivityRecord{").or_else(|| record.strip_prefix("Window{"))?;
    let (body, _) = body.split_once('}')?;
    let mut fields = body.split_whitespace();
    while let Some(field) = fields.next() {
        let Some(user) = field.strip_prefix('u') else { continue };
        if user.is_empty() || !user.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let user = user.parse::<u32>().ok()?;
        let (package, component) = fields.next()?.split_once('/')?;
        if component.is_empty() || !valid_package(package) {
            return None;
        }
        return Some(Foreground { user, package: package.to_string() });
    }
    None
}

fn valid_package(package: &str) -> bool {
    !package.is_empty()
        && package.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

#[cfg(test)]
mod tests;
