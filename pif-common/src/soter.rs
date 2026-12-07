use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub const STATE_PATH: &str = "/data/misc/keystore/omk/data/soter_beta.conf";
const IDENTITIES_PATH: &str = "/data/misc/keystore/omk/data/soter/identities.json";
const MAX_IDENTITY_BYTES: u64 = 4 * 1024 * 1024;
pub const BETA_SNAPSHOT_OPCODE: u8 = 5;

/// Public, process-lifetime Beta settings. No signing material or app policy is sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BetaSnapshot {
    pub enabled: bool,
    pub cpu_id: Option<String>,
}

impl BetaSnapshot {
    /// Opcode 5 uses [version=1][enabled][CPU-ID length][ASCII CPU-ID].
    pub fn read_from(reader: &mut impl Read) -> io::Result<Self> {
        let mut header = [0; 3];
        reader.read_exact(&mut header)?;
        let [version, enabled, length] = header;
        if version != 1
            || enabled > 1
            || !matches!(length, 0 | 32 | 36)
            || (enabled == 0 && length != 0)
        {
            return Err(invalid_snapshot());
        }
        let mut bytes = [0; 36];
        reader.read_exact(&mut bytes[..usize::from(length)])?;
        let cpu_id = if length == 0 {
            None
        } else {
            let value = std::str::from_utf8(&bytes[..usize::from(length)])
                .map_err(|_| invalid_snapshot())?;
            Some(normalize_cpu_id(value).ok_or_else(invalid_snapshot)?)
        };
        Ok(Self { enabled: enabled == 1, cpu_id })
    }

    pub fn write_to(&self, writer: &mut impl Write) -> io::Result<()> {
        let cpu_id = match self.cpu_id.as_deref() {
            Some(value) if self.enabled => {
                Some(normalize_cpu_id(value).ok_or_else(invalid_snapshot)?)
            }
            Some(_) => return Err(invalid_snapshot()),
            None => None,
        };
        let cpu_id = cpu_id.as_deref().unwrap_or_default();
        let mut frame = Vec::with_capacity(3 + cpu_id.len());
        frame.extend_from_slice(&[1, u8::from(self.enabled), cpu_id.len() as u8]);
        frame.extend_from_slice(cpu_id.as_bytes());
        writer.write_all(&frame)
    }
}

fn invalid_snapshot() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid Soter Beta identity snapshot")
}

fn normalize_cpu_id(value: &str) -> Option<String> {
    (matches!(value.len(), 32 | 36) && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

/// This is a read-only projection, not the native identity-policy validator.
#[derive(serde::Deserialize)]
struct LocalIdentityProjection {
    version: u32,
    enabled: bool,
    identities: Vec<serde_json::Value>,
    apps: std::collections::BTreeMap<String, serde::de::IgnoredAny>,
}

fn snapshot_from_identity_bytes(raw: &[u8]) -> io::Result<BetaSnapshot> {
    let local: LocalIdentityProjection =
        serde_json::from_slice(raw).map_err(|_| invalid_snapshot())?;
    if local.version != 1 {
        return Err(invalid_snapshot());
    }
    // A global Beta stub cannot preserve the native app/user selection boundary.
    if local.enabled && !local.apps.is_empty() {
        return Ok(BetaSnapshot::default());
    }
    let cpu_id = if local.enabled {
        local
            .identities
            .first()
            .and_then(|identity| identity.get("cpu_id"))
            .and_then(serde_json::Value::as_str)
            .and_then(normalize_cpu_id)
    } else {
        None
    };
    Ok(BetaSnapshot { enabled: true, cpu_id })
}

fn snapshot_from_identity_path(enabled: bool, path: &Path) -> io::Result<BetaSnapshot> {
    if !enabled {
        return Ok(BetaSnapshot::default());
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(BetaSnapshot { enabled: true, cpu_id: None });
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.len() > MAX_IDENTITY_BYTES
    {
        return Err(invalid_snapshot());
    }
    let mut raw = Vec::new();
    file.take(MAX_IDENTITY_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_IDENTITY_BYTES {
        return Err(invalid_snapshot());
    }
    snapshot_from_identity_bytes(&raw)
}

pub fn beta_snapshot() -> io::Result<BetaSnapshot> {
    snapshot_from_identity_path(read()?, Path::new(IDENTITIES_PATH))
}

pub const MAX_APP_TARGETS: usize = 128;
pub const MAX_APP_TARGET_BYTES: usize = 8192;

/// A Soter opt-in always names one package in one Android user, never a wildcard.
pub fn parse_app_target(target: &str) -> Option<(&str, u32)> {
    let (package, user) = target.split_once('@')?;
    if package.len() > 255 || !package.contains('.') {
        return None;
    }
    for component in package.split('.') {
        let mut bytes = component.bytes();
        if !bytes.next().is_some_and(|ch| ch.is_ascii_alphabetic() || ch == b'_')
            || !bytes.all(|ch| ch.is_ascii_alphanumeric() || ch == b'_')
        {
            return None;
        }
    }
    let id = user.parse::<u32>().ok()?;
    if id > (i32::MAX as u32 - 99999) / 100000 || id.to_string() != user {
        return None;
    }
    Some((package, id))
}

pub fn validate_app_targets(targets: &[String]) -> Result<(), String> {
    if targets.len() > MAX_APP_TARGETS
        || targets.iter().map(String::len).sum::<usize>() > MAX_APP_TARGET_BYTES
    {
        return Err("Soter application selection exceeds its size limit".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    if targets.iter().any(|target| parse_app_target(target).is_none() || !seen.insert(target)) {
        return Err("Soter application selection contains an invalid or duplicate target".into());
    }
    Ok(())
}

pub fn canonical_bytes(enabled: bool) -> &'static [u8] {
    if enabled {
        b"1"
    } else {
        b"0"
    }
}

pub fn parse(contents: &[u8]) -> io::Result<bool> {
    match contents {
        b"0" => Ok(false),
        b"1" => Ok(true),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Soter Beta state must contain exactly 0 or 1",
        )),
    }
}

pub fn read() -> io::Result<bool> {
    read_from(Path::new(STATE_PATH))
}

pub fn read_from(path: &Path) -> io::Result<bool> {
    // Open nonblocking before checking the descriptor so a FIFO cannot stall
    // the privileged helper or the Zygisk companion.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Soter Beta state must be a one-byte regular file",
        ));
    }

    let mut contents = Vec::with_capacity(2);
    file.take(2).read_to_end(&mut contents)?;
    parse(&contents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{symlink, PermissionsExt},
    };

    #[test]
    fn beta_snapshot_preserves_native_policy_and_independent_experiment() {
        for master in [false, true] {
            for apps in [serde_json::json!({}), serde_json::json!({"com.example.wallet@10": {}})] {
                let raw = serde_json::to_vec(&serde_json::json!({
                    "version": 1, "enabled": master,
                    "identities": [{"cpu_id": "A1".repeat(18)}, {"cpu_id": "b2".repeat(16)}],
                    "apps": apps,
                }))
                .unwrap();
                let snapshot = snapshot_from_identity_bytes(&raw).unwrap();
                let native_active = master && !apps.as_object().unwrap().is_empty();
                assert_eq!(snapshot.enabled, !native_active);
                assert_eq!(snapshot.cpu_id, (master && !native_active).then(|| "a1".repeat(18)));
            }
        }
    }

    #[test]
    fn beta_snapshot_never_selects_a_second_identity_or_unknown_policy() {
        for first in [serde_json::json!({}), serde_json::json!({"cpu_id": "zz".repeat(16)})] {
            let raw = serde_json::to_vec(&serde_json::json!({
                "version": 1, "enabled": true,
                "identities": [first, {"cpu_id": "ab".repeat(16)}], "apps": {},
            }))
            .unwrap();
            assert_eq!(snapshot_from_identity_bytes(&raw).unwrap().cpu_id, None);
        }
        for raw in [
            b"".as_slice(),
            br#"{"version":1,"enabled":true,"identities":[]}"#,
            br#"{"version":1,"enabled":"true","identities":[],"apps":{}}"#,
            br#"{"version":1,"enabled":true,"identities":[],"apps":[]}"#,
            br#"{"version":2,"enabled":true,"identities":[],"apps":{}}"#,
        ] {
            assert!(snapshot_from_identity_bytes(raw).is_err());
        }
    }

    #[test]
    fn beta_snapshot_wire_is_versioned_bounded_and_canonical() {
        for enabled in [false, true] {
            for cpu_id in [None, Some("AB".repeat(16)), Some("CD".repeat(18))] {
                let snapshot = BetaSnapshot { enabled, cpu_id: cpu_id.clone() };
                let mut frame = Vec::new();
                if !enabled && cpu_id.is_some() {
                    assert!(snapshot.write_to(&mut frame).is_err());
                    assert!(frame.is_empty());
                    continue;
                }
                snapshot.write_to(&mut frame).unwrap();
                let decoded = BetaSnapshot::read_from(&mut frame.as_slice()).unwrap();
                assert_eq!(
                    decoded,
                    BetaSnapshot {
                        enabled,
                        cpu_id: cpu_id.map(|value| value.to_ascii_lowercase()),
                    }
                );
                assert!(frame.len() <= 39);
                for cut in 0..frame.len() {
                    assert!(BetaSnapshot::read_from(&mut &frame[..cut]).is_err());
                }
            }
        }
        for header in [[0, 1, 0], [2, 1, 0], [1, 2, 0], [1, 1, 1], [1, 1, 255], [1, 0, 32]] {
            assert!(BetaSnapshot::read_from(&mut header.as_slice()).is_err());
        }
        let mut invalid = vec![1, 1, 32];
        invalid.extend_from_slice(&[b'z'; 32]);
        assert!(BetaSnapshot::read_from(&mut invalid.as_slice()).is_err());
    }

    #[test]
    fn beta_snapshot_only_reads_private_bounded_regular_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identities.json");
        assert_eq!(
            snapshot_from_identity_path(true, &path).unwrap(),
            BetaSnapshot { enabled: true, cpu_id: None }
        );
        assert!(!path.exists());
        fs::write(&path, br#"{"version":1,"enabled":true,"identities":[{"cpu_id":"00000000A1B2C3D4E5F60718293A4B5C"}],"apps":{}}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            snapshot_from_identity_path(true, &path).unwrap().cpu_id.as_deref(),
            Some("00000000a1b2c3d4e5f60718293a4b5c")
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(snapshot_from_identity_path(true, &path).is_err());
        assert_eq!(snapshot_from_identity_path(false, &path).unwrap(), BetaSnapshot::default());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_IDENTITY_BYTES + 1)
            .unwrap();
        assert!(snapshot_from_identity_path(true, &path).is_err());
        fs::remove_file(&path).unwrap();
        let target = directory.path().join("missing");
        symlink(&target, &path).unwrap();
        assert!(snapshot_from_identity_path(true, &path).is_err());
        fs::remove_file(&path).unwrap();
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(snapshot_from_identity_path(true, &path).is_err());
    }

    #[test]
    fn app_targets_require_an_explicit_canonical_android_user() {
        assert_eq!(parse_app_target("com.example.wallet@0"), Some(("com.example.wallet", 0)));
        assert_eq!(parse_app_target("com.example.wallet@10"), Some(("com.example.wallet", 10)));
        for target in [
            "com.example",
            "com.example@01",
            "com.example@-1",
            "com.example@21475",
            "com..example@0",
            "*.example@0",
            "com.example@0@1",
            "com.example@+1",
        ] {
            assert_eq!(parse_app_target(target), None, "{target}");
        }
        assert!(validate_app_targets(&[]).is_ok());
        assert!(validate_app_targets(&["com.example@0".into(), "com.example@0".into()]).is_err());
    }

    #[test]
    fn state_accepts_only_canonical_boolean_bytes() {
        for enabled in [false, true] {
            assert_eq!(parse(canonical_bytes(enabled)).unwrap(), enabled);
        }
        for invalid in [b"".as_slice(), b"true", b"2", b" 1", b"1\n", b"0\0"] {
            assert_eq!(parse(invalid).unwrap_err().kind(), io::ErrorKind::InvalidData);
        }
    }

    #[test]
    fn missing_state_is_disabled_without_creating_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state");
        assert!(!read_from(&path).unwrap());
        assert!(!path.exists());
    }

    #[test]
    fn reads_enabled_and_disabled_states() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state");
        for enabled in [false, true, false] {
            fs::write(&path, canonical_bytes(enabled)).unwrap();
            assert_eq!(read_from(&path).unwrap(), enabled);
        }
    }

    #[test]
    fn rejects_invalid_oversized_and_non_regular_states() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state");
        for contents in [b"".as_slice(), b"2", b"1\n", &[b'1'; 4096]] {
            fs::write(&path, contents).unwrap();
            assert!(read_from(&path).is_err());
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(read_from(&path).is_err());
    }

    #[test]
    fn rejects_symlink_even_when_target_is_missing() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target");
        let path = directory.path().join("state");
        symlink(&target, &path).unwrap();
        assert!(read_from(&path).is_err());
        fs::write(&target, b"1").unwrap();
        assert!(read_from(&path).is_err());
    }

    #[test]
    fn rejects_fifo_without_waiting_for_a_writer() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(read_from(&path).is_err());
    }
}
