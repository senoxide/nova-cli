use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Credentials {
    pub token: String,
    pub user: String,
    pub device_id: String,
    pub expires: i64,
    #[serde(default)]
    pub device_limit: u32,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("token", &"<redacted>")
            .field("user", &self.user)
            .field("device_id", &self.device_id)
            .field("expires", &self.expires)
            .field("device_limit", &self.device_limit)
            .finish()
    }
}

pub fn config_dir() -> Option<PathBuf> {
    // No vendor qualifier or organization: both are ignored on Linux (this
    // always lands in ~/.config/nova), and leaving them empty keeps a place-
    // holder path on macOS/Windows too instead of naming a real one.
    directories::ProjectDirs::from("", "", "nova").map(|d| d.config_dir().to_path_buf())
}

fn credentials_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("credentials.json"))
}

fn session_path() -> Option<PathBuf> {
    config_dir().map(|d| d.join("session.json"))
}

pub fn load() -> Option<Credentials> {
    let path = credentials_path()?;
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn save(creds: &Credentials) -> std::io::Result<()> {
    let dir = config_dir().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no config directory for this user",
        )
    })?;
    create_private_dir(&dir)?;
    let path = dir.join("credentials.json");
    let text = serde_json::to_string_pretty(creds)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_private(&path, text.as_bytes())
}

#[allow(dead_code)]
pub fn save_session(session: &crate::api::Session) -> std::io::Result<()> {
    let dir = config_dir().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no config directory for this user",
        )
    })?;
    save_session_in(&dir, session)
}

fn save_session_in(dir: &std::path::Path, session: &crate::api::Session) -> std::io::Result<()> {
    create_private_dir(dir)?;
    let text = serde_json::to_string_pretty(session)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_private(&dir.join("session.json"), text.as_bytes())
}

#[allow(dead_code)]
pub fn load_session() -> Option<crate::api::Session> {
    let path = session_path()?;
    load_session_in(path.parent()?)
}

fn load_session_in(dir: &std::path::Path) -> Option<crate::api::Session> {
    let text = std::fs::read_to_string(dir.join("session.json")).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
    f.flush()?;
    Ok(())
}

pub fn clear() -> std::io::Result<()> {
    if let Some(dir) = config_dir() {
        clear_in(&dir)?;
    }
    Ok(())
}

fn clear_in(dir: &std::path::Path) -> std::io::Result<()> {
    match std::fs::remove_file(dir.join("credentials.json")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match std::fs::remove_file(dir.join("session.json")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

fn now_unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn expiry_label(expires_unix: i64) -> String {
    if expires_unix <= 0 {
        return "unknown".to_string();
    }
    let now = now_unix_seconds();
    let left = expires_unix - now;
    match left {
        i64::MIN..=0 => "expired".to_string(),
        s if s < 3600 => format!("in {} min", s / 60),
        s if s < 86_400 => format!("in {} h", s / 3600),
        s => format!("in {} days", s / 86_400),
    }
}

#[allow(dead_code)]
pub fn session_is_fresh(s: &crate::api::Session) -> bool {
    s.expires > 0 && s.expires > now_unix_seconds()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_reads_as_days() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert_eq!(expiry_label(now + 90_000), "in 1 days");
        assert_eq!(expiry_label(now + 3600 * 5), "in 5 h");
        assert_eq!(expiry_label(now - 10), "expired");
        assert_eq!(expiry_label(0), "unknown");
    }

    #[cfg(unix)]
    #[test]
    fn private_write_is_0600_and_dir_is_0700() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("nova-perm-{}", std::process::id()));
        let dir = base.join("cfg");
        create_private_dir(&dir).unwrap();
        let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "config dir must be owner-only");

        let file = dir.join("secret.json");
        write_private(&file, b"{\"token\":\"x\"}").unwrap();
        let file_mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "secret file must be owner-only");

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&file, b"{}").unwrap();
        let again = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(again, 0o600, "overwrite must not keep loose permissions");

        let _ = std::fs::remove_dir_all(&base);
    }

    fn sample_session(expires: i64) -> crate::api::Session {
        crate::api::Session {
            user: "user1".into(),
            expires,
            device_limit: 2,
            device_id: "dev-1".into(),
            evicted: Some(crate::api::ServerDevice {
                id: "dev-0".into(),
                label: "old phone".into(),
                platform: "android".into(),
            }),
            protocols: vec![crate::api::ServerProtocol {
                slug: "home".into(),
                name: "Home".into(),
            }],
            locations: vec![crate::api::ServerLocation {
                slug: "tokyo".into(),
                name: "Tokyo".into(),
                emoji: "JP".into(),
            }],
            links: vec![crate::api::ServerLink {
                protocol: "home".into(),
                location: "tokyo".into(),
                uri: "vless://00000000-0000-4000-8000-000000000001@proxy.example.com:443?sni=www.example.com#user1-home-tokyo".into(),
            }],
        }
    }

    fn temp_base(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nova-{tag}-{}", std::process::id()))
    }

    #[test]
    fn session_round_trip() {
        let base = temp_base("roundtrip");
        let dir = base.join("cfg");
        let session = sample_session(now_unix_seconds() + 3600);
        save_session_in(&dir, &session).unwrap();

        let loaded = load_session_in(&dir).expect("cache should load");
        assert_eq!(
            serde_json::to_string(&loaded).unwrap(),
            serde_json::to_string(&session).unwrap()
        );
        let compact = serde_json::to_string(&session).unwrap();
        assert!(
            compact.contains("\"device_limit\":2"),
            "field names must not change: {compact}"
        );
        assert!(
            std::fs::read_to_string(dir.join("session.json"))
                .unwrap()
                .contains("\"device_limit\"")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("session.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "session cache must be owner-only");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn malformed_session_is_none() {
        let base = temp_base("malformed");
        let dir = base.join("cfg");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("session.json"), b"{ not json").unwrap();
        assert!(load_session_in(&dir).is_none(), "malformed cache is a miss");

        let empty = base.join("empty");
        assert!(load_session_in(&empty).is_none(), "missing cache is a miss");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn session_is_fresh_boundaries() {
        let now = now_unix_seconds();
        assert!(
            session_is_fresh(&sample_session(now + 3600)),
            "future expiry is fresh"
        );
        assert!(
            !session_is_fresh(&sample_session(now)),
            "expiry now is stale"
        );
        assert!(
            !session_is_fresh(&sample_session(now - 1)),
            "past expiry is stale"
        );
        assert!(
            !session_is_fresh(&sample_session(0)),
            "unknown expiry (0) is not fresh"
        );
        assert!(
            !session_is_fresh(&sample_session(-1)),
            "negative expiry is not fresh"
        );
    }

    #[test]
    fn clear_removes_session() {
        let base = temp_base("clear");
        let dir = base.join("cfg");
        create_private_dir(&dir).unwrap();

        let creds = Credentials {
            token: "test-token".into(),
            user: "user1".into(),
            device_id: "dev-1".into(),
            expires: now_unix_seconds() + 3600,
            device_limit: 2,
        };
        let text = serde_json::to_string_pretty(&creds).unwrap();
        write_private(&dir.join("credentials.json"), text.as_bytes()).unwrap();

        save_session_in(&dir, &sample_session(now_unix_seconds() + 3600)).unwrap();
        assert!(dir.join("credentials.json").exists());
        assert!(dir.join("session.json").exists());

        clear_in(&dir).unwrap();
        assert!(!dir.join("credentials.json").exists());
        assert!(!dir.join("session.json").exists());

        clear_in(&dir).unwrap();

        let _ = std::fs::remove_dir_all(&base);
    }
}
