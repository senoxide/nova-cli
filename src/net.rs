use crate::api::Session;

// The kurobako client listener. This names the server the build talks to, so
// it is supplied at compile time with NOVA_API_BASE rather than committed as a
// literal. The default is a placeholder that resolves nowhere.
pub const API_BASE: &str = match option_env!("NOVA_API_BASE") {
    Some(v) => v,
    None => "https://api.example.com:8444",
};

const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[derive(Debug)]
pub enum FetchError {
    Server { status: u16, message: String },
    Tls(String),
    Network(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Server { status, message } => {
                let hint = match status {
                    401 => " (token rejected — run `nova login` again)",
                    403 => " (token expired, revoked, or the account is disabled)",
                    429 => " (too many attempts — wait a minute and retry)",
                    _ => "",
                };
                write!(f, "{message}{hint}")
            }
            Self::Network(m) => write!(f, "{m}"),
            Self::Tls(detail) => write!(
                f,
                "the server's TLS certificate was rejected ({detail}).\n  \
                 If this network inspects HTTPS (a school or work proxy, e.g. Zscaler), \
                 it is re-signing the connection with its own certificate and `nova` \
                 will not trust it. Run `nova login` from a network that does not \
                 intercept HTTPS, or ask the network admin for a bypass of this host."
            ),
        }
    }
}

impl std::error::Error for FetchError {}

impl From<ureq::Error> for FetchError {
    fn from(e: ureq::Error) -> Self {
        match e {
            ureq::Error::StatusCode(code) => Self::Server {
                status: code,
                message: format!("server returned HTTP {code}"),
            },
            other => classify(other),
        }
    }
}

fn classify(e: ureq::Error) -> FetchError {
    if let ureq::Error::Tls(detail) = e {
        return FetchError::Tls(detail.to_string());
    }
    if let ureq::Error::Timeout(v) = e {
        return FetchError::Network(format!(
            "no response in time ({v}). If your network inspects HTTPS, the proxy may be \
             stalling the connection to this host"
        ));
    }
    let text = e.to_string();
    let cert_hint = [
        "invalid peer certificate",
        "InvalidCertificate",
        "UnknownIssuer",
    ]
    .iter()
    .any(|needle| text.contains(needle));
    if cert_hint {
        let detail = text
            .split("invalid peer certificate:")
            .nth(1)
            .map(|d| d.trim().to_string())
            .unwrap_or_else(|| text.clone());
        return FetchError::Tls(detail);
    }
    FetchError::Network(text)
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .build()
        .into()
}

#[derive(serde::Deserialize, Default)]
struct ErrorBody {
    #[serde(default)]
    error: String,
}

fn read_json<T: serde::de::DeserializeOwned>(
    res: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T, FetchError> {
    let mut res = match res {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(code)) => {
            return Err(FetchError::Server {
                status: code,
                message: format!("server returned HTTP {code}"),
            });
        }
        Err(e) => return Err(classify(e)),
    };

    let status = res.status().as_u16();
    let text = res
        .body_mut()
        .read_to_string()
        .map_err(|e| FetchError::Network(e.to_string()))?;

    if !(200..300).contains(&status) {
        let message = serde_json::from_str::<ErrorBody>(&text)
            .ok()
            .filter(|b| !b.error.is_empty())
            .map(|b| b.error)
            .unwrap_or_else(|| format!("server returned HTTP {status}"));
        return Err(FetchError::Server { status, message });
    }

    serde_json::from_str(&text).map_err(|e| FetchError::Network(format!("unexpected body: {e}")))
}

pub fn login(token: &str, device_label: &str, platform: &str) -> Result<Session, FetchError> {
    let body = serde_json::json!({
        "token": token,
        "device_label": device_label,
        "platform": platform,
    });

    let res = agent()
        .post(&format!("{API_BASE}/login"))
        .header("content-type", "application/json")
        .send_json(&body);

    let session: Session = read_json(res)?;
    if session.device_id.is_empty() {
        return Err(FetchError::Network(
            "server accepted the login but returned no device id".into(),
        ));
    }
    Ok(session)
}

pub fn fetch_configs(bearer: &str) -> Result<Session, FetchError> {
    let res = agent()
        .get(&format!("{API_BASE}/api/client/configs"))
        .header("authorization", &format!("Bearer {bearer}"))
        .call();
    read_json(res)
}

pub fn logout(bearer: &str, device_id: &str) -> Result<(), FetchError> {
    let res = agent()
        .post(&format!("{API_BASE}/api/client/logout"))
        .header("authorization", &format!("Bearer {bearer}"))
        .header("content-type", "application/json")
        .send_json(serde_json::json!({ "device_id": device_id }));

    let _: serde_json::Value = read_json(res)?;
    Ok(())
}

pub fn platform_label() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn device_label() -> String {
    std::env::var(if cfg!(windows) {
        "COMPUTERNAME"
    } else {
        "HOSTNAME"
    })
    .ok()
    .filter(|h| !h.trim().is_empty())
    .or_else(|| {
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    })
    .unwrap_or_else(|| "nova-cli".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_failure_is_tls_and_explains_interception() {
        let e = ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid peer certificate: UnknownIssuer",
        ));
        let err = classify(e);
        assert!(matches!(err, FetchError::Tls(_)), "got {err:?}");
        let msg = err.to_string();
        assert!(msg.contains("UnknownIssuer"), "detail kept: {msg}");
        assert!(
            msg.contains("intercept") || msg.contains("inspects HTTPS"),
            "should name the interception cause: {msg}"
        );
    }

    #[test]
    fn timeout_mentions_stalling_proxy() {
        let err = classify(ureq::Error::Timeout(ureq::Timeout::Global));
        let msg = err.to_string();
        assert!(msg.contains("no response in time"), "{msg}");
        assert!(msg.contains("stalling"), "{msg}");
        assert!(
            !msg.contains("timeout: global"),
            "no raw variant name: {msg}"
        );
    }

    #[test]
    fn plain_network_error_stays_network() {
        let err = classify(ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )));
        assert!(matches!(err, FetchError::Network(_)), "got {err:?}");
    }
}
