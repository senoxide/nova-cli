use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ServerDevice {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub platform: String,
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct Session {
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub expires: i64,
    #[serde(default)]
    pub device_limit: u32,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub evicted: Option<ServerDevice>,
    #[serde(default)]
    pub protocols: Vec<ServerProtocol>,
    #[serde(default)]
    pub locations: Vec<ServerLocation>,
    #[serde(default)]
    pub links: Vec<ServerLink>,
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ServerProtocol {
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ServerLocation {
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub emoji: String,
}

impl Session {
    pub fn protocol_name(&self, slug: &str) -> String {
        self.protocols
            .iter()
            .find(|p| p.slug == slug)
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| slug.to_string())
    }

    pub fn location_label(&self, slug: &str) -> String {
        match self.locations.iter().find(|l| l.slug == slug) {
            Some(l) if !l.emoji.is_empty() && !l.name.is_empty() => {
                format!("{} {}", l.emoji, l.name)
            }
            Some(l) if !l.name.is_empty() => l.name.clone(),
            _ => slug.to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default, Serialize)]
pub struct ServerLink {
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub user: String,
    pub protocol: String,
    pub location: String,
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    pub public_key: String,
    pub short_id: String,
    pub fingerprint: String,
    pub flow: String,
}

impl Link {
    pub fn tag(&self) -> String {
        format!("{}-{}", self.protocol, self.location)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    NotVless,
    MissingUserInfo,
    MissingHostPort,
    BadPort(String),
    MissingUuid,
    BadPercentEncoding(String),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotVless => write!(f, "not a vless:// link"),
            Self::MissingUserInfo => write!(f, "link has no UUID@ before the host"),
            Self::MissingHostPort => write!(f, "link has no host:port"),
            Self::BadPort(p) => write!(f, "bad port: {p}"),
            Self::MissingUuid => write!(f, "link has no UUID"),
            Self::BadPercentEncoding(s) => write!(f, "bad percent-encoding in {s}"),
        }
    }
}

impl std::error::Error for ParseError {}

pub fn usable_links(session: &Session) -> Vec<Link> {
    session
        .links
        .iter()
        .filter_map(|l| parse_vless(&l.uri).ok())
        .filter(|link| {
            let declared = &session.links.iter().find(|l| {
                l.protocol.eq_ignore_ascii_case(&link.protocol)
                    && l.location.eq_ignore_ascii_case(&link.location)
            });
            declared.is_some() || !link.protocol.is_empty()
        })
        .collect()
}

pub fn parse_vless(uri: &str) -> Result<Link, ParseError> {
    let rest = uri.strip_prefix("vless://").ok_or(ParseError::NotVless)?;

    let (before_fragment, fragment) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };

    let (authority_and_query, fragment) = (before_fragment, fragment);

    let (userinfo, hostport_and_query) = authority_and_query
        .split_once('@')
        .ok_or(ParseError::MissingUserInfo)?;
    if userinfo.is_empty() {
        return Err(ParseError::MissingUuid);
    }

    let (authority, query) = match hostport_and_query.split_once('?') {
        Some((a, q)) => (a, q),
        None => (hostport_and_query, ""),
    };

    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (v6, after) = rest.split_once(']').ok_or(ParseError::MissingHostPort)?;
        (v6.to_string(), after.strip_prefix(':').unwrap_or("443"))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p),
            None => (authority.to_string(), "443"),
        }
    };

    if host.is_empty() {
        return Err(ParseError::MissingHostPort);
    }

    let port: u16 = port_str
        .parse()
        .map_err(|_| ParseError::BadPort(port_str.to_string()))?;

    let mut sni = String::new();
    let mut public_key = String::new();
    let mut short_id = String::new();
    let mut fingerprint = String::new();
    let mut flow = String::new();

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = match pair.split_once('=') {
            Some(kv) => kv,
            None => continue,
        };
        let v = percent_decode(v).ok_or_else(|| ParseError::BadPercentEncoding(k.to_string()))?;
        match k {
            "sni" => sni = v,
            "pbk" => public_key = v,
            "sid" => short_id = v,
            "fp" => fingerprint = v,
            "flow" => flow = v,
            _ => {}
        }
    }

    let (user, protocol, location) = split_fragment(fragment.unwrap_or(""));

    Ok(Link {
        user,
        protocol,
        location,
        host,
        port,
        uuid: userinfo.to_string(),
        sni,
        public_key,
        short_id,
        fingerprint,
        flow,
    })
}

fn split_fragment(fragment: &str) -> (String, String, String) {
    let decoded = percent_decode(fragment).unwrap_or_else(|| fragment.to_string());
    let parts: Vec<&str> = decoded.split('-').collect();
    if parts.len() < 2 {
        return (decoded, String::new(), String::new());
    }
    let n = parts.len();
    (
        parts[..n - 2].join("-"),
        parts[n - 2].to_string(),
        parts[n - 1].to_string(),
    )
}

fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return Some(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let v = (hex_val(hi)? << 4) | hex_val(lo)?;
            out.push(v);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "vless://00000000-0000-4000-8000-000000000001@proxy.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=TEST_PUBLIC_KEY_do_not_use&sid=0000000000000000&type=tcp&headerType=none#user1-home-tokyo";

    #[test]
    fn parses_every_field_sing_box_needs() {
        let link = parse_vless(LINK).expect("valid link");
        assert_eq!(link.uuid, "00000000-0000-4000-8000-000000000001");
        assert_eq!(link.host, "proxy.example.com");
        assert_eq!(link.port, 443);
        assert_eq!(link.sni, "www.example.com");
        assert_eq!(link.public_key, "TEST_PUBLIC_KEY_do_not_use");
        assert_eq!(link.short_id, "0000000000000000");
        assert_eq!(link.fingerprint, "chrome");
        assert_eq!(link.flow, "xtls-rprx-vision");
        assert_eq!(link.protocol, "home");
        assert_eq!(link.location, "tokyo");
        assert_eq!(link.user, "user1");
    }

    #[test]
    fn tag_is_protocol_and_location() {
        assert_eq!(parse_vless(LINK).unwrap().tag(), "home-tokyo");
    }

    #[test]
    fn fragment_without_a_protocol_city_pair_yields_no_location() {
        let uri = "vless://uuid@h:443?sni=x#tokyo";
        let link = parse_vless(uri).unwrap();
        assert_eq!(link.user, "tokyo");
        assert_eq!(link.location, "");
        assert_eq!(link.protocol, "");
    }

    #[test]
    fn a_hyphenated_user_name_keeps_its_dashes() {
        let uri = "vless://uuid@h:443?sni=x#first-last-school-zurich";
        let link = parse_vless(uri).unwrap();
        assert_eq!(link.user, "first-last");
        assert_eq!(link.protocol, "school");
        assert_eq!(link.location, "zurich");
    }

    #[test]
    fn missing_port_defaults_to_443() {
        let link = parse_vless("vless://uuid@host?x=1#a-home-tokyo").unwrap();
        assert_eq!(link.port, 443);
    }

    #[test]
    fn ipv6_host_is_unwrapped() {
        let link = parse_vless("vless://uuid@[2001:db8::1]:8443?sni=x#a-home-tokyo").unwrap();
        assert_eq!(link.host, "2001:db8::1");
        assert_eq!(link.port, 8443);
    }

    #[test]
    fn wrong_scheme_is_rejected() {
        assert_eq!(parse_vless("vmess://x"), Err(ParseError::NotVless));
    }

    #[test]
    fn missing_uuid_is_rejected() {
        assert_eq!(
            parse_vless("vless://@host:443"),
            Err(ParseError::MissingUuid)
        );
    }

    #[test]
    fn bad_port_is_rejected() {
        assert!(matches!(
            parse_vless("vless://uuid@host:notaport"),
            Err(ParseError::BadPort(_))
        ));
    }

    #[test]
    fn percent_encoded_values_are_decoded() {
        let uri = "vless://uuid@h:443?sni=a%2Eb%2Dc#u-home-tokyo";
        assert_eq!(parse_vless(uri).unwrap().sni, "a.b-c");
    }

    #[test]
    fn truncated_percent_escape_is_an_error() {
        assert!(matches!(
            parse_vless("vless://uuid@h:443?sni=bad%"),
            Err(ParseError::BadPercentEncoding(_))
        ));
    }

    #[test]
    fn one_bad_link_does_not_sink_the_session() {
        let session = Session {
            links: vec![
                ServerLink {
                    protocol: "home".into(),
                    location: "tokyo".into(),
                    uri: LINK.into(),
                    ..Default::default()
                },
                ServerLink {
                    protocol: "home".into(),
                    location: "zurich".into(),
                    uri: "not-a-link".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let links = usable_links(&session);
        assert_eq!(links.len(), 1, "the bad link is dropped, the good one kept");
        assert_eq!(links[0].tag(), "home-tokyo");
    }

    #[test]
    fn all_eight_outbounds_parse() {
        let cities = ["tokyo", "melbourne", "singapore", "zurich"];
        let mut links = Vec::new();
        for protocol in ["home", "school"] {
            for city in cities {
                links.push(ServerLink {
                    protocol: protocol.into(),
                    location: city.into(),
                    uri: format!("vless://uuid@h:443?sni=x&pbk=k&sid=s#u-{protocol}-{city}"),
                    ..Default::default()
                });
            }
        }
        let session = Session {
            links,
            ..Default::default()
        };
        let usable = usable_links(&session);
        assert_eq!(usable.len(), 8);
        let tags: Vec<String> = usable.iter().map(Link::tag).collect();
        assert!(tags.contains(&"home-tokyo".to_string()));
        assert!(tags.contains(&"school-zurich".to_string()));
    }

    #[test]
    fn session_serde_round_trip_keeps_field_names() {
        let session = Session {
            user: "user1".into(),
            expires: 1_800_000_000,
            device_limit: 2,
            device_id: "dev-1".into(),
            evicted: Some(ServerDevice {
                id: "dev-0".into(),
                label: "old phone".into(),
                platform: "android".into(),
            }),
            protocols: vec![ServerProtocol {
                slug: "home".into(),
                name: "Home".into(),
            }],
            locations: vec![ServerLocation {
                slug: "tokyo".into(),
                name: "Tokyo".into(),
                emoji: "JP".into(),
            }],
            links: vec![ServerLink {
                protocol: "home".into(),
                location: "tokyo".into(),
                uri: LINK.into(),
            }],
        };
        let json = serde_json::to_string(&session).unwrap();
        assert!(json.contains("\"device_limit\":2"), "{json}");
        assert!(json.contains("\"expires\":1800000000"), "{json}");
        let back: Session = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&back).unwrap(), json);
    }
}
