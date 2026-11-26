use serde_json::{Value, json};

use crate::api::Link;

const TUN_NAME: &str = "singtun";
pub const CLASH_ADDR: &str = "127.0.0.1:9090";

// The tailnet's magic-DNS suffix, which must bypass the tunnel or NetBird and
// the LAN break behind it. It names a private domain owned by whoever deploys
// this, so it is a compile-time setting rather than a literal: set
// NOVA_LOCAL_DOMAIN when building. The default is a placeholder that resolves
// nowhere.
const LOCAL_DOMAIN: &str = match option_env!("NOVA_LOCAL_DOMAIN") {
    Some(v) => v,
    None => "internal.example",
};

const LOCAL_SUFFIXES: [&str; 4] = [LOCAL_DOMAIN, ".lan", ".local", ".home.arpa"];

pub fn render(links: &[Link], selected: Option<&str>) -> Value {
    let tags: Vec<String> = links.iter().map(Link::tag).collect();
    let default = selected
        .filter(|s| tags.iter().any(|t| t == *s))
        .map(str::to_string)
        .or_else(|| tags.first().cloned())
        .unwrap_or_else(|| "proxy".to_string());

    let mut outbounds: Vec<Value> = Vec::with_capacity(links.len() + 2);
    outbounds.push(json!({
        "type": "selector",
        "tag": "proxy",
        "outbounds": tags,
        "default": default,
        "interrupt_exist_connections": true,
    }));
    outbounds.extend(links.iter().map(outbound));
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    json!({
        "log": { "level": "warn" },
        "dns": dns(),
        "inbounds": inbounds(),
        "outbounds": outbounds,
        "route": route(),
        "experimental": {
            "clash_api": {
                "external_controller": CLASH_ADDR,
            }
        },
    })
}

fn outbound(link: &Link) -> Value {
    let mut ob = json!({
        "type": "vless",
        "tag": link.tag(),
        "server": link.host,
        "server_port": link.port,
        "uuid": link.uuid,
        "packet_encoding": "xudp",
        "tls": {
            "enabled": true,
            "server_name": link.sni,
            "utls": {
                "enabled": true,
                "fingerprint": if link.fingerprint.is_empty() { "chrome" } else { &link.fingerprint },
            },
            "reality": {
                "enabled": true,
                "public_key": link.public_key,
                "short_id": link.short_id,
            },
        },
    });
    if !link.flow.is_empty() {
        ob["flow"] = json!(link.flow);
    }
    ob
}

fn inbounds() -> Value {
    json!([
        {
            "type": "tun",
            "tag": "tun-in",
            "interface_name": TUN_NAME,
            "address": ["172.19.0.1/30"],
            "mtu": 1400,
            "auto_route": true,
            "strict_route": false,
            "stack": "system",
            "route_exclude_address": [
                "100.64.0.0/10",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ],
        }
    ])
}

fn dns() -> Value {
    json!({
        "servers": [
            { "type": "local", "tag": "local" },
            { "type": "https", "tag": "quad9", "server": "9.9.9.9", "detour": "proxy" },
            { "type": "https", "tag": "quad9-alt", "server": "149.112.112.112", "detour": "proxy" },
        ],
        "rules": [
            {
                "domain_suffix": LOCAL_SUFFIXES,
                "action": "route",
                "server": "local",
            },
            {
                "action": "evaluate",
                "server": "local",
                "tag": "sys",
            },
            {
                "match_response": "sys",
                "response_rcode": "NOERROR",
                "action": "respond",
            },
        ],
        "final": "quad9",
        "strategy": "ipv4_only",
    })
}

fn route() -> Value {
    json!({
        "auto_detect_interface": true,
        "default_domain_resolver": "local",
        "rules": [
            { "action": "sniff" },
            {
                "ip_cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                "action": "route",
                "outbound": "direct",
            },
            {
                "ip_cidr": ["100.64.0.0/10"],
                "action": "route",
                "outbound": "direct",
            },
            { "protocol": "dns", "action": "hijack-dns" },
            { "ip_is_private": true, "action": "route", "outbound": "direct" },
        ],
        "final": "proxy",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::parse_vless;

    fn link(protocol: &str, city: &str) -> Link {
        parse_vless(&format!(
            "vless://00000000-0000-4000-8000-000000000001@h.example:443?sni=s.example&pbk=TESTKEY&sid=0000&fp=chrome&flow=xtls-rprx-vision#u-{protocol}-{city}"
        ))
        .unwrap()
    }

    fn eight() -> Vec<Link> {
        let mut v = Vec::new();
        for p in ["home", "school"] {
            for c in ["tokyo", "melbourne", "singapore", "zurich"] {
                v.push(link(p, c));
            }
        }
        v
    }

    #[test]
    fn selector_fronts_every_outbound() {
        let cfg = render(&eight(), None);
        let obs = cfg["outbounds"].as_array().unwrap();
        let selector = &obs[0];
        assert_eq!(selector["type"], "selector");
        assert_eq!(selector["tag"], "proxy");
        assert_eq!(selector["outbounds"].as_array().unwrap().len(), 8);
        assert_eq!(selector["interrupt_exist_connections"], true);
        assert_eq!(obs.len(), 10);
        assert_eq!(obs[9]["tag"], "direct");
    }

    #[test]
    fn default_is_the_requested_selection() {
        let cfg = render(&eight(), Some("school-zurich"));
        assert_eq!(cfg["outbounds"][0]["default"], "school-zurich");
    }

    #[test]
    fn unknown_selection_falls_back_to_first() {
        let cfg = render(&eight(), Some("home-mars"));
        assert_eq!(cfg["outbounds"][0]["default"], "home-tokyo");
    }

    #[test]
    fn empty_links_still_produces_a_config() {
        let cfg = render(&[], None);
        assert_eq!(
            cfg["outbounds"][0]["outbounds"].as_array().unwrap().len(),
            0
        );
        assert_eq!(cfg["route"]["final"], "proxy");
    }

    #[test]
    fn vless_outbound_carries_reality_and_utls() {
        let cfg = render(&eight(), None);
        let ob = &cfg["outbounds"][1];
        assert_eq!(ob["type"], "vless");
        assert_eq!(ob["uuid"], "00000000-0000-4000-8000-000000000001");
        assert_eq!(ob["server_port"], 443);
        assert_eq!(ob["flow"], "xtls-rprx-vision");
        assert_eq!(ob["tls"]["server_name"], "s.example");
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");
        assert_eq!(ob["tls"]["reality"]["public_key"], "TESTKEY");
        assert_eq!(ob["tls"]["reality"]["short_id"], "0000");
    }

    #[test]
    fn empty_flow_is_omitted() {
        let l = parse_vless(
            "vless://00000000-0000-4000-8000-000000000001@h.example:443?sni=s#u-home-tokyo",
        )
        .unwrap();
        let cfg = render(&[l], None);
        assert!(cfg["outbounds"][1].get("flow").is_none());
    }

    #[test]
    fn tailnet_and_lan_are_direct() {
        let cfg = render(&eight(), None);
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let has = |out: &str, cidr: &str| {
            rules.iter().any(|r| {
                r["outbound"] == out
                    && r["ip_cidr"]
                        .as_array()
                        .map(|a| a.iter().any(|v| v == cidr))
                        .unwrap_or(false)
            })
        };
        assert!(
            has("direct", "100.64.0.0/10"),
            "tailnet must bypass the tunnel"
        );
        assert!(
            has("direct", "192.168.0.0/16"),
            "LAN must bypass the tunnel"
        );
        assert_eq!(cfg["route"]["final"], "proxy");
    }

    #[test]
    fn clash_api_is_on_loopback() {
        let cfg = render(&eight(), None);
        assert_eq!(
            cfg["experimental"]["clash_api"]["external_controller"],
            "127.0.0.1:9090"
        );
    }

    #[test]
    fn local_suffixes_resolve_through_system_resolver() {
        let cfg = render(&eight(), None);
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        let suffix_rule = dns_rules
            .iter()
            .find(|r| r.get("domain_suffix").is_some())
            .expect("a local-suffix DNS rule");
        assert_eq!(suffix_rule["server"], "local");
        assert!(
            suffix_rule["domain_suffix"]
                .as_array()
                .unwrap()
                .contains(&json!(LOCAL_DOMAIN))
        );
        assert_eq!(cfg["dns"]["final"], "quad9");
    }

    #[test]
    fn output_is_valid_json_roundtrip() {
        let cfg = render(&eight(), None);
        let text = serde_json::to_string_pretty(&cfg).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, cfg);
    }
}
