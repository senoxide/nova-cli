mod api;
mod cli;
mod config;
mod net;
mod sb;
mod store;
mod ui;

use std::process::ExitCode;

use clap::Parser;

use api::{Link, Session};
use cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        None => run_status(),
        Some(Command::Login { token }) => run_login(token),
        Some(Command::Connect { protocol, city }) => run_connect(protocol, city),
        Some(Command::Switch { protocol, city }) => run_switch(protocol, city),
        Some(Command::Status) => run_status(),
        Some(Command::Down { logout }) => run_down(logout),
        Some(Command::Logout) => run_logout(),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail::Msg(m)) => {
            ui::error(m);
            ExitCode::FAILURE
        }
    }
}

enum Fail {
    Msg(String),
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Msg(m) => f.write_str(m),
        }
    }
}

struct Fetched {
    session: Session,
    from_cache: bool,
}

impl From<sb::SbError> for Fail {
    fn from(e: sb::SbError) -> Self {
        Fail::Msg(e.to_string())
    }
}

impl From<net::FetchError> for Fail {
    fn from(e: net::FetchError) -> Self {
        Fail::Msg(e.to_string())
    }
}

impl From<std::io::Error> for Fail {
    fn from(e: std::io::Error) -> Self {
        Fail::Msg(e.to_string())
    }
}

fn fail(msg: impl Into<String>) -> Fail {
    Fail::Msg(msg.into())
}

fn run_login(token: Option<String>) -> Result<(), Fail> {
    let token = match token {
        Some(t) => t,
        None => prompt_token()?,
    };
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err(fail("no token given"));
    }

    if let Some(existing) = store::load()
        && existing.token == token
        && !existing.device_id.is_empty()
    {
        ui::ok(format!("already logged in as {}", ui::bold(&existing.user)));
        return Ok(());
    }

    ui::step("contacting the server");
    let session = net::login(&token, &net::device_label(), &net::platform_label())?;

    if let Some(evicted) = &session.evicted {
        let label = if evicted.label.is_empty() {
            evicted.id.clone()
        } else {
            evicted.label.clone()
        };
        ui::warn(format!(
            "this bumped another device off the account: {} ({})",
            label, evicted.platform
        ));
    }

    let creds = store::Credentials {
        token,
        user: session.user.clone(),
        device_id: session.device_id.clone(),
        expires: session.expires,
        device_limit: session.device_limit,
    };
    store::save(&creds)?;

    if let Err(e) = store::save_session(&session) {
        ui::warn(format!("could not save the profile cache: {e}"));
    }

    ui::ok(format!(
        "logged in as {} — session expires {}",
        ui::bold(&session.user),
        store::expiry_label(session.expires)
    ));
    let n = api::usable_links(&session).len();
    ui::kv(&[
        ("profiles", format!("{n} available")),
        ("devices", format!("1 of {}", session.device_limit)),
    ]);
    Ok(())
}

fn prompt_token() -> Result<String, Fail> {
    let ans = inquire::Password::new("Paste your token")
        .without_confirmation()
        .prompt()
        .map_err(|e| fail(format!("no token entered: {e}")))?;
    Ok(ans)
}

fn run_connect(protocol: Option<String>, city: Option<String>) -> Result<(), Fail> {
    let creds = require_login()?;
    let Fetched {
        session,
        from_cache,
    } = fetch_session(&creds)?;
    if from_cache {
        ui::warn("could not reach the server — using the saved profiles from your last login");
    }
    let links = api::usable_links(&session);
    if links.is_empty() {
        return Err(fail(
            "the server returned no usable profiles — try `nova login` again",
        ));
    }

    let (protocol, city) = resolve_target(&session, protocol, city)?;
    let member = format!("{protocol}-{city}");
    if !links.iter().any(|l| l.tag() == member) {
        return Err(fail(format!("no profile named `{member}`")));
    }

    if sb::api_alive() {
        apply_selection(&member)?;
        persist_selection(&protocol, &city);
        ui::ok(format!("now on {}", ui::profile(&member)));
        confirm_exit();
        return Ok(());
    }

    let cfg = config::render(&links, Some(&member));
    let path = sb::write_config(&cfg)?;

    let sp = ui::Spinner::start("validating config");
    match sb::check_config(&path) {
        Ok(()) => sp.finish("config is valid"),
        Err(e) => {
            sp.clear();
            return Err(Fail::Msg(e.to_string()));
        }
    }

    let sp = ui::Spinner::start("starting the tunnel");
    sb::start_detached(&path)?;
    if !sb::wait_api(std::time::Duration::from_secs(15)) {
        sp.clear();
        return Err(Fail::Msg(
            "sing-box started but its API never answered — check the log in the config directory"
                .into(),
        ));
    }
    sp.finish("tunnel is up");

    apply_selection(&member)?;
    persist_selection(&protocol, &city);
    ui::ok(format!("now on {}", ui::profile(&member)));
    confirm_exit();
    Ok(())
}

fn run_switch(protocol: Option<String>, city: Option<String>) -> Result<(), Fail> {
    if !sb::api_alive() {
        return Err(fail(
            "the tunnel is not running — use `nova connect` to start it",
        ));
    }
    let creds = require_login()?;
    let fetched = fetch_session(&creds);
    let (protocol, city) = match &fetched {
        Ok(f) => resolve_target(&f.session, protocol, city)?,
        Err(e) => {
            ui::warn(format!(
                "could not refresh profiles ({e}); using the live config"
            ));
            let current = sb::current_selection().and_then(|t| {
                t.split_once('-')
                    .map(|(p, c)| (p.to_string(), c.to_string()))
            });
            resolve_pair_generic(protocol, city, current)?
        }
    };

    let member = format!("{protocol}-{city}");
    apply_selection(&member)?;
    persist_selection(&protocol, &city);
    ui::ok(format!("switched to {}", ui::profile(&member)));
    Ok(())
}

fn apply_selection(member: &str) -> Result<(), Fail> {
    sb::select(member)?;
    match sb::current_selection() {
        Some(now) if now == member => Ok(()),
        Some(now) => Err(fail(format!(
            "asked to switch to `{member}` but the tunnel is on `{now}`"
        ))),
        None => Err(fail(
            "switched, but could not confirm the current profile (API went away)",
        )),
    }
}

fn run_status() -> Result<(), Fail> {
    let creds = store::load();

    println!("{}", ui::bold("nova"));
    println!();

    let mut pairs: Vec<(&str, String)> = Vec::new();
    if sb::api_alive() {
        let now = sb::current_selection().unwrap_or_else(|| "unknown".into());
        pairs.push(("tunnel", ui::ok_text("up")));
        pairs.push(("profile", ui::profile(&now)));
    } else {
        pairs.push(("tunnel", ui::dim("down (direct connection)")));
    }

    match sb::binary() {
        Ok(p) => pairs.push(("sing-box", p.display().to_string())),
        Err(_) => pairs.push(("sing-box", ui::warn_text("not found on PATH"))),
    }

    match &creds {
        Some(c) if !c.token.is_empty() => {
            pairs.push(("user", ui::bold(&c.user)));
            let expiry = store::expiry_label(c.expires);
            pairs.push((
                "session",
                if expiry == "expired" {
                    ui::warn_text(format!("expired ({expiry})"))
                } else {
                    format!("expires {expiry}")
                },
            ));
        }
        _ => pairs.push(("user", ui::dim("not logged in — run `nova login`"))),
    }

    ui::kv(&pairs);

    if sb::api_alive() {
        println!();
        confirm_exit();
    }
    Ok(())
}

fn run_down(logout: bool) -> Result<(), Fail> {
    let was_up = sb::api_alive();
    let sp = ui::Spinner::start("stopping the tunnel");
    match sb::stop() {
        Ok(()) if was_up => sp.finish("tunnel stopped — direct connection restored"),
        Ok(()) => sp.finish_warn("nothing was running"),
        Err(e) => {
            sp.clear();
            return Err(Fail::Msg(e.to_string()));
        }
    }
    if logout {
        run_logout()?;
    }
    Ok(())
}

fn run_logout() -> Result<(), Fail> {
    let Some(creds) = store::load() else {
        ui::warn("not logged in on this machine");
        return Ok(());
    };
    if !creds.token.is_empty() && !creds.device_id.is_empty() {
        match net::logout(&creds.token, &creds.device_id) {
            Ok(()) => ui::ok("released this device from the server"),
            Err(e) => ui::warn(format!(
                "could not reach the server to release the device: {e}"
            )),
        }
    }
    store::clear()?;
    sb::clear_config();
    ui::ok("token removed from this machine");
    Ok(())
}

fn state_path() -> Option<std::path::PathBuf> {
    store::config_dir().map(|d| d.join("state.json"))
}

fn persist_selection(protocol: &str, city: &str) {
    if let Some(path) = state_path() {
        let body = serde_json::json!({ "protocol": protocol, "city": city });
        if let Ok(text) = serde_json::to_string_pretty(&body) {
            let _ = std::fs::write(path, text);
        }
    }
}

fn last_selection() -> Option<(String, String)> {
    let path = state_path()?;
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    Some((
        v.get("protocol")?.as_str()?.to_string(),
        v.get("city")?.as_str()?.to_string(),
    ))
}

fn require_login() -> Result<store::Credentials, Fail> {
    match store::load() {
        Some(c) if !c.token.is_empty() => Ok(c),
        _ => Err(fail("not logged in — run `nova login` first")),
    }
}

fn fetch_session(creds: &store::Credentials) -> Result<Fetched, Fail> {
    match net::fetch_configs(&creds.token) {
        Ok(session) => {
            // Cache on every successful fetch, not only at login: a later run
            // on a network that inspects HTTPS then has something to fall back
            // to. A write failure is not fatal — the session in hand is good.
            let _ = store::save_session(&session);
            Ok(Fetched {
                session,
                from_cache: false,
            })
        }
        Err(e) => fallback_or_error(e, store::load_session()),
    }
}

fn fallback_or_error(err: net::FetchError, cached: Option<Session>) -> Result<Fetched, Fail> {
    match &err {
        net::FetchError::Server { status, .. } if *status == 401 || *status == 403 => Err(fail(
            "the server rejected the stored token — run `nova login` again",
        )),
        net::FetchError::Tls(_) | net::FetchError::Network(_) => {
            if let Some(s) = cached
                && store::session_is_fresh(&s)
            {
                Ok(Fetched {
                    session: s,
                    from_cache: true,
                })
            } else {
                Err(Fail::Msg(cacheless_message(&err)))
            }
        }
        net::FetchError::Server { .. } => Err(Fail::Msg(err.to_string())),
    }
}

fn cacheless_message(e: &net::FetchError) -> String {
    let mut m = e.to_string();
    if matches!(e, net::FetchError::Tls(_)) {
        m.push_str("\n  Log in once from home or a phone hotspot first — those networks do not intercept HTTPS — then `nova connect` will work here from the saved profile.");
    }
    m
}

fn resolve_target(
    session: &Session,
    protocol: Option<String>,
    city: Option<String>,
) -> Result<(String, String), Fail> {
    let links = api::usable_links(session);
    let protocols = protocol_slugs(&links);
    let cities = city_slugs(&links);

    match (protocol, city) {
        (Some(p), Some(c)) => Ok((p, c)),
        (Some(p), None) => {
            let last = last_selection().map(|(_, c)| c);
            let c = cities
                .iter()
                .find(|c| Some(*c) == last.as_ref())
                .cloned()
                .or_else(|| cities.first().cloned())
                .ok_or_else(|| fail("no cities available"))?;
            Ok((p, c))
        }
        (None, Some(c)) => {
            if cities.contains(&c) {
                let p = last_selection()
                    .map(|(p, _)| p)
                    .filter(|p| protocols.contains(p))
                    .or_else(|| protocols.first().cloned())
                    .unwrap_or_else(|| "home".into());
                Ok((p, c))
            } else if protocols.contains(&c) {
                Ok((c, cities.first().cloned().unwrap_or_else(|| "tokyo".into())))
            } else {
                Err(fail(format!("`{c}` is not a protocol or a city")))
            }
        }
        (None, None) => pick_interactively(session),
    }
}

fn resolve_pair_generic(
    protocol: Option<String>,
    city: Option<String>,
    current: Option<(String, String)>,
) -> Result<(String, String), Fail> {
    match (protocol, city) {
        (Some(p), Some(c)) => Ok((p, c)),
        (Some(p), None) => {
            let c = current.map(|(_, c)| c).unwrap_or_else(|| "tokyo".into());
            Ok((p, c))
        }
        (None, Some(c)) => {
            let p = current.map(|(p, _)| p).unwrap_or_else(|| "home".into());
            Ok((p, c))
        }
        (None, None) => Err(fail(
            "give a protocol and a city, or run `nova switch` bare to pick",
        )),
    }
}

#[derive(Clone)]
struct Choice {
    slug: String,
    label: String,
}

impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

fn pick_interactively(session: &Session) -> Result<(String, String), Fail> {
    let links = api::usable_links(session);
    let protocols = protocol_slugs(&links);
    let default_proto = last_selection()
        .map(|(p, _)| p)
        .filter(|p| protocols.contains(p))
        .or_else(|| protocols.first().cloned());

    let proto_choices: Vec<Choice> = protocols
        .iter()
        .map(|slug| Choice {
            slug: slug.clone(),
            label: session.protocol_name(slug),
        })
        .collect();

    let proto = inquire::Select::new("Protocol", proto_choices)
        .with_starting_cursor(
            default_proto
                .as_ref()
                .and_then(|d| protocols.iter().position(|p| p == d))
                .unwrap_or(0),
        )
        .prompt()
        .map_err(|e| fail(format!("selection cancelled: {e}")))?
        .slug;

    let city_choices: Vec<Choice> = links
        .iter()
        .filter(|l| l.protocol == proto)
        .map(|l| Choice {
            slug: l.location.clone(),
            label: session.location_label(&l.location),
        })
        .collect();
    let city = inquire::Select::new("City", city_choices)
        .prompt()
        .map_err(|e| fail(format!("selection cancelled: {e}")))?
        .slug;

    Ok((proto, city))
}

fn protocol_slugs(links: &[Link]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in links {
        if !l.protocol.is_empty() && !out.contains(&l.protocol) {
            out.push(l.protocol.clone());
        }
    }
    out
}

fn city_slugs(links: &[Link]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for l in links {
        if !l.location.is_empty() && !out.contains(&l.location) {
            out.push(l.location.clone());
        }
    }
    out
}

fn confirm_exit() {
    if !ui::is_tty() {
        return;
    }
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .build()
        .new_agent();
    if let Ok(res) = agent.get("https://am.i.mullvad.net/connected").call()
        && let Ok(text) = res.into_body().read_to_string()
    {
        let line = text.lines().next().unwrap_or("").trim();
        if !line.is_empty() {
            ui::kv(&[("exit", line.to_string())]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now_unix() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn fresh_session() -> Session {
        Session {
            user: "user1".into(),
            expires: now_unix() + 3600,
            device_limit: 2,
            device_id: "dev-1".into(),
            links: vec![api::ServerLink {
                protocol: "home".into(),
                location: "tokyo".into(),
                uri: "vless://00000000-0000-4000-8000-000000000001@proxy.example.com:443?sni=www.example.com#user1-home-tokyo".into(),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn tls_failure_with_fresh_cache_uses_cache() {
        let got = fallback_or_error(
            net::FetchError::Tls("UnknownIssuer".into()),
            Some(fresh_session()),
        )
        .ok()
        .expect("a fresh cache should stand in for the failed fetch");
        assert!(got.from_cache);
        assert_eq!(got.session.user, "user1");
        assert_eq!(got.session.device_id, "dev-1");
        assert_eq!(got.session.links.len(), 1);
        assert_eq!(got.session.links[0].location, "tokyo");
    }

    #[test]
    fn tls_failure_without_cache_mentions_hotspot() {
        let msg = cacheless_message(&net::FetchError::Tls("UnknownIssuer".into()));
        assert!(msg.contains("hotspot"), "{msg}");
    }

    #[test]
    fn network_failure_without_cache_omits_hotspot() {
        let msg = cacheless_message(&net::FetchError::Network("connection refused".into()));
        assert!(!msg.contains("hotspot"), "{msg}");
        assert!(msg.contains("connection refused"), "{msg}");
    }

    #[test]
    fn expired_cache_is_ignored() {
        let stale = Session {
            expires: now_unix() - 10,
            ..fresh_session()
        };
        let err = fallback_or_error(net::FetchError::Tls("UnknownIssuer".into()), Some(stale))
            .err()
            .expect("a stale cache must not be used");
        let msg = err.to_string();
        assert!(msg.contains("UnknownIssuer"), "original detail kept: {msg}");
        assert!(
            !msg.contains("saved profiles"),
            "must not claim the cache was used: {msg}"
        );
    }

    #[test]
    fn server_401_keeps_relogin_message() {
        const RELOGIN: &str = "the server rejected the stored token — run `nova login` again";

        for status in [401, 403] {
            let err = fallback_or_error(
                net::FetchError::Server {
                    status,
                    message: format!("server returned HTTP {status}"),
                },
                Some(fresh_session()),
            )
            .err()
            .expect("401/403 is fatal even with a cache");
            assert_eq!(err.to_string(), RELOGIN);
        }

        let err = fallback_or_error(
            net::FetchError::Server {
                status: 500,
                message: "boom".into(),
            },
            Some(fresh_session()),
        )
        .err()
        .expect("500 is an error, not a cache fallback");
        let msg = err.to_string();
        assert!(msg.contains("boom"), "{msg}");
        assert!(!msg.contains(RELOGIN), "{msg}");
    }
}
