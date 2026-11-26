use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::config::CLASH_ADDR;
use crate::store;

const PROC_NAME: &str = "sing-box";
const SERVICE: &str = "sing-box";

#[derive(Debug)]
pub enum SbError {
    NotFound,
    Refused(String),
    Io(std::io::Error),
}

impl std::fmt::Display for SbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(
                f,
                "could not find `sing-box` on PATH — install it, or point SING_BOX at the binary"
            ),
            Self::Refused(m) => write!(f, "{m}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SbError {}

impl From<std::io::Error> for SbError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub fn binary() -> Result<PathBuf, SbError> {
    if let Ok(p) = std::env::var("SING_BOX") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
        return Err(SbError::NotFound);
    }
    which(PROC_NAME).ok_or(SbError::NotFound)
}

fn which(name: &str) -> Option<PathBuf> {
    let exe = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(&exe))
        .find(|p| is_executable(p))
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.is_file()
        && p.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

pub fn config_path() -> Option<PathBuf> {
    store::config_dir().map(|d| d.join("sing-box.json"))
}

fn log_path() -> Option<PathBuf> {
    store::config_dir().map(|d| d.join("sing-box.log"))
}

pub fn write_config(cfg: &Value) -> std::io::Result<PathBuf> {
    let path = config_path().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no config directory for this user",
        )
    })?;
    if let Some(dir) = path.parent() {
        store::create_private_dir(dir)?;
    }
    let text = serde_json::to_string_pretty(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    store::write_private(&path, text.as_bytes())?;
    Ok(path)
}

pub fn clear_config() {
    for path in [config_path(), log_path()].into_iter().flatten() {
        let _ = std::fs::remove_file(path);
    }
}

pub fn check_config(path: &Path) -> Result<(), SbError> {
    let bin = binary()?;
    let out = Command::new(bin)
        .arg("check")
        .arg("-c")
        .arg(path)
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(SbError::Refused(format!(
            "sing-box rejected the config:\n{}",
            stderr.trim()
        )))
    }
}

pub fn api_alive() -> bool {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(2)))
        .build()
        .new_agent()
        .get(&format!("http://{CLASH_ADDR}/version"))
        .call()
        .is_ok()
}

pub fn current_selection() -> Option<String> {
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(2)))
        .build()
        .new_agent();
    let res = agent
        .get(&format!("http://{CLASH_ADDR}/proxies/proxy"))
        .call()
        .ok()?;
    let text = res.into_body().read_to_string().ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    v.get("now").and_then(Value::as_str).map(str::to_string)
}

pub fn select(member: &str) -> Result<(), SbError> {
    if let Ok(bin) = binary() {
        let ok = Command::new(bin)
            .args([
                "api",
                "--url",
                &format!("http://{CLASH_ADDR}"),
                "group",
                "select",
                "proxy",
                member,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Ok(());
        }
    }

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(5)))
        .build()
        .new_agent();
    let res = agent
        .put(&format!("http://{CLASH_ADDR}/proxies/proxy"))
        .header("content-type", "application/json")
        .send_json(serde_json::json!({ "name": member }));
    match res {
        Ok(_) => Ok(()),
        Err(e) => Err(SbError::Refused(format!(
            "the running sing-box would not switch to `{member}`: {e}"
        ))),
    }
}

pub fn start_detached(config: &Path) -> Result<(), SbError> {
    if cfg!(windows) {
        let bin = binary()?;
        let child = Command::new(bin)
            .arg("run")
            .arg("-c")
            .arg(config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        std::mem::forget(child);
        return Ok(());
    }

    if service_available() {
        return start_service();
    }

    let bin = binary()?;
    let open_log = || -> Stdio {
        match &log_path() {
            Some(p) => {
                let mut opts = std::fs::OpenOptions::new();
                opts.create(true).append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                match opts.open(p) {
                    Ok(f) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
                        }
                        Stdio::from(f)
                    }
                    Err(_) => Stdio::null(),
                }
            }
            None => Stdio::null(),
        }
    };
    let out = open_log();
    let err = open_log();

    let mut cmd = elevated(
        &bin,
        &[OsStr::new("run"), OsStr::new("-c"), config.as_os_str()],
    )?;
    cmd.stdout(out).stderr(err).stdin(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let child = cmd.spawn()?;
    std::mem::forget(child);
    Ok(())
}

enum Privilege {
    Root,
    Elevator(&'static str),
}

fn privilege() -> Result<Privilege, SbError> {
    if nix_is_root() {
        return Ok(Privilege::Root);
    }
    if which("doas").is_some() {
        return Ok(Privilege::Elevator("doas"));
    }
    if which("sudo").is_some() {
        return Ok(Privilege::Elevator("sudo"));
    }
    Err(SbError::Refused(
        "this needs root, and neither doas nor sudo is installed".into(),
    ))
}

fn elevated(bin: &Path, args: &[&std::ffi::OsStr]) -> Result<Command, SbError> {
    let mut cmd = match privilege()? {
        Privilege::Root => Command::new(bin),
        Privilege::Elevator(tool) => {
            let mut c = Command::new(tool);
            c.arg(bin);
            c
        }
    };
    cmd.args(args);
    Ok(cmd)
}

#[cfg(unix)]
fn nix_is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn nix_is_root() -> bool {
    false
}

fn service_tool() -> Option<&'static str> {
    if which("rc-service").is_some() && std::path::Path::new("/etc/init.d/sing-box").exists() {
        return Some("rc-service");
    }
    if which("systemctl").is_some()
        && std::path::Path::new("/etc/systemd/system/sing-box.service").exists()
    {
        return Some("systemctl");
    }
    None
}

fn service_available() -> bool {
    service_tool().is_some()
}

fn start_service() -> Result<(), SbError> {
    let tool = service_tool()
        .ok_or_else(|| SbError::Refused("no sing-box service is installed".into()))?;
    run_privileged(&[tool, SERVICE, "start"])
        .map_err(|e| SbError::Refused(format!("could not start the sing-box service: {e}")))
}

pub fn stop() -> Result<(), SbError> {
    if cfg!(windows) {
        let status = Command::new("taskkill")
            .args(["/IM", "sing-box.exe", "/F"])
            .status()?;
        return if status.success() {
            Ok(())
        } else {
            Err(SbError::Refused("could not stop sing-box".into()))
        };
    }

    if let Some(tool) = service_tool() {
        return run_privileged(&[tool, SERVICE, "stop"]);
    }

    let (cmd, args): (&str, &[&str]) = ("pkill", &["-x", PROC_NAME]);
    match run_privileged_raw(cmd, args)? {
        0 | 1 => Ok(()),
        code => Err(SbError::Refused(format!(
            "`pkill -x {PROC_NAME}` failed with exit code {code}"
        ))),
    }
}

fn run_privileged(args: &[&str]) -> Result<(), SbError> {
    match run_privileged_raw(args[0], &args[1..])? {
        0 => Ok(()),
        _ => Err(SbError::Refused(format!("`{}` failed", args.join(" ")))),
    }
}

fn run_privileged_raw(bin: &str, args: &[&str]) -> Result<i32, SbError> {
    let mut cmd = match privilege()? {
        Privilege::Root => Command::new(bin),
        Privilege::Elevator(tool) => {
            let mut c = Command::new(tool);
            c.arg(bin);
            c
        }
    };
    let status = cmd.args(args).status()?;
    Ok(status.code().unwrap_or(-1))
}

pub fn wait_api(timeout: std::time::Duration) -> bool {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    while start.elapsed() < timeout {
        if api_alive() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    api_alive()
}
