use std::io::IsTerminal;

use owo_colors::OwoColorize;

pub fn is_tty() -> bool {
    std::io::stdout().is_terminal()
}

pub fn step(msg: impl std::fmt::Display) {
    if is_tty() {
        println!("{} {}", "→".cyan().bold(), msg);
    } else {
        println!("-> {msg}");
    }
}

pub fn ok(msg: impl std::fmt::Display) {
    if is_tty() {
        println!("{} {}", "✓".green().bold(), msg);
    } else {
        println!("ok: {msg}");
    }
}

pub fn warn(msg: impl std::fmt::Display) {
    if is_tty() {
        eprintln!("{} {}", "!".yellow().bold(), msg);
    } else {
        eprintln!("warning: {msg}");
    }
}

pub fn error(msg: impl std::fmt::Display) {
    if is_tty() {
        eprintln!("{} {}", "✗".red().bold(), msg);
    } else {
        eprintln!("error: {msg}");
    }
}

pub fn profile(tag: &str) -> String {
    let (proto, city) = tag.split_once('-').unwrap_or((tag, ""));
    if !is_tty() || city.is_empty() {
        return tag.to_string();
    }
    let colored = match proto {
        "home" => proto.magenta().bold().to_string(),
        "school" => proto.blue().bold().to_string(),
        _ => proto.bold().to_string(),
    };
    format!("{colored}-{city}")
}

pub fn ok_text(msg: impl std::fmt::Display) -> String {
    if is_tty() {
        msg.to_string().green().bold().to_string()
    } else {
        msg.to_string()
    }
}

pub fn warn_text(msg: impl std::fmt::Display) -> String {
    if is_tty() {
        msg.to_string().yellow().to_string()
    } else {
        msg.to_string()
    }
}

pub fn dim(msg: impl std::fmt::Display) -> String {
    if is_tty() {
        msg.to_string().dimmed().to_string()
    } else {
        msg.to_string()
    }
}

pub fn bold(msg: impl std::fmt::Display) -> String {
    if is_tty() {
        msg.to_string().bold().to_string()
    } else {
        msg.to_string()
    }
}

pub fn kv(pairs: &[(&str, String)]) {
    let width = pairs.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    for (k, v) in pairs {
        if is_tty() {
            println!("  {}  {v}", format!("{k:<width$}").dimmed());
        } else {
            println!("  {k:<width$}  {v}");
        }
    }
}

pub struct Spinner {
    inner: Option<indicatif::ProgressBar>,
}

impl Spinner {
    pub fn start(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        if !is_tty() {
            return Self { inner: None };
        }
        let pb = indicatif::ProgressBar::new_spinner();
        pb.enable_steady_tick(std::time::Duration::from_millis(80));
        pb.set_style(
            indicatif::ProgressStyle::with_template("{spinner:.cyan} {msg}")
                .unwrap_or_else(|_| indicatif::ProgressStyle::default_spinner()),
        );
        pb.set_message(msg);
        Self { inner: Some(pb) }
    }

    pub fn finish(self, msg: impl std::fmt::Display) {
        match self.inner {
            Some(pb) => {
                pb.finish_and_clear();
                ok(msg);
            }
            None => ok(msg),
        }
    }

    pub fn finish_warn(self, msg: impl std::fmt::Display) {
        match self.inner {
            Some(pb) => {
                pb.finish_and_clear();
                warn(msg);
            }
            None => warn(msg),
        }
    }

    pub fn clear(self) {
        if let Some(pb) = self.inner {
            pb.finish_and_clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_splits_on_first_dash() {
        assert_eq!(profile("home-tokyo"), "home-tokyo");
        assert_eq!(profile("school-melbourne"), "school-melbourne");
        assert_eq!(profile("proxy"), "proxy");
    }
}
