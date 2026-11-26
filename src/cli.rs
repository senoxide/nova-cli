use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "nova",
    version,
    about = "Client for the kurobako protocol",
    long_about = "Connect to kurobako, switch profiles live, and check the tunnel.\n\n\
                  Run `nova login` once with the token you were given, then use\n\
                  `nova connect <protocol> <city>` or `nova switch` to move between\n\
                  profiles without dropping the tunnel.",
    propagate_version = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    Login {
        #[arg(long)]
        token: Option<String>,
    },

    #[command(visible_alias = "up")]
    Connect {
        protocol: Option<String>,
        city: Option<String>,
    },

    #[command(visible_alias = "sw")]
    Switch {
        protocol: Option<String>,
        city: Option<String>,
    },

    Status,

    #[command(visible_alias = "none")]
    Down {
        #[arg(long)]
        logout: bool,
    },

    Logout,
}
