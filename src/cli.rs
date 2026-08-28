use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "prowl",
    version,
    about = "Offensive framework for the Android IPC attack surface, driven over adb",
    long_about = "prowl enumerates the exported components of a target app and drives am and content \
commands against the ones an unprivileged app can actually reach, correlating every crash with the \
input that caused it. Use it only against apps you own or are authorised to test."
)]
pub struct Cli {
    #[arg(long, global = true, value_name = "SERIAL")]
    pub serial: Option<String>,

    #[arg(long, global = true, value_name = "PATH")]
    pub adb: Option<String>,

    #[arg(long, global = true, default_value_t = 6.0, value_name = "PER_SEC")]
    pub rate: f64,

    #[arg(long, global = true, default_value_t = 1, value_name = "N")]
    pub concurrency: usize,

    #[arg(long, global = true, default_value_t = 600, value_name = "MS")]
    pub settle_ms: u64,

    #[arg(long, global = true, default_value_t = 40, value_name = "N")]
    pub iterations: u64,

    #[arg(long, global = true, default_value_t = 1, value_name = "SEED")]
    pub seed: u64,

    #[arg(long = "authority", global = true, value_name = "AUTHORITY")]
    pub authorities: Vec<String>,

    #[arg(long = "action", global = true, value_name = "ACTION")]
    pub actions: Vec<String>,

    #[arg(long, global = true)]
    pub aggressive: bool,

    #[arg(long, global = true, value_name = "FILE")]
    pub session: Option<PathBuf>,

    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    Enumerate(Target),
    Providers(Target),
    IntentFuzz(Target),
    Deeplinks(Target),
    Broadcast(Target),
    Leaks(Target),
    Chain(Target),
    Session(SessionArgs),
    Modules,
}

#[derive(Args, Debug)]
pub struct Target {
    #[arg(long, short)]
    pub package: String,
}

#[derive(Args, Debug)]
pub struct SessionArgs {
    #[arg(value_name = "FILE")]
    pub path: PathBuf,
}
