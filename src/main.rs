use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use clap::Parser;

use prowl::adb::Adb;
use prowl::cli::{Cli, Command};
use prowl::module::{Limits, ModuleOptions, Phase};
use prowl::modules;
use prowl::orchestrator::{Orchestrator, RunConfig};
use prowl::report::Report;
use prowl::session::Session;
use prowl::surface::Surface;

fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Command::Modules => {
            print_modules();
            return Ok(());
        }
        Command::Session(args) => return show_session(&args.path, cli.json),
        _ => {}
    }

    let mut adb = Adb::locate(cli.adb.as_deref(), cli.serial.clone()).context("locating adb")?;
    adb.resolve_device().context("selecting a target device")?;
    let device = adb.serial().map(str::to_string);

    let config = RunConfig {
        limits: Limits {
            rate_per_sec: cli.rate,
            concurrency: cli.concurrency,
        },
        settle: Duration::from_millis(cli.settle_ms),
        options: ModuleOptions {
            iterations: cli.iterations,
            seed: cli.seed,
            authorities: cli.authorities.clone(),
            actions: cli.actions.clone(),
            aggressive: cli.aggressive,
            only_reachable: true,
        },
    };
    let (module_name, package, is_chain) = plan(&cli)?;

    let orch = Orchestrator::new(adb);

    let mut session = match &cli.session {
        Some(path) => Some(Session::load_or_new(path, &package, device.clone())?),
        None => None,
    };
    let known = session.as_ref().and_then(|s| s.surface.clone());

    let outcome = if is_chain {
        orch.chain(&package, &config)?
    } else {
        orch.run(module_name, &package, &config, known)?
    };

    emit(&outcome.report, cli.json)?;

    if let (Some(session), Some(path)) = (session.as_mut(), cli.session.as_ref()) {
        session.absorb(&outcome.report);
        if let Some(surface) = outcome.surface {
            session.set_surface(surface);
        }
        session.save(path)?;
        eprintln!("session written to {}", path.display());
    }

    Ok(())
}

fn plan(cli: &Cli) -> Result<(&'static str, String, bool)> {
    let result = match &cli.command {
        Command::Enumerate(target) => ("enumerate", target.package.clone(), false),
        Command::Providers(target) => ("providers", target.package.clone(), false),
        Command::IntentFuzz(target) => ("intent-fuzz", target.package.clone(), false),
        Command::Deeplinks(target) => ("deeplinks", target.package.clone(), false),
        Command::Broadcast(target) => ("broadcast", target.package.clone(), false),
        Command::Leaks(target) => ("leaks", target.package.clone(), false),
        Command::Chain(target) => ("chain", target.package.clone(), true),
        Command::Modules | Command::Session(_) => {
            return Err(anyhow!("no target for this command"))
        }
    };
    Ok(result)
}

fn emit(report: &Report, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        print!("{}", report.render_text());
        if let Some(surface) = &report.surface {
            print!("{}", render_surface(surface));
        }
    }
    Ok(())
}

fn render_surface(surface: &Surface) -> String {
    let mut out = String::from("\ncomponents\n");
    for component in &surface.components {
        let _ = writeln!(
            out,
            "  {:8}  exported={:<5} reachable={:<5}  {}",
            component.kind.label(),
            component.exported,
            component.reachable,
            component.qualified_name(&surface.package)
        );
    }
    let links = surface.deeplinks();
    if !links.is_empty() {
        out.push_str("deeplinks\n");
        for link in links {
            let _ = writeln!(
                out,
                "  {}://{}{}  -> {}",
                link.scheme,
                link.host.as_deref().unwrap_or("*"),
                link.path.as_deref().unwrap_or(""),
                link.component
            );
        }
    }
    out
}

fn print_modules() {
    for module in modules::builtin() {
        let phase = match module.phase() {
            Phase::Enumerate => "enumerate",
            Phase::Attack => "attack",
        };
        println!("{:<12} {:<10} {}", module.name(), phase, module.about());
    }
}

fn show_session(path: &Path, json: bool) -> Result<()> {
    let session = Session::load(path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&session)?);
        return Ok(());
    }
    println!(
        "package {}   device {}",
        session.package,
        session.device.as_deref().unwrap_or("-")
    );
    println!("phases run: {}", session.phases.join(", "));
    println!("{} finding(s)", session.findings.len());
    let mut findings = session.findings.clone();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
    for finding in findings {
        println!(
            "[{}] {} :: {}",
            finding.severity.tag(),
            finding.component.as_deref().unwrap_or("-"),
            finding.title
        );
    }
    Ok(())
}
