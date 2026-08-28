use std::collections::HashSet;

use crate::actions::{self, Dispatch, Extra, IntentSpec};
use crate::error::Result;
use crate::module::{Context, Module, Phase};
use crate::payloads::{
    expand, Rng, ACTIONS, BOUNDARY_INTS, EXTRA_KEYS, HOSTILE_STRINGS, HOSTILE_URIS, INTENT_FLAGS,
};
use crate::report::{Finding, Report, Severity};
use crate::surface::{Component, ComponentKind};

use super::common;

#[derive(Debug)]
pub struct IntentFuzzModule;

impl Module for IntentFuzzModule {
    fn name(&self) -> &'static str {
        "intent-fuzz"
    }

    fn phase(&self) -> Phase {
        Phase::Attack
    }

    fn about(&self) -> &'static str {
        "throw malformed intents at exported activities and services and attribute each crash"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = ctx.surface()?;
        let mut report = Report::new(self.name());
        let mut rng = Rng::new(ctx.options.seed);
        let iterations = if ctx.options.iterations == 0 {
            40
        } else {
            ctx.options.iterations
        };

        let targets: Vec<&Component> = surface
            .components
            .iter()
            .filter(|c| {
                c.reachable && matches!(c.kind, ComponentKind::Activity | ComponentKind::Service)
            })
            .collect();

        if targets.is_empty() {
            report.note("no reachable exported activity or service to fuzz");
            return Ok(report);
        }

        let mut seen: HashSet<String> = HashSet::new();
        let mut error_reported = 0u32;
        let launcher = surface.launcher();

        for target in targets {
            let spec_name = target.component_spec(&surface.package);
            let component = target.qualified_name(&surface.package);
            let kind = match target.kind {
                ComponentKind::Service => Dispatch::Service,
                _ => Dispatch::Activity,
            };
            let is_service = matches!(kind, Dispatch::Service);
            actions::force_stop(ctx.adb, ctx.package);
            if is_service {
                foreground(ctx, launcher.as_deref());
            }

            let mut specs = seed_cases(&spec_name);
            for _ in 0..iterations {
                specs.push(mutate(&mut rng, &spec_name));
            }

            for (iteration, spec) in specs.iter().enumerate() {
                if is_service && iteration > 0 && iteration % 5 == 0 {
                    foreground(ctx, launcher.as_deref());
                }
                ctx.throttle();
                let mark = ctx.logcat.mark();
                let _ = actions::dispatch(ctx.adb, spec, kind);
                ctx.settle_now();
                let harvest = common::harvest(ctx.logcat, mark, ctx.package);
                report.attempts += 1;

                if let Some(crash) = harvest.crash {
                    if seen.insert(format!("{component}|{}", crash.headline)) {
                        let stack = crash
                            .stack
                            .iter()
                            .take(10)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join("\n");
                        report.push(
                            Finding::new(
                                self.name(),
                                Severity::High,
                                format!(
                                    "exported {} crashes on a malformed intent",
                                    target.kind.label()
                                ),
                            )
                            .component(&component)
                            .vector(format!("{} intent", verb_label(kind)))
                            .evidence(format!(
                                "{}\nintent: {}\n\n{stack}",
                                crash.headline,
                                describe(spec)
                            ))
                            .reproduce(format!("adb shell {}", spec.command_line(kind))),
                        );
                    }
                    actions::force_stop(ctx.adb, ctx.package);
                    if is_service {
                        foreground(ctx, launcher.as_deref());
                    }
                } else if error_reported < 5 {
                    let app_errors: Vec<String> = harvest
                        .errors
                        .into_iter()
                        .filter(|line| is_app_error(line))
                        .collect();
                    if !app_errors.is_empty() && seen.insert(format!("{component}|logged-error")) {
                        error_reported += 1;
                        report.push(
                            Finding::new(
                                self.name(),
                                Severity::Low,
                                "exported component logged an error for an untrusted intent",
                            )
                            .component(&component)
                            .vector(format!("{} intent", verb_label(kind)))
                            .evidence(app_errors.join("\n"))
                            .reproduce(format!("adb shell {}", spec.command_line(kind))),
                        );
                    }
                }
            }
        }

        report.sort();
        Ok(report)
    }
}

fn seed_cases(component: &str) -> Vec<IntentSpec> {
    let base = || IntentSpec {
        component: Some(component.to_string()),
        ..IntentSpec::default()
    };
    vec![
        base(),
        IntentSpec {
            extras: vec![Extra::Str("n".to_string(), "not-a-number".to_string())],
            ..base()
        },
        IntentSpec {
            extras: vec![Extra::Str("count".to_string(), "not-a-number".to_string())],
            ..base()
        },
        IntentSpec {
            extras: vec![Extra::Str("cmd".to_string(), "crash".to_string())],
            ..base()
        },
        IntentSpec {
            extras: vec![Extra::Int("n".to_string(), 999_999)],
            ..base()
        },
        IntentSpec {
            action: Some("android.intent.action.VIEW".to_string()),
            data: Some("weird:opaque?not=hierarchical".to_string()),
            ..base()
        },
        IntentSpec {
            action: Some("android.intent.action.VIEW".to_string()),
            data: Some("https://prowl.invalid/PROWLMARKER".to_string()),
            extras: vec![Extra::Str("url".to_string(), "PROWLMARKER".to_string())],
            ..base()
        },
    ]
}

fn mutate(rng: &mut Rng, component: &str) -> IntentSpec {
    let mut spec = IntentSpec {
        component: Some(component.to_string()),
        ..IntentSpec::default()
    };

    if rng.chance(2) {
        if let Some(action) = rng.choice(ACTIONS) {
            if !action.is_empty() {
                spec.action = Some((*action).to_string());
            }
        }
    }
    if rng.chance(2) {
        if let Some(uri) = rng.choice(HOSTILE_URIS) {
            spec.data = Some((*uri).to_string());
        }
    }
    if rng.chance(3) {
        spec.categories
            .push("android.intent.category.BROWSABLE".to_string());
    }
    if rng.chance(3) {
        if let Some(flag) = rng.choice(INTENT_FLAGS) {
            spec.flags.push((*flag).to_string());
        }
    }
    if rng.chance(4) {
        spec.grants.push("--grant-read-uri-permission".to_string());
    }

    let extra_count = 1 + rng.below(5);
    for _ in 0..extra_count {
        let key = rng.choice(EXTRA_KEYS).map_or("x", |k| *k).to_string();
        let extra = match rng.below(7) {
            0 => Extra::Str(key, expand(rng.choice(HOSTILE_STRINGS).map_or("", |s| *s))),
            1 => Extra::Int(key, *rng.choice(BOUNDARY_INTS).unwrap_or(&0)),
            2 => Extra::Long(key, *rng.choice(BOUNDARY_INTS).unwrap_or(&0)),
            3 => Extra::Bool(key, rng.flag()),
            4 => Extra::Uri(
                key,
                rng.choice(HOSTILE_URIS)
                    .map_or("about:blank", |s| *s)
                    .to_string(),
            ),
            5 => Extra::NullStr(key),
            _ => Extra::StrArray(
                key,
                vec![
                    expand(rng.choice(HOSTILE_STRINGS).map_or("", |s| *s)),
                    "PROWLARRAY".to_string(),
                ],
            ),
        };
        spec.extras.push(extra);
    }

    spec
}

fn describe(spec: &IntentSpec) -> String {
    let mut parts = Vec::new();
    if let Some(action) = &spec.action {
        parts.push(format!("action={action}"));
    }
    if let Some(data) = &spec.data {
        parts.push(format!("data={data}"));
    }
    for flag in &spec.flags {
        parts.push(format!("flag={flag}"));
    }
    for extra in &spec.extras {
        parts.push(format!("{extra:?}"));
    }
    parts.join(" ")
}

fn verb_label(kind: Dispatch) -> &'static str {
    match kind {
        Dispatch::Activity => "start",
        Dispatch::Service => "start-service",
        Dispatch::Broadcast => "broadcast",
    }
}

fn foreground(ctx: &Context<'_>, launcher: Option<&str>) {
    let Some(launcher) = launcher else { return };
    let _ = ctx
        .adb
        .shell(&["am", "start", "--user", "0", "-n", launcher]);
    common::settle_ms(300);
}

fn is_app_error(line: &str) -> bool {
    const NOISE: &[&str] = &[
        "ActivityManagerShellCommand",
        "Background start not allowed",
        "app is in background",
        "BasicShellCommandHandler",
        "no app thread",
        "ziparchive",
        "Input channel object",
        "dispatchAppVisibility",
    ];
    if NOISE.iter().any(|n| line.contains(n)) {
        return false;
    }
    line.starts_with("E ") && (line.contains("Exception") || line.contains("Error"))
}
