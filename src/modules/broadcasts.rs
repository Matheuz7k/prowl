use crate::actions::{self, Dispatch, Extra, IntentSpec, QuerySpec};
use crate::adb::Adb;
use crate::error::Result;
use crate::module::{Context, Module, Phase};
use crate::report::{Finding, Report, Severity};
use crate::surface::{Component, ComponentKind, Surface};

use super::common;

#[derive(Debug)]
pub struct BroadcastModule;

impl Module for BroadcastModule {
    fn name(&self) -> &'static str {
        "broadcast"
    }

    fn phase(&self) -> Phase {
        Phase::Attack
    }

    fn about(&self) -> &'static str {
        "inject broadcasts into exported receivers and watch for side effects"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = ctx.surface()?;
        let mut report = Report::new(self.name());

        let receivers: Vec<&Component> = surface
            .of_kind(ComponentKind::Receiver)
            .filter(|c| c.reachable)
            .collect();

        if receivers.is_empty() {
            report.note("no reachable exported receiver in the current surface");
            return Ok(report);
        }

        for receiver in receivers {
            let component = receiver.qualified_name(&surface.package);
            let spec_name = receiver.component_spec(&surface.package);
            let mut actions_to_try: Vec<String> = receiver
                .filters
                .iter()
                .flat_map(|f| f.actions.iter().cloned())
                .collect();
            actions_to_try.extend(ctx.options.actions.iter().cloned());
            if actions_to_try.is_empty() {
                actions_to_try.push(String::new());
            }
            actions_to_try.sort();
            actions_to_try.dedup();

            for action in &actions_to_try {
                for extras in extra_sets() {
                    let before = snapshot(ctx.adb, surface);
                    ctx.throttle();
                    let mark = ctx.logcat.mark();
                    let spec = IntentSpec {
                        component: Some(spec_name.clone()),
                        action: if action.is_empty() {
                            None
                        } else {
                            Some(action.clone())
                        },
                        extras,
                        ..IntentSpec::default()
                    };
                    let _ = actions::dispatch(ctx.adb, &spec, Dispatch::Broadcast);
                    ctx.settle_now();
                    let harvest = common::harvest(ctx.logcat, mark, ctx.package);
                    let after = snapshot(ctx.adb, surface);
                    report.attempts += 1;

                    if let Some(crash) = harvest.crash {
                        report.push(
                            Finding::new(
                                self.name(),
                                Severity::High,
                                "receiver crashes on an injected broadcast",
                            )
                            .component(&component)
                            .vector("am broadcast")
                            .evidence(format!("{}\naction: {action}", crash.headline))
                            .reproduce(format!(
                                "adb shell {}",
                                spec.command_line(Dispatch::Broadcast)
                            )),
                        );
                        continue;
                    }

                    let state_changed = before != after;
                    if state_changed {
                        report.push(
                            Finding::new(
                                self.name(),
                                Severity::High,
                                "receiver mutates app state from an unauthenticated broadcast",
                            )
                            .component(&component)
                            .vector("am broadcast")
                            .evidence(format!(
                                "action: {}\nprovider state observed through prowl changed after the broadcast:\n{}",
                                if action.is_empty() { "(none)" } else { action },
                                diff_lines(&before, &after)
                            ))
                            .reproduce(format!("adb shell {}", spec.command_line(Dispatch::Broadcast))),
                        );
                    } else {
                        let reaction = harvest.matching("Receiver");
                        let leaf_reaction = component
                            .rsplit('.')
                            .next()
                            .map(|leaf| harvest.matching(leaf))
                            .unwrap_or_default();
                        if !reaction.is_empty() || !leaf_reaction.is_empty() {
                            report.push(
                                Finding::new(
                                    self.name(),
                                    Severity::Medium,
                                    "receiver processes an untrusted broadcast",
                                )
                                .component(&component)
                                .vector("am broadcast")
                                .evidence(format!(
                                    "action: {action}\n{}",
                                    [reaction, leaf_reaction].concat().join("\n")
                                ))
                                .reproduce(format!(
                                    "adb shell {}",
                                    spec.command_line(Dispatch::Broadcast)
                                )),
                            );
                        }
                    }
                }
            }
        }

        report.sort();
        report
            .findings
            .dedup_by(|a, b| a.title == b.title && a.component == b.component);
        Ok(report)
    }
}

fn extra_sets() -> Vec<Vec<Extra>> {
    vec![
        vec![
            Extra::Bool("grant".to_string(), true),
            Extra::Bool("is_admin".to_string(), true),
            Extra::Bool("enabled".to_string(), true),
        ],
        vec![
            Extra::Str("cmd".to_string(), "reset".to_string()),
            Extra::Str("payload".to_string(), "PROWLBROADCAST".to_string()),
        ],
    ]
}

fn snapshot(adb: &Adb, surface: &Surface) -> String {
    let mut parts = Vec::new();
    for provider in surface.of_kind(ComponentKind::Provider) {
        if !provider.reachable {
            continue;
        }
        for authority in &provider.authorities {
            let uri = format!("content://{authority}");
            if let Ok(output) = actions::content_query(
                adb,
                &QuerySpec {
                    uri: &uri,
                    projection: None,
                    selection: None,
                    sort: None,
                },
            ) {
                let text = actions::combined(&output);
                if !actions::looks_rejected(&text) {
                    parts.push(format!("{authority}\n{text}"));
                }
            }
        }
    }
    parts.join("\n")
}

fn diff_lines(before: &str, after: &str) -> String {
    let before_lines: Vec<&str> = before.lines().collect();
    let after_lines: Vec<&str> = after.lines().collect();
    let mut out = Vec::new();
    for line in &before_lines {
        if !after_lines.contains(line) {
            out.push(format!("  - {line}"));
        }
    }
    for line in &after_lines {
        if !before_lines.contains(line) {
            out.push(format!("  + {line}"));
        }
    }
    if out.is_empty() {
        "  (row order changed)".to_string()
    } else {
        out.join("\n")
    }
}
