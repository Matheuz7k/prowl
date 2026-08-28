use crate::actions::{self, Dispatch, IntentSpec};
use crate::error::Result;
use crate::module::{Context, Module, Phase};
use crate::report::{Finding, Report, Severity};
use crate::surface::Deeplink;

use super::common;

const MARKER: &str = "PROWLDEEPLINK";

#[derive(Debug)]
pub struct DeeplinkModule;

impl Module for DeeplinkModule {
    fn name(&self) -> &'static str {
        "deeplinks"
    }

    fn phase(&self) -> Phase {
        Phase::Attack
    }

    fn about(&self) -> &'static str {
        "walk the browsable intent-filters and look for deeplinks that carry attacker data"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = ctx.surface()?;
        let mut report = Report::new(self.name());

        let links: Vec<Deeplink> = surface
            .deeplinks()
            .into_iter()
            .filter(|l| l.reachable)
            .collect();

        if links.is_empty() {
            report.note("no reachable browsable deeplink in the current surface");
            return Ok(report);
        }

        for link in &links {
            report.push(
                Finding::new(self.name(), Severity::Info, "browsable deeplink is exposed")
                    .component(&link.component)
                    .vector("intent VIEW")
                    .evidence(format!(
                        "scheme={} host={} path={}",
                        link.scheme,
                        link.host.as_deref().unwrap_or("*"),
                        link.path.as_deref().unwrap_or("*")
                    ))
                    .reproduce(format!(
                        "adb shell am start -a android.intent.action.VIEW -d \"{}\"",
                        sample_uri(link)
                    )),
            );

            for uri in candidate_uris(link) {
                ctx.throttle();
                let mark = ctx.logcat.mark();
                let spec = IntentSpec {
                    component: Some(link.component_spec(&surface.package)),
                    action: Some("android.intent.action.VIEW".to_string()),
                    data: Some(uri.clone()),
                    categories: vec![
                        "android.intent.category.BROWSABLE".to_string(),
                        "android.intent.category.DEFAULT".to_string(),
                    ],
                    ..IntentSpec::default()
                };
                let _ = actions::dispatch(ctx.adb, &spec, Dispatch::Activity);
                ctx.settle_now();
                let harvest = common::harvest(ctx.logcat, mark, ctx.package);
                report.attempts += 1;

                if let Some(crash) = harvest.crash {
                    report.push(
                        Finding::new(self.name(), Severity::High, "deeplink crashes the target")
                            .component(&link.component)
                            .vector("intent VIEW")
                            .evidence(format!("{}\nuri: {uri}", crash.headline))
                            .reproduce(format!(
                                "adb shell am start -a android.intent.action.VIEW -d \"{uri}\""
                            )),
                    );
                    actions::force_stop(ctx.adb, ctx.package);
                    continue;
                }

                if harvest.reflects(MARKER) {
                    let evidence = harvest.matching(MARKER).join("\n");
                    report.push(
                        Finding::new(
                            self.name(),
                            Severity::High,
                            "deeplink loads attacker-controlled data",
                        )
                        .component(&link.component)
                        .vector("intent VIEW")
                        .evidence(format!(
                            "the crafted value reached the component and surfaced in logcat\nuri: {uri}\n{evidence}"
                        ))
                        .reproduce(format!(
                            "adb shell am start -a android.intent.action.VIEW -d \"{uri}\""
                        )),
                    );
                }
            }
        }

        report.sort();
        report.findings.dedup_by(|a, b| {
            a.title == b.title && a.component == b.component && a.evidence == b.evidence
        });
        Ok(report)
    }
}

impl Deeplink {
    fn component_spec(&self, package: &str) -> String {
        if self.component.contains('/') {
            self.component.clone()
        } else {
            format!("{package}/{}", self.component)
        }
    }
}

fn base_uri(link: &Deeplink) -> String {
    let host = link
        .host
        .clone()
        .unwrap_or_else(|| "prowl.invalid".to_string());
    match &link.port {
        Some(port) => format!("{}://{host}:{port}", link.scheme),
        None => format!("{}://{host}", link.scheme),
    }
}

fn sample_uri(link: &Deeplink) -> String {
    let path = link.path.clone().unwrap_or_else(|| "/".to_string());
    format!(
        "{}{}?url=https://prowl.invalid/{MARKER}",
        base_uri(link),
        normalise(&path)
    )
}

fn candidate_uris(link: &Deeplink) -> Vec<String> {
    let base = base_uri(link);
    let paths: Vec<String> = match &link.path {
        Some(path) => vec![normalise(path)],
        None => vec![String::new(), "/".to_string(), format!("/{MARKER}")],
    };
    let queries = [
        String::new(),
        format!("?url=https://prowl.invalid/{MARKER}"),
        format!("?next=https://prowl.invalid/{MARKER}"),
        format!("?redirect=https://prowl.invalid/{MARKER}"),
        format!("?url=file:///data/data/{MARKER}"),
        format!("?url=javascript:location='https://prowl.invalid/{MARKER}'"),
        format!("?{MARKER}=1&url=https://prowl.invalid/{MARKER}"),
    ];
    let mut out = Vec::new();
    for path in &paths {
        for query in &queries {
            out.push(format!("{base}{path}{query}"));
        }
    }
    out.push(format!("{}://prowl.invalid/{MARKER}", link.scheme));
    out
}

fn normalise(path: &str) -> String {
    if path.is_empty() || path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}
