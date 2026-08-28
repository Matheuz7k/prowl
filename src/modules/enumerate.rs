use crate::aapt::Aapt;
use crate::adb::Adb;
use crate::error::{Error, Result};
use crate::module::{Context, Module, Phase};
use crate::report::{Finding, Report, Severity};
use crate::surface::{Component, ComponentKind, Surface};

use super::common;

#[derive(Debug)]
pub struct EnumerateModule;

impl Module for EnumerateModule {
    fn name(&self) -> &'static str {
        "enumerate"
    }

    fn phase(&self) -> Phase {
        Phase::Enumerate
    }

    fn about(&self) -> &'static str {
        "list exported components and decide which are reachable by another app"
    }

    fn run(&self, ctx: &Context<'_>) -> Result<Report> {
        let surface = discover(ctx.adb, ctx.package)?;
        let mut report = Report::new(self.name());
        report.note(format!(
            "{} declared components, {} exported, {} reachable from an unprivileged app",
            surface.components.len(),
            surface.exported().count(),
            surface.reachable().count()
        ));
        for finding in surface_findings(&surface) {
            report.push(finding);
        }
        report.surface = Some(surface);
        Ok(report)
    }
}

pub fn surface_findings(surface: &Surface) -> Vec<Finding> {
    let mut findings = Vec::new();
    for component in &surface.components {
        if !component.exported {
            continue;
        }
        let spec = component.component_spec(&surface.package);
        findings.push(
            Finding::new(
                "enumerate",
                severity_for(component),
                format!(
                    "exported {} {}",
                    component.kind.label(),
                    if component.reachable {
                        "is reachable"
                    } else {
                        "is guarded"
                    }
                ),
            )
            .component(component.qualified_name(&surface.package))
            .vector(vector_for(component))
            .evidence(format!(
                "exported=true enabled={} reachable={}\n{}",
                component.enabled, component.reachable, component.reachability
            ))
            .reproduce(reproduce_for(component, &spec)),
        );
    }
    findings
}

pub fn discover(adb: &Adb, package: &str) -> Result<Surface> {
    adb.ensure_package(package)?;
    let paths = adb.apk_paths(package)?;
    let base = paths
        .iter()
        .find(|p| p.ends_with("base.apk"))
        .or_else(|| paths.first())
        .ok_or_else(|| Error::PackageMissing(package.to_string()))?;

    let mut local = std::env::temp_dir();
    local.push(format!(
        "prowl-{}-{}.apk",
        package.replace(|c: char| !c.is_ascii_alphanumeric(), "_"),
        std::process::id()
    ));
    let local_str = local
        .to_str()
        .ok_or_else(|| Error::Parse {
            subject: "temp path".to_string(),
            detail: "apk staging path is not valid utf-8".to_string(),
        })?
        .to_string();

    adb.pull(base, &local_str)?;
    let aapt = Aapt::discover()?;
    let dump = aapt.dump_manifest(&local);
    let _ = std::fs::remove_file(&local);
    let dump = dump?;

    let mut surface = crate::surface::parse_xmltree(package, &dump);
    let levels = common::protection_levels(adb);
    surface.finalize(&levels);
    Ok(surface)
}

fn severity_for(component: &Component) -> Severity {
    if !component.reachable {
        return Severity::Info;
    }
    match component.kind {
        ComponentKind::Provider => Severity::High,
        ComponentKind::Activity | ComponentKind::Service | ComponentKind::Receiver => {
            Severity::Medium
        }
    }
}

fn vector_for(component: &Component) -> &'static str {
    match component.kind {
        ComponentKind::Provider => "content-provider",
        ComponentKind::Activity => "intent / deeplink",
        ComponentKind::Service => "intent (service)",
        ComponentKind::Receiver => "broadcast",
    }
}

fn reproduce_for(component: &Component, spec: &str) -> String {
    match component.kind {
        ComponentKind::Provider => {
            let authority = component
                .authorities
                .first()
                .map_or("<authority>", String::as_str);
            format!("adb shell content query --uri content://{authority}/")
        }
        ComponentKind::Activity => format!("adb shell am start -n {spec}"),
        ComponentKind::Service => format!("adb shell am start-service -n {spec}"),
        ComponentKind::Receiver => {
            let action = component
                .filters
                .iter()
                .flat_map(|f| f.actions.iter())
                .next()
                .map_or_else(|| format!("-n {spec}"), |a| format!("-a {a}"));
            format!("adb shell am broadcast {action}")
        }
    }
}
