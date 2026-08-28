use std::collections::HashMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComponentKind {
    Activity,
    Service,
    Receiver,
    Provider,
}

impl ComponentKind {
    pub fn label(self) -> &'static str {
        match self {
            ComponentKind::Activity => "activity",
            ComponentKind::Service => "service",
            ComponentKind::Receiver => "receiver",
            ComponentKind::Provider => "provider",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IntentData {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: Option<String>,
    pub path_prefix: Option<String>,
    pub path_pattern: Option<String>,
    pub mime_type: Option<String>,
}

impl IntentData {
    fn is_empty(&self) -> bool {
        self.scheme.is_none()
            && self.host.is_none()
            && self.port.is_none()
            && self.path.is_none()
            && self.path_prefix.is_none()
            && self.path_pattern.is_none()
            && self.mime_type.is_none()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IntentFilter {
    pub actions: Vec<String>,
    pub categories: Vec<String>,
    pub data: Vec<IntentData>,
}

impl IntentFilter {
    pub fn is_browsable_view(&self) -> bool {
        self.actions
            .iter()
            .any(|a| a == "android.intent.action.VIEW")
            && self
                .categories
                .iter()
                .any(|c| c == "android.intent.category.BROWSABLE")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Component {
    pub kind: ComponentKind,
    pub name: String,
    pub exported: bool,
    pub enabled: bool,
    pub permission: Option<String>,
    pub read_permission: Option<String>,
    pub write_permission: Option<String>,
    pub authorities: Vec<String>,
    pub grant_uri_permissions: bool,
    pub filters: Vec<IntentFilter>,
    pub reachable: bool,
    pub reachability: String,
}

impl Component {
    fn new(kind: ComponentKind) -> Self {
        Self {
            kind,
            name: String::new(),
            exported: false,
            enabled: true,
            permission: None,
            read_permission: None,
            write_permission: None,
            authorities: Vec::new(),
            grant_uri_permissions: false,
            filters: Vec::new(),
            reachable: false,
            reachability: String::new(),
        }
    }

    pub fn qualified_name(&self, package: &str) -> String {
        if self.name.starts_with('.') {
            format!("{package}{}", self.name)
        } else if self.name.is_empty() || self.name.contains('.') {
            self.name.clone()
        } else {
            format!("{package}.{}", self.name)
        }
    }

    pub fn component_spec(&self, package: &str) -> String {
        format!("{package}/{}", self.qualified_name(package))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeclaredPermission {
    pub name: String,
    pub protection_level: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Surface {
    pub package: String,
    pub components: Vec<Component>,
    pub declared_permissions: Vec<DeclaredPermission>,
}

impl Surface {
    pub fn of_kind(&self, kind: ComponentKind) -> impl Iterator<Item = &Component> {
        self.components.iter().filter(move |c| c.kind == kind)
    }

    pub fn exported(&self) -> impl Iterator<Item = &Component> {
        self.components.iter().filter(|c| c.exported && c.enabled)
    }

    pub fn reachable(&self) -> impl Iterator<Item = &Component> {
        self.components.iter().filter(|c| c.reachable)
    }

    pub fn reachable_of_kind(&self, kind: ComponentKind) -> impl Iterator<Item = &Component> {
        self.components
            .iter()
            .filter(move |c| c.reachable && c.kind == kind)
    }

    pub fn launcher(&self) -> Option<String> {
        self.components
            .iter()
            .find(|c| {
                c.kind == ComponentKind::Activity
                    && c.filters.iter().any(|f| {
                        f.actions.iter().any(|a| a == "android.intent.action.MAIN")
                            && f.categories
                                .iter()
                                .any(|cat| cat == "android.intent.category.LAUNCHER")
                    })
            })
            .map(|c| c.component_spec(&self.package))
    }

    pub fn deeplinks(&self) -> Vec<Deeplink> {
        let mut out = Vec::new();
        for component in &self.components {
            if component.kind != ComponentKind::Activity {
                continue;
            }
            for filter in &component.filters {
                if !filter.is_browsable_view() {
                    continue;
                }
                for data in &filter.data {
                    let Some(scheme) = &data.scheme else { continue };
                    out.push(Deeplink {
                        component: component.qualified_name(&self.package),
                        exported: component.exported,
                        reachable: component.reachable,
                        scheme: scheme.clone(),
                        host: data.host.clone(),
                        port: data.port.clone(),
                        path: data
                            .path
                            .clone()
                            .or_else(|| data.path_prefix.clone())
                            .or_else(|| data.path_pattern.clone()),
                    });
                }
            }
        }
        out
    }

    pub fn finalize(&mut self, protection_levels: &HashMap<String, String>) {
        let mut levels = protection_levels.clone();
        for declared in &self.declared_permissions {
            levels
                .entry(declared.name.clone())
                .or_insert_with(|| declared.protection_level.clone());
        }
        for component in &mut self.components {
            let (reachable, reason) = assess(component, &levels);
            component.reachable = reachable;
            component.reachability = reason;
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Deeplink {
    pub component: String,
    pub exported: bool,
    pub reachable: bool,
    pub scheme: String,
    pub host: Option<String>,
    pub port: Option<String>,
    pub path: Option<String>,
}

enum Openness {
    Open,
    Dangerous(String),
    Closed(String),
}

fn openness(name: Option<&String>, levels: &HashMap<String, String>) -> Openness {
    let Some(name) = name else {
        return Openness::Open;
    };
    match levels.get(name).map(String::as_str) {
        Some("normal") => Openness::Open,
        Some("dangerous") => Openness::Dangerous(name.clone()),
        Some(other) => Openness::Closed(format!("{name} ({other})")),
        None => Openness::Closed(format!("{name} (protection level unknown)")),
    }
}

fn assess(component: &Component, levels: &HashMap<String, String>) -> (bool, String) {
    if !component.enabled {
        return (false, "component is disabled".to_string());
    }
    if !component.exported {
        return (
            false,
            "not exported; only the owning app can reach it".to_string(),
        );
    }

    match openness(component.permission.as_ref(), levels) {
        Openness::Closed(reason) => {
            return (
                false,
                format!("exported but guarded by permission {reason}"),
            );
        }
        Openness::Dangerous(name) => {
            if component.kind != ComponentKind::Provider {
                return (
                    true,
                    format!("exported; caller must hold dangerous permission {name}"),
                );
            }
        }
        Openness::Open => {}
    }

    if component.kind == ComponentKind::Provider {
        let read = openness(component.read_permission.as_ref(), levels);
        let write = openness(component.write_permission.as_ref(), levels);
        let read_open = matches!(read, Openness::Open | Openness::Dangerous(_));
        let write_open = matches!(write, Openness::Open | Openness::Dangerous(_));
        return match (read_open, write_open) {
            (true, true) => (
                true,
                "exported provider with no effective permission".to_string(),
            ),
            (true, false) => (
                true,
                "exported provider readable without a signature permission".to_string(),
            ),
            (false, true) => (
                true,
                "exported provider writable without a signature permission".to_string(),
            ),
            (false, false) => (
                false,
                "exported provider but both read and write are guarded".to_string(),
            ),
        };
    }

    (true, "exported and callable by any app".to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Component,
    Action,
    Category,
    Data,
    Permission,
    Other,
}

pub fn parse_xmltree(package_hint: &str, dump: &str) -> Surface {
    let mut components: Vec<Component> = Vec::new();
    let mut permissions: Vec<DeclaredPermission> = Vec::new();
    let mut package = package_hint.to_string();

    let mut current: Option<Component> = None;
    let mut comp_indent = 0usize;
    let mut current_filter: Option<IntentFilter> = None;
    let mut filter_indent = 0usize;
    let mut current_data: Option<IntentData> = None;
    let mut current_perm: Option<DeclaredPermission> = None;
    let mut scope = Scope::Other;

    for raw_line in dump.lines() {
        let indent = raw_line.len() - raw_line.trim_start().len();
        let line = raw_line.trim();

        if let Some(rest) = line.strip_prefix("E: ") {
            let tag = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(':')
                .to_string();

            if let Some(data) = current_data.take() {
                if let Some(filter) = current_filter.as_mut() {
                    if !data.is_empty() {
                        filter.data.push(data);
                    }
                }
            }

            if current_filter.is_some() && indent <= filter_indent {
                if let (Some(filter), Some(component)) = (current_filter.take(), current.as_mut()) {
                    component.filters.push(filter);
                }
            }

            if current.is_some() && indent <= comp_indent {
                if let Some(component) = current.take() {
                    if !component.name.is_empty() {
                        components.push(component);
                    }
                }
            }

            if let Some(perm) = current_perm.take() {
                if !perm.name.is_empty() {
                    permissions.push(perm);
                }
            }

            match tag.as_str() {
                "activity" | "activity-alias" => {
                    current = Some(Component::new(ComponentKind::Activity));
                    comp_indent = indent;
                    scope = Scope::Component;
                }
                "service" => {
                    current = Some(Component::new(ComponentKind::Service));
                    comp_indent = indent;
                    scope = Scope::Component;
                }
                "receiver" => {
                    current = Some(Component::new(ComponentKind::Receiver));
                    comp_indent = indent;
                    scope = Scope::Component;
                }
                "provider" => {
                    current = Some(Component::new(ComponentKind::Provider));
                    comp_indent = indent;
                    scope = Scope::Component;
                }
                "intent-filter" if current.is_some() => {
                    current_filter = Some(IntentFilter::default());
                    filter_indent = indent;
                    scope = Scope::Other;
                }
                "action" if current_filter.is_some() => scope = Scope::Action,
                "category" if current_filter.is_some() => scope = Scope::Category,
                "data" if current_filter.is_some() => {
                    current_data = Some(IntentData::default());
                    scope = Scope::Data;
                }
                "permission" => {
                    current_perm = Some(DeclaredPermission {
                        name: String::new(),
                        protection_level: "normal".to_string(),
                    });
                    scope = Scope::Permission;
                }
                "manifest" | "application" => scope = Scope::Other,
                _ => {
                    if current.is_some() && scope == Scope::Component {
                        scope = Scope::Other;
                    }
                }
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("A: ") {
            let (name, value) = parse_attr(rest);
            match scope {
                Scope::Component => {
                    if let Some(component) = current.as_mut() {
                        apply_component_attr(component, &name, &value);
                    }
                }
                Scope::Action => {
                    if name == "name" {
                        if let (Value::Str(v), Some(filter)) = (&value, current_filter.as_mut()) {
                            filter.actions.push(v.clone());
                        }
                    }
                }
                Scope::Category => {
                    if name == "name" {
                        if let (Value::Str(v), Some(filter)) = (&value, current_filter.as_mut()) {
                            filter.categories.push(v.clone());
                        }
                    }
                }
                Scope::Data => {
                    if let Some(data) = current_data.as_mut() {
                        apply_data_attr(data, &name, &value);
                    }
                }
                Scope::Permission => {
                    if let Some(perm) = current_perm.as_mut() {
                        match name.as_str() {
                            "name" => {
                                if let Value::Str(v) = &value {
                                    perm.name.clone_from(v);
                                }
                            }
                            "protectionLevel" => {
                                if let Value::Int(bits) = &value {
                                    perm.protection_level = decode_protection(*bits);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Scope::Other => {
                    if name == "package" {
                        if let Value::Str(v) = &value {
                            if !v.is_empty() {
                                package.clone_from(v);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(data) = current_data.take() {
        if let Some(filter) = current_filter.as_mut() {
            if !data.is_empty() {
                filter.data.push(data);
            }
        }
    }
    if let (Some(filter), Some(component)) = (current_filter.take(), current.as_mut()) {
        component.filters.push(filter);
    }
    if let Some(component) = current.take() {
        if !component.name.is_empty() {
            components.push(component);
        }
    }
    if let Some(perm) = current_perm.take() {
        if !perm.name.is_empty() {
            permissions.push(perm);
        }
    }

    Surface {
        package,
        components,
        declared_permissions: permissions,
    }
}

fn apply_component_attr(component: &mut Component, name: &str, value: &Value) {
    match name {
        "name" => {
            if let Value::Str(v) = value {
                component.name.clone_from(v);
            }
        }
        "exported" => {
            if let Value::Bool(v) = value {
                component.exported = *v;
            }
        }
        "enabled" => {
            if let Value::Bool(v) = value {
                component.enabled = *v;
            }
        }
        "permission" => {
            if let Value::Str(v) = value {
                component.permission = non_empty(v);
            }
        }
        "readPermission" => {
            if let Value::Str(v) = value {
                component.read_permission = non_empty(v);
            }
        }
        "writePermission" => {
            if let Value::Str(v) = value {
                component.write_permission = non_empty(v);
            }
        }
        "authorities" => {
            if let Value::Str(v) = value {
                component.authorities = v
                    .split(';')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
            }
        }
        "grantUriPermissions" => {
            if let Value::Bool(v) = value {
                component.grant_uri_permissions = *v;
            }
        }
        _ => {}
    }
}

fn apply_data_attr(data: &mut IntentData, name: &str, value: &Value) {
    let Value::Str(v) = value else { return };
    let slot = match name {
        "scheme" => &mut data.scheme,
        "host" => &mut data.host,
        "port" => &mut data.port,
        "path" => &mut data.path,
        "pathPrefix" => &mut data.path_prefix,
        "pathPattern" | "pathAdvancedPattern" | "pathSuffix" => &mut data.path_pattern,
        "mimeType" => &mut data.mime_type,
        _ => return,
    };
    *slot = non_empty(v);
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

#[derive(Debug, PartialEq)]
enum Value {
    Str(String),
    Bool(bool),
    Int(i64),
    Other(String),
}

fn parse_attr(rest: &str) -> (String, Value) {
    let Some(eq) = rest.find('=') else {
        return (local_name(rest.trim()), Value::Other(String::new()));
    };
    let name = local_name(rest[..eq].trim());
    let raw = rest[eq + 1..].trim();

    if let Some(stripped) = raw.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            return (name, Value::Str(stripped[..end].to_string()));
        }
    }

    if let Some(after) = raw.strip_prefix("(type ") {
        if let Some(close) = after.find(')') {
            let type_hex = after[..close].trim();
            let payload = after[close + 1..].trim();
            return match type_hex {
                "0x12" => (
                    name,
                    Value::Bool(parse_int_token(payload).is_some_and(|n| n != 0)),
                ),
                "0x10" | "0x11" => (name, Value::Int(parse_int_token(payload).unwrap_or(0))),
                _ => (name, Value::Other(payload.to_string())),
            };
        }
    }

    let value = match raw {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => match parse_int_token(raw) {
            Some(n) => Value::Int(n),
            None => Value::Other(raw.to_string()),
        },
    };
    (name, value)
}

fn local_name(token: &str) -> String {
    let without_id = token.split('(').next().unwrap_or(token);
    without_id
        .rsplit(':')
        .next()
        .unwrap_or(without_id)
        .to_string()
}

fn parse_int_token(token: &str) -> Option<i64> {
    let cleaned = token.trim();
    if let Some(hex) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        return i64::from_str_radix(hex, 16)
            .ok()
            .or_else(|| u64::from_str_radix(hex, 16).ok().map(|v| v as i64));
    }
    cleaned.parse::<i64>().ok()
}

fn decode_protection(bits: i64) -> String {
    match bits & 0xf {
        0x0 => "normal".to_string(),
        0x1 => "dangerous".to_string(),
        0x2 => "signature".to_string(),
        0x3 => "signatureOrSystem".to_string(),
        0x4 => "internal".to_string(),
        other => format!("0x{other:x}"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{parse_xmltree, ComponentKind};
    use std::collections::HashMap;

    const NS: &str = "http://schemas.android.com/apk/res/android";

    const DUMP: &str = r#"N: android=http://schemas.android.com/apk/res/android (line=2)
  E: manifest (line=2)
    A: NS:versionCode(0x0101021b)=1
    A: package="com.prowl.target" (Raw: "com.prowl.target")
    A: platformBuildVersionCode=35
      E: uses-permission (line=11)
        A: NS:name(0x01010003)="android.permission.INTERNET" (Raw: "android.permission.INTERNET")
      E: permission (line=13)
        A: NS:name(0x01010003)="com.prowl.target.permission.PRIVATE" (Raw: "com.prowl.target.permission.PRIVATE")
        A: NS:protectionLevel(0x01010009)=0x00000002
      E: application (line=17)
        A: NS:debuggable(0x0101000f)=true
          E: activity (line=24)
            A: NS:name(0x01010003)="com.prowl.target.SecretActivity" (Raw: "com.prowl.target.SecretActivity")
            A: NS:exported(0x01010010)=true
          E: activity (line=39)
            A: NS:name(0x01010003)="com.prowl.target.WebViewActivity" (Raw: "com.prowl.target.WebViewActivity")
            A: NS:exported(0x01010010)=true
              E: intent-filter (line=42)
                  E: action (line=43)
                    A: NS:name(0x01010003)="android.intent.action.VIEW" (Raw: "android.intent.action.VIEW")
                  E: category (line=45)
                    A: NS:name(0x01010003)="android.intent.category.DEFAULT" (Raw: "android.intent.category.DEFAULT")
                  E: category (line=46)
                    A: NS:name(0x01010003)="android.intent.category.BROWSABLE" (Raw: "android.intent.category.BROWSABLE")
                  E: data (line=48)
                    A: NS:scheme(0x01010027)="prowl" (Raw: "prowl")
                    A: NS:host(0x01010028)="open" (Raw: "open")
          E: service (line=62)
            A: NS:name(0x01010003)="com.prowl.target.ExportedService" (Raw: "com.prowl.target.ExportedService")
            A: NS:exported(0x01010010)=false
          E: provider (line=78)
            A: NS:name(0x01010003)="com.prowl.target.NotesProvider" (Raw: "com.prowl.target.NotesProvider")
            A: NS:authorities(0x01010018)="com.prowl.target.notes" (Raw: "com.prowl.target.notes")
            A: NS:exported(0x01010010)=true
          E: provider (line=92)
            A: NS:name(0x01010003)="com.prowl.target.PrivateProvider" (Raw: "com.prowl.target.PrivateProvider")
            A: NS:permission(0x01010006)="com.prowl.target.permission.PRIVATE" (Raw: "com.prowl.target.permission.PRIVATE")
            A: NS:authorities(0x01010018)="com.prowl.target.private" (Raw: "com.prowl.target.private")
            A: NS:exported(0x01010010)=true
"#;

    fn dump() -> String {
        DUMP.replace("NS:", &format!("{NS}:"))
    }

    #[test]
    fn extracts_components() {
        let surface = parse_xmltree("com.prowl.target", &dump());
        assert_eq!(surface.package, "com.prowl.target");
        assert_eq!(surface.components.len(), 5);
        assert_eq!(surface.declared_permissions.len(), 1);
        assert_eq!(
            surface.declared_permissions[0].protection_level,
            "signature"
        );

        let webview = surface
            .components
            .iter()
            .find(|c| c.name.ends_with("WebViewActivity"))
            .unwrap();
        assert_eq!(webview.kind, ComponentKind::Activity);
        assert!(webview.exported);
        assert_eq!(webview.filters.len(), 1);
        assert_eq!(webview.filters[0].data[0].scheme.as_deref(), Some("prowl"));
        assert_eq!(webview.filters[0].data[0].host.as_deref(), Some("open"));
    }

    #[test]
    fn reachability_respects_permissions() {
        let mut surface = parse_xmltree("com.prowl.target", &dump());
        surface.finalize(&HashMap::new());

        let notes = surface
            .components
            .iter()
            .find(|c| c.name.ends_with("NotesProvider"))
            .unwrap();
        assert!(notes.reachable);

        let private = surface
            .components
            .iter()
            .find(|c| c.name.ends_with("PrivateProvider"))
            .unwrap();
        assert!(!private.reachable);

        let service = surface
            .components
            .iter()
            .find(|c| c.name.ends_with("ExportedService"))
            .unwrap();
        assert!(!service.reachable);
    }

    #[test]
    fn deeplinks_are_derived() {
        let mut surface = parse_xmltree("com.prowl.target", &dump());
        surface.finalize(&HashMap::new());
        let links = surface.deeplinks();
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].scheme, "prowl");
        assert_eq!(links[0].host.as_deref(), Some("open"));
        assert!(links[0].reachable);
    }

    #[test]
    fn parses_the_legacy_typed_attribute_form() {
        let legacy = r#"N: android=http://schemas.android.com/apk/res/android
  E: manifest
    A: package="com.legacy.app" (Raw: "com.legacy.app")
    E: application
      E: activity
        A: android:name(0x01010003)="com.legacy.app.Exported" (Raw: "com.legacy.app.Exported")
        A: android:exported(0x01010010)=(type 0x12)0xffffffff
      E: activity
        A: android:name(0x01010003)="com.legacy.app.Internal" (Raw: "com.legacy.app.Internal")
        A: android:exported(0x01010010)=(type 0x12)0x0
"#;
        let mut surface = parse_xmltree("com.legacy.app", legacy);
        surface.finalize(&HashMap::new());
        assert_eq!(surface.components.len(), 2);
        assert!(surface.components[0].exported);
        assert!(!surface.components[1].exported);
    }
}
