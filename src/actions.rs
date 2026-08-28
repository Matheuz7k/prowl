use crate::adb::{Adb, Output};
use crate::error::Result;

#[derive(Clone, Debug)]
pub enum Extra {
    Str(String, String),
    Int(String, i64),
    Long(String, i64),
    Bool(String, bool),
    Float(String, f64),
    Uri(String, String),
    NullStr(String),
    StrArray(String, Vec<String>),
    IntArray(String, Vec<i64>),
}

impl Extra {
    fn push_into(&self, tokens: &mut Vec<String>) {
        match self {
            Extra::Str(k, v) => tokens.extend(["--es".into(), k.clone(), v.clone()]),
            Extra::Int(k, v) => {
                let clamped = (*v).clamp(i64::from(i32::MIN), i64::from(i32::MAX));
                tokens.extend(["--ei".into(), k.clone(), clamped.to_string()]);
            }
            Extra::Long(k, v) => tokens.extend(["--el".into(), k.clone(), v.to_string()]),
            Extra::Bool(k, v) => tokens.extend(["--ez".into(), k.clone(), v.to_string()]),
            Extra::Float(k, v) => tokens.extend(["--ef".into(), k.clone(), format!("{v}")]),
            Extra::Uri(k, v) => tokens.extend(["--eu".into(), k.clone(), v.clone()]),
            Extra::NullStr(k) => tokens.extend(["--esn".into(), k.clone()]),
            Extra::StrArray(k, v) => tokens.extend([
                "--esa".into(),
                k.clone(),
                v.iter()
                    .map(|s| s.replace(',', "\\,"))
                    .collect::<Vec<_>>()
                    .join(","),
            ]),
            Extra::IntArray(k, v) => tokens.extend([
                "--eia".into(),
                k.clone(),
                v.iter()
                    .map(std::string::ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ]),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Dispatch {
    Activity,
    Service,
    Broadcast,
}

impl Dispatch {
    fn verb(self) -> &'static str {
        match self {
            Dispatch::Activity => "start",
            Dispatch::Service => "start-service",
            Dispatch::Broadcast => "broadcast",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct IntentSpec {
    pub component: Option<String>,
    pub action: Option<String>,
    pub data: Option<String>,
    pub mime_type: Option<String>,
    pub categories: Vec<String>,
    pub flags: Vec<String>,
    pub grants: Vec<String>,
    pub extras: Vec<Extra>,
}

impl IntentSpec {
    pub fn to_tokens(&self, dispatch: Dispatch) -> Vec<String> {
        let mut tokens = vec!["am".to_string(), dispatch.verb().to_string()];
        if matches!(dispatch, Dispatch::Activity) {
            tokens.push("--user".into());
            tokens.push("0".into());
        }
        if let Some(component) = &self.component {
            tokens.push("-n".into());
            tokens.push(component.clone());
        }
        if let Some(action) = &self.action {
            tokens.push("-a".into());
            tokens.push(action.clone());
        }
        if let Some(data) = &self.data {
            tokens.push("-d".into());
            tokens.push(data.clone());
        }
        if let Some(mime) = &self.mime_type {
            tokens.push("-t".into());
            tokens.push(mime.clone());
        }
        for category in &self.categories {
            tokens.push("-c".into());
            tokens.push(category.clone());
        }
        for flag in &self.flags {
            tokens.push("-f".into());
            tokens.push(flag.clone());
        }
        for grant in &self.grants {
            tokens.push(grant.clone());
        }
        for extra in &self.extras {
            extra.push_into(&mut tokens);
        }
        tokens
    }

    pub fn command_line(&self, dispatch: Dispatch) -> String {
        self.to_tokens(dispatch)
            .iter()
            .map(|t| crate::adb::sh_quote(t))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

pub fn dispatch(adb: &Adb, spec: &IntentSpec, kind: Dispatch) -> Result<Output> {
    adb.shell_argv(&spec.to_tokens(kind))
}

pub fn pid_of(adb: &Adb, package: &str) -> Option<i64> {
    let output = adb.shell(&["pidof", package]).ok()?;
    output
        .stdout
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<i64>().ok())
}

pub fn force_stop(adb: &Adb, package: &str) {
    let _ = adb.shell(&["am", "force-stop", package]);
}

#[derive(Clone, Debug)]
pub struct QuerySpec<'a> {
    pub uri: &'a str,
    pub projection: Option<&'a str>,
    pub selection: Option<&'a str>,
    pub sort: Option<&'a str>,
}

pub fn content_query(adb: &Adb, spec: &QuerySpec<'_>) -> Result<Output> {
    let mut tokens = vec![
        "content".to_string(),
        "query".to_string(),
        "--uri".to_string(),
        spec.uri.to_string(),
    ];
    if let Some(projection) = spec.projection {
        tokens.push("--projection".into());
        tokens.push(projection.to_string());
    }
    if let Some(selection) = spec.selection {
        tokens.push("--where".into());
        tokens.push(selection.to_string());
    }
    if let Some(sort) = spec.sort {
        tokens.push("--sort".into());
        tokens.push(sort.to_string());
    }
    adb.shell_argv(&tokens)
}

pub fn content_read(adb: &Adb, uri: &str) -> Result<Output> {
    adb.shell_argv(&[
        "content".into(),
        "read".into(),
        "--uri".into(),
        uri.to_string(),
    ])
}

pub fn content_write(
    adb: &Adb,
    verb: &str,
    uri: &str,
    binds: &[(String, String)],
    selection: Option<&str>,
) -> Result<Output> {
    let mut tokens = vec![
        "content".to_string(),
        verb.to_string(),
        "--uri".to_string(),
        uri.to_string(),
    ];
    for (key, value) in binds {
        tokens.push("--bind".into());
        tokens.push(format!("{key}:s:{value}"));
    }
    if let Some(selection) = selection {
        tokens.push("--where".into());
        tokens.push(selection.to_string());
    }
    adb.shell_argv(&tokens)
}

pub fn combined(output: &Output) -> String {
    format!("{}\n{}", output.stdout.trim_end(), output.stderr.trim_end())
        .trim()
        .to_string()
}

pub const REJECTION_MARKERS: &[&str] = &[
    "SecurityException",
    "Permission Denial",
    "not exported",
    "requires ",
    "Unknown URI",
    "Failed to find provider",
];

pub fn looks_rejected(text: &str) -> bool {
    REJECTION_MARKERS.iter().any(|m| text.contains(m))
}

pub fn parse_rows(text: &str) -> Vec<Vec<(String, String)>> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("Row: ") else {
            continue;
        };
        let after_index = rest.split_once(' ').map_or("", |(_, tail)| tail).trim();
        let mut fields = Vec::new();
        for pair in split_fields(after_index) {
            if let Some((key, value)) = pair.split_once('=') {
                fields.push((key.trim().to_string(), value.trim().to_string()));
            }
        }
        if !fields.is_empty() {
            rows.push(fields);
        }
    }
    rows
}

fn split_fields(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let bytes: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == ',' && bytes.get(i + 1) == Some(&' ') && looks_like_next_key(&bytes, i + 2) {
            out.push(std::mem::take(&mut current));
            i += 2;
        } else {
            current.push(bytes[i]);
            i += 1;
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn looks_like_next_key(chars: &[char], start: usize) -> bool {
    let mut seen = false;
    for &c in &chars[start..] {
        if c == '=' {
            return seen;
        }
        if c == ',' || c == ' ' {
            return false;
        }
        seen = true;
    }
    false
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{parse_rows, Dispatch, Extra, IntentSpec};

    #[test]
    fn builds_activity_tokens() {
        let spec = IntentSpec {
            component: Some("com.prowl.target/.CrashActivity".to_string()),
            action: Some("android.intent.action.VIEW".to_string()),
            extras: vec![Extra::Str("n".to_string(), "not-a-number".to_string())],
            ..IntentSpec::default()
        };
        let tokens = spec.to_tokens(Dispatch::Activity);
        assert_eq!(tokens[0], "am");
        assert_eq!(tokens[1], "start");
        assert!(tokens
            .windows(2)
            .any(|w| w[0] == "-n" && w[1] == "com.prowl.target/.CrashActivity"));
        assert!(tokens.windows(3).any(|w| w[0] == "--es" && w[1] == "n"));
    }

    #[test]
    fn parses_content_rows() {
        let text = "Row: 0 _id=1, title=hello world, secret=PROWL{sqli_canary}\n\
Row: 1 _id=2, title=bye, secret=none";
        let rows = parse_rows(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0], ("_id".to_string(), "1".to_string()));
        assert_eq!(
            rows[0][2],
            ("secret".to_string(), "PROWL{sqli_canary}".to_string())
        );
        assert_eq!(rows[0][1], ("title".to_string(), "hello world".to_string()));
    }
}
