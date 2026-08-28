use std::collections::HashMap;

use crate::adb::Adb;
use crate::logcat::{CrashEvidence, LogLine, LogcatMonitor};
use crate::payloads::SECRET_MARKERS;

pub fn protection_levels(adb: &Adb) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = adb.shell_checked(&["pm", "list", "permissions", "-f"]) else {
        return map;
    };
    let mut name: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("+ permission:") {
            name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("permission:") {
            name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("protectionLevel:") {
            if let Some(current) = name.take() {
                map.insert(current, normalize_protection(rest.trim()));
            }
        }
    }
    map
}

fn normalize_protection(raw: &str) -> String {
    let base = raw.split('|').next().unwrap_or(raw).trim();
    match base {
        "normal" | "0" => "normal",
        "dangerous" | "1" => "dangerous",
        "signature" | "2" => "signature",
        "signatureOrSystem" | "3" => "signatureOrSystem",
        "internal" => "internal",
        other => other,
    }
    .to_string()
}

#[derive(Debug)]
pub struct Harvest {
    pub crash: Option<CrashEvidence>,
    pub errors: Vec<String>,
    pub lines: Vec<LogLine>,
}

impl Harvest {
    pub fn reflects(&self, marker: &str) -> bool {
        self.lines.iter().any(|l| l.message.contains(marker))
    }

    pub fn matching(&self, needle: &str) -> Vec<String> {
        self.lines
            .iter()
            .filter(|l| l.message.contains(needle) || l.tag.contains(needle))
            .map(|l| format!("{} {}: {}", l.level, l.tag, l.message))
            .collect()
    }
}

pub fn harvest(logcat: &LogcatMonitor, mark: u64, package: &str) -> Harvest {
    let lines = logcat.collect_since(mark);
    let crash = crate::logcat::scan_or_none(&lines, package);
    let errors = lines
        .iter()
        .filter(|l| {
            l.tag != "AndroidRuntime"
                && matches!(l.level, 'E' | 'W')
                && (l.message.contains(package) || tag_belongs(&l.tag, package))
        })
        .map(|l| format!("{} {}: {}", l.level, l.tag, l.message))
        .take(40)
        .collect();
    Harvest {
        crash,
        errors,
        lines,
    }
}

pub fn settle_ms(ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

fn tag_belongs(tag: &str, package: &str) -> bool {
    package
        .rsplit('.')
        .next()
        .is_some_and(|leaf| tag.eq_ignore_ascii_case(leaf))
}

pub fn secret_hits(text: &str) -> Vec<String> {
    let lowered = text.to_lowercase();
    let mut hits: Vec<String> = SECRET_MARKERS
        .iter()
        .filter(|marker| lowered.contains(marker.to_lowercase().as_str()))
        .map(|marker| (*marker).to_string())
        .collect();
    hits.dedup();
    hits
}

pub fn canary_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("PROWL{") {
        let tail = &rest[start..];
        if let Some(end) = tail.find('}') {
            out.push(tail[..=end].to_string());
            rest = &tail[end + 1..];
        } else {
            break;
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn high_entropy_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | '"' | '\'' | '=' | ';'))
    {
        let token = raw.trim();
        if token.len() < 24 || token.len() > 512 {
            continue;
        }
        if !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'.'))
        {
            continue;
        }
        if shannon_bits(token) > 3.6 {
            out.push(token.to_string());
        }
    }
    out.sort();
    out.dedup();
    out.truncate(10);
    out
}

fn shannon_bits(token: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in token.bytes() {
        counts[b as usize] += 1;
    }
    let len = token.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count == 0 {
            continue;
        }
        let p = f64::from(count) / len;
        entropy -= p * p.log2();
    }
    entropy
}
