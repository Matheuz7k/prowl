use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use regex::Regex;

use crate::adb::Adb;
use crate::error::{Error, Result};

const CAPACITY: usize = 40_000;
const PATTERN: &str =
    r"^\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+\s+(\d+)\s+(\d+)\s+([VDIWEFAS])\s+([^:]*?):\s?(.*)$";

#[derive(Clone, Debug)]
pub struct LogLine {
    pub seq: u64,
    pub pid: i64,
    pub level: char,
    pub tag: String,
    pub message: String,
    pub raw: String,
}

#[derive(Clone, Debug)]
pub struct CrashEvidence {
    pub kind: CrashKind,
    pub process: Option<String>,
    pub headline: String,
    pub stack: Vec<String>,
    pub first_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashKind {
    JavaException,
    NativeSignal,
    ApplicationNotResponding,
}

#[derive(Debug)]
pub struct LogcatMonitor {
    inner: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

#[derive(Debug)]
struct Shared {
    lines: Mutex<VecDeque<LogLine>>,
    seq: AtomicU64,
    running: AtomicBool,
    child: Mutex<Option<std::process::Child>>,
}

pub fn compile_parser() -> Result<Regex> {
    Regex::new(PATTERN).map_err(|e| Error::Parse {
        subject: "logcat pattern".to_string(),
        detail: e.to_string(),
    })
}

impl LogcatMonitor {
    pub fn start(adb: &Adb) -> Result<Self> {
        let parser = compile_parser()?;
        let _ = adb.run(["logcat", "-c"]);
        let mut child = adb.spawn(["logcat", "-v", "threadtime"])?;
        let stdout = child.stdout.take();
        let inner = Arc::new(Shared {
            lines: Mutex::new(VecDeque::with_capacity(1024)),
            seq: AtomicU64::new(0),
            running: AtomicBool::new(true),
            child: Mutex::new(Some(child)),
        });
        let worker_inner = Arc::clone(&inner);
        let worker = thread::spawn(move || {
            let Some(stdout) = stdout else {
                worker_inner.running.store(false, Ordering::SeqCst);
                return;
            };
            let mut reader = BufReader::new(stdout);
            let mut buf = String::new();
            loop {
                buf.clear();
                match reader.read_line(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = buf.trim_end_matches(['\r', '\n']);
                        let seq = worker_inner.seq.fetch_add(1, Ordering::SeqCst);
                        let parsed = parse_line(&parser, seq, trimmed);
                        if let Ok(mut lines) = worker_inner.lines.lock() {
                            if lines.len() >= CAPACITY {
                                lines.pop_front();
                            }
                            lines.push_back(parsed);
                        }
                    }
                }
            }
            worker_inner.running.store(false, Ordering::SeqCst);
        });
        Ok(Self {
            inner,
            worker: Some(worker),
        })
    }

    pub fn running(&self) -> bool {
        self.inner.running.load(Ordering::SeqCst)
    }

    pub fn mark(&self) -> u64 {
        self.inner.seq.load(Ordering::SeqCst)
    }

    pub fn collect_since(&self, mark: u64) -> Vec<LogLine> {
        self.inner.lines.lock().map_or_else(
            |_| Vec::new(),
            |lines| lines.iter().filter(|l| l.seq >= mark).cloned().collect(),
        )
    }

    pub fn scan_crash(&self, mark: u64, package: &str) -> Option<CrashEvidence> {
        scan_crash_lines(&self.collect_since(mark), package)
    }
}

pub fn scan_or_none(lines: &[LogLine], package: &str) -> Option<CrashEvidence> {
    scan_crash_lines(lines, package)
}

impl Drop for LogcatMonitor {
    fn drop(&mut self) {
        self.inner.running.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.inner.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn parse_line(parser: &Regex, seq: u64, raw: &str) -> LogLine {
    parser.captures(raw).map_or_else(
        || LogLine {
            seq,
            pid: -1,
            level: '?',
            tag: String::new(),
            message: raw.to_string(),
            raw: raw.to_string(),
        },
        |caps| LogLine {
            seq,
            pid: caps
                .get(1)
                .and_then(|m| m.as_str().parse::<i64>().ok())
                .unwrap_or(-1),
            level: caps
                .get(3)
                .and_then(|m| m.as_str().chars().next())
                .unwrap_or('?'),
            tag: caps.get(4).map_or("", |m| m.as_str()).trim().to_string(),
            message: caps.get(5).map_or("", |m| m.as_str()).to_string(),
            raw: raw.to_string(),
        },
    )
}

fn scan_crash_lines(lines: &[LogLine], package: &str) -> Option<CrashEvidence> {
    for (idx, line) in lines.iter().enumerate() {
        if line.tag == "AndroidRuntime"
            && line.level == 'E'
            && line.message.contains("FATAL EXCEPTION")
        {
            let block: Vec<&LogLine> = lines[idx..]
                .iter()
                .take_while(|l| l.tag == "AndroidRuntime" && l.level == 'E')
                .collect();
            if !block.iter().any(|l| l.message.contains(package)) {
                continue;
            }
            let headline = block
                .iter()
                .find(|l| l.message.contains("Exception") || l.message.contains("Error"))
                .map_or_else(|| line.message.clone(), |l| l.message.clone());
            let process = block
                .iter()
                .find_map(|l| l.message.strip_prefix("Process: ").map(str::to_string));
            return Some(CrashEvidence {
                kind: CrashKind::JavaException,
                process,
                headline,
                stack: block.iter().map(|l| l.message.clone()).collect(),
                first_seq: line.seq,
            });
        }

        if (line.tag == "libc" || line.tag == "DEBUG")
            && line.message.contains("Fatal signal")
            && lines.iter().any(|l| l.message.contains(package))
        {
            return Some(CrashEvidence {
                kind: CrashKind::NativeSignal,
                process: Some(package.to_string()),
                headline: line.message.clone(),
                stack: vec![line.message.clone()],
                first_seq: line.seq,
            });
        }

        if line.message.contains("ANR in ") && line.message.contains(package) {
            return Some(CrashEvidence {
                kind: CrashKind::ApplicationNotResponding,
                process: Some(package.to_string()),
                headline: line.message.clone(),
                stack: vec![line.message.clone()],
                first_seq: line.seq,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::{compile_parser, parse_line, scan_crash_lines, CrashKind, LogLine};

    fn lines_from(sample: &str) -> Vec<LogLine> {
        let parser = compile_parser().unwrap();
        sample
            .lines()
            .enumerate()
            .map(|(i, l)| parse_line(&parser, i as u64, l))
            .collect()
    }

    #[test]
    fn parses_threadtime() {
        let parser = compile_parser().unwrap();
        let l = parse_line(
            &parser,
            0,
            "08-27 12:34:56.789  1234  1250 E AndroidRuntime: FATAL EXCEPTION: main",
        );
        assert_eq!(l.pid, 1234);
        assert_eq!(l.level, 'E');
        assert_eq!(l.tag, "AndroidRuntime");
        assert_eq!(l.message, "FATAL EXCEPTION: main");
    }

    #[test]
    fn detects_java_crash_for_target() {
        let sample = "08-27 12:34:56.100  900  900 I ActivityManager: Start proc com.prowl.target\n\
08-27 12:34:57.000 1500 1500 E AndroidRuntime: FATAL EXCEPTION: main\n\
08-27 12:34:57.000 1500 1500 E AndroidRuntime: Process: com.prowl.target, PID: 1500\n\
08-27 12:34:57.000 1500 1500 E AndroidRuntime: java.lang.NumberFormatException: For input string: \"x\"\n\
08-27 12:34:57.000 1500 1500 E AndroidRuntime: \tat com.prowl.target.CrashActivity.onCreate(CrashActivity.java:20)";
        let ev = scan_crash_lines(&lines_from(sample), "com.prowl.target").unwrap();
        assert_eq!(ev.kind, CrashKind::JavaException);
        assert!(ev.headline.contains("NumberFormatException"));
        assert!(ev.stack.iter().any(|s| s.contains("CrashActivity")));
    }

    #[test]
    fn ignores_crash_from_other_package() {
        let sample = "08-27 12:34:57.000 1500 1500 E AndroidRuntime: FATAL EXCEPTION: main\n\
08-27 12:34:57.000 1500 1500 E AndroidRuntime: Process: com.other.app, PID: 1500\n\
08-27 12:34:57.000 1500 1500 E AndroidRuntime: java.lang.RuntimeException: nope";
        assert!(scan_crash_lines(&lines_from(sample), "com.prowl.target").is_none());
    }
}
