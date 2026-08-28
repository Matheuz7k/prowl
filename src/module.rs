use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use crate::adb::Adb;
use crate::error::{Error, Result};
use crate::logcat::LogcatMonitor;
use crate::report::Report;
use crate::surface::Surface;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Enumerate,
    Attack,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub rate_per_sec: f64,
    pub concurrency: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            rate_per_sec: 4.0,
            concurrency: 1,
        }
    }
}

impl Limits {
    pub fn interval(&self) -> Duration {
        if self.rate_per_sec <= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(1.0 / self.rate_per_sec)
        }
    }

    pub fn workers(&self) -> usize {
        self.concurrency.max(1)
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl RateLimiter {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: Mutex::new(None),
        }
    }

    pub fn wait(&self) {
        if self.interval.is_zero() {
            return;
        }
        let sleep_for = {
            let Ok(mut guard) = self.last.lock() else {
                return;
            };
            let now = Instant::now();
            let wait = match *guard {
                Some(previous) => {
                    let elapsed = now.duration_since(previous);
                    self.interval.checked_sub(elapsed).unwrap_or(Duration::ZERO)
                }
                None => Duration::ZERO,
            };
            *guard = Some(now + wait);
            wait
        };
        if !sleep_for.is_zero() {
            thread::sleep(sleep_for);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ModuleOptions {
    pub iterations: u64,
    pub seed: u64,
    pub authorities: Vec<String>,
    pub actions: Vec<String>,
    pub aggressive: bool,
    pub only_reachable: bool,
}

#[derive(Debug)]
pub struct Context<'a> {
    pub adb: &'a Adb,
    pub package: &'a str,
    pub logcat: &'a LogcatMonitor,
    pub limits: Limits,
    pub settle: Duration,
    pub options: ModuleOptions,
    surface: Option<&'a Surface>,
    rate: RateLimiter,
}

impl<'a> Context<'a> {
    pub fn new(
        adb: &'a Adb,
        package: &'a str,
        logcat: &'a LogcatMonitor,
        surface: Option<&'a Surface>,
        limits: Limits,
        settle: Duration,
        options: ModuleOptions,
    ) -> Self {
        Self {
            adb,
            package,
            logcat,
            limits,
            settle,
            options,
            surface,
            rate: RateLimiter::new(limits.interval()),
        }
    }

    pub fn surface(&self) -> Result<&Surface> {
        self.surface.ok_or(Error::MissingSurface)
    }

    pub fn maybe_surface(&self) -> Option<&Surface> {
        self.surface
    }

    pub fn throttle(&self) {
        self.rate.wait();
    }

    pub fn rate(&self) -> &RateLimiter {
        &self.rate
    }

    pub fn settle_now(&self) {
        thread::sleep(self.settle);
    }
}

pub trait Module: Send + Sync + std::fmt::Debug {
    fn name(&self) -> &'static str;
    fn phase(&self) -> Phase;
    fn about(&self) -> &'static str;
    fn run(&self, ctx: &Context<'_>) -> Result<Report>;
}

pub fn map_parallel<T, R, F>(items: Vec<T>, workers: usize, rate: &RateLimiter, f: F) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(T) -> R + Sync,
{
    if workers <= 1 || items.len() <= 1 {
        return items
            .into_iter()
            .map(|item| {
                rate.wait();
                f(item)
            })
            .collect();
    }

    let queue: Mutex<Vec<(usize, T)>> = Mutex::new(items.into_iter().enumerate().collect());
    let collected: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::new());
    let f_ref = &f;
    let queue_ref = &queue;
    let collected_ref = &collected;

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(move || loop {
                let next = {
                    let Ok(mut guard) = queue_ref.lock() else {
                        return;
                    };
                    guard.pop()
                };
                let Some((idx, item)) = next else { return };
                rate.wait();
                let result = f_ref(item);
                if let Ok(mut out) = collected_ref.lock() {
                    out.push((idx, result));
                }
            });
        }
    });

    let mut out = collected.into_inner().unwrap_or_default();
    out.sort_by_key(|(idx, _)| *idx);
    out.into_iter().map(|(_, r)| r).collect()
}
