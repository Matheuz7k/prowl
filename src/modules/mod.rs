mod broadcasts;
mod common;
mod deeplinks;
mod enumerate;
mod intents;
mod leaks;
mod providers;

pub use broadcasts::BroadcastModule;
pub use deeplinks::DeeplinkModule;
pub use enumerate::{discover, surface_findings, EnumerateModule};
pub use intents::IntentFuzzModule;
pub use leaks::LeakModule;
pub use providers::ProviderModule;

use crate::module::Module;

pub fn builtin() -> Vec<Box<dyn Module>> {
    vec![
        Box::new(EnumerateModule),
        Box::new(ProviderModule),
        Box::new(IntentFuzzModule),
        Box::new(DeeplinkModule),
        Box::new(BroadcastModule),
        Box::new(LeakModule),
    ]
}
