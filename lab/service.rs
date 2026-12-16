//! Disposable OpenWrt image only. Never package or install with production.
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use minos_core::{
        model::Document,
        service::{
            Completion, Observation, Outcome, Preparation, Prepared, Protection, Route, Runtime,
        },
    };
    struct Lab;
    impl Runtime for Lab {
        fn ready(&mut self, _: &Document) -> bool {
            true
        }
        fn observe(&mut self, d: &Document) -> Option<Observation> {
            let client = if d.client_vpn {
                Route::Vpn
            } else if d.kill_switch {
                Route::Blocked
            } else {
                Route::Direct
            };
            let router = if d.router_vpn {
                Route::Vpn
            } else {
                Route::Direct
            };
            let guard = if d.kill_switch {
                Protection::Active
            } else {
                Protection::Off
            };
            Observation::now(d.revision, Some(client), Some(router), Some(guard)).ok()
        }
        fn complete(&mut self, phase: Completion<'_>) -> Outcome {
            if phase.check().is_ok() {
                Outcome::Verified
            } else {
                Outcome::Uncertain
            }
        }
        fn prepare(&mut self, phase: Preparation<'_>) -> Prepared {
            let staged = phase.guarded();
            if staged.router_vpn && !staged.client_vpn {
                Prepared::Rejected
            } else {
                Prepared::Guarded
            }
        }
    }
    minos_cli::daemon(Lab)
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
