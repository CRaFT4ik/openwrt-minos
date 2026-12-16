//! Disposable OpenWrt image only. Never package or install with production.
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use minos_core::{
        model::Document,
        service::{Observation, Outcome, Protection, Route, Runtime},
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
        fn apply(&mut self, _: &Document, staged: &Document) -> Outcome {
            if staged.router_vpn && !staged.client_vpn {
                Outcome::Rejected
            } else {
                Outcome::Verified
            }
        }
    }
    minos_cli::daemon(Lab)
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
