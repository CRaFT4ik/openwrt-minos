//! Read-only probe for an isolated guest or disposable namespace.
#[cfg(target_os = "linux")]
fn main() {
    use minos_core::{firewall::observe, transit::Policy};
    match observe(&Policy::default(), None) {
        Ok(state) => println!("nft-only {state:?}"),
        Err(error) => {
            println!("blocked {error:?}");
            std::process::exit(1)
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
