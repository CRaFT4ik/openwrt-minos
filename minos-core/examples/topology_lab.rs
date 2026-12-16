#[cfg(target_os = "linux")]
fn main() {
    match minos_core::topology::observe() {
        Ok(_) => println!("topology-ok"),
        Err(error) => {
            eprintln!("topology-{error:?}");
            std::process::exit(1)
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
