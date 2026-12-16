//! Linux lab-only GeoView adapter for the cached ARM binary under QEMU.
use std::{
    env, fs,
    io::{self, Write},
    os::unix::process::CommandExt,
    path::Path,
    process::Command,
};
fn main() {
    let exe = env::current_exe().unwrap();
    let root = exe.parent().unwrap();
    assert!(env::args()
        .skip(1)
        .all(|s| !s.contains("private") && !s.contains("sample")));
    let mode = fs::read_to_string(root.join("mode")).unwrap_or_default();
    match mode.as_str() {
        "wrong" => {
            println!("Available codes:\nNOTLOCAL");
            return;
        }
        "large" => {
            io::stdout().write_all(&vec![65; 2 << 20]).unwrap();
            return;
        }
        "stderr" => {
            eprintln!("secret-error");
            return;
        }
        "failure" => std::process::exit(5),
        "contention" => {
            fs::create_dir(root.join("ready")).unwrap();
            while !root.join("release").exists() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            std::process::exit(5);
        }
        "timeout" => {
            std::thread::sleep(std::time::Duration::from_secs(8));
            return;
        }
        "edited" => {
            fs::set_permissions(
                "geoip.dat",
                std::os::unix::fs::PermissionsExt::from_mode(0o644),
            )
            .unwrap();
        }
        _ => {}
    }
    let tools = Path::new(env!("MINOS_TOOLS"));
    let _ = Command::new(tools.join("qemu-dist/usr/bin/qemu-aarch64"))
        .arg("-L")
        .arg(tools.join("arm-lib"))
        .arg(tools.join("geoview-0.2.9"))
        .args(env::args_os().skip(1))
        .exec();
    std::process::exit(6);
}
