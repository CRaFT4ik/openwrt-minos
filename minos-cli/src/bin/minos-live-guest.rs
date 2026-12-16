fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        minos_cli::guest_daemon()
    }
    #[cfg(not(target_os = "linux"))]
    std::process::ExitCode::FAILURE
}
