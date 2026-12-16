fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        minos_cli::daemon(minos_core::service::Unavailable)
    }
    #[cfg(not(target_os = "linux"))]
    std::process::ExitCode::FAILURE
}
