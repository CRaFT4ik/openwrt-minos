//! Standalone entry for an explicitly commissioned OpenWrt image.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use minos_core::protected_startup;
        let mut args = std::env::args_os().skip(1);
        let action = args.next();
        if args.next().is_some() {
            return ExitCode::FAILURE;
        }
        let result = match action.as_deref().and_then(|s| s.to_str()) {
            Some("discard") => protected_startup::discard_unpublished(),
            Some("early") => protected_startup::early(),
            Some("watch") => {
                protected_startup::watch(|stage| eprintln!("minos-rescue watch {stage:?}"))
            }
            Some("verify") => protected_startup::verify(),
            _ => return ExitCode::FAILURE,
        };
        match result {
            Ok(()) => return ExitCode::SUCCESS,
            Err(stage) => eprintln!("minos-rescue {stage:?}"),
        }
    }
    ExitCode::FAILURE
}
