//! Standalone entry for an explicitly commissioned, physically isolated image.
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        use minos_core::isolated_rescue;
        let mut args = std::env::args_os().skip(1);
        let action = args.next();
        if args.next().is_some() {
            return ExitCode::FAILURE;
        }
        let result = match action.as_deref().and_then(|s| s.to_str()) {
            Some("early") => isolated_rescue::early(),
            Some("watch") => {
                isolated_rescue::watch(|stage| eprintln!("minos-rescue watch {stage:?}"))
            }
            Some("verify") => isolated_rescue::verify(),
            _ => return ExitCode::FAILURE,
        };
        match result {
            Ok(()) => return ExitCode::SUCCESS,
            Err(stage) => eprintln!("minos-rescue {stage:?}"),
        }
    }
    ExitCode::FAILURE
}
