use minos_core::api::{Request, Response};
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

fn text(out: &mut impl Write, response: &Response) -> io::Result<()> {
    for issue in &response.issues {
        if issue.code == "usage" {
            writeln!(
                out,
                "usage: minos-cli (check | import passwall2 --preview) [--json]"
            )?;
        } else {
            write!(out, "{}", issue.field)?;
            if let Some(i) = issue.index {
                write!(out, "[{i}]")?;
            }
            writeln!(out, " {}", issue.code)?;
        }
    }
    if let Some(report) = &response.preview {
        writeln!(out, "mapped sections {:?}", report.mapped)?;
        for (label, findings) in [
            ("ignored", &report.ignored),
            ("unsupported", &report.unsupported),
        ] {
            for finding in findings {
                write!(out, "{label}")?;
                if let Some(i) = finding.section {
                    write!(out, " section {i}")?;
                }
                writeln!(out, " {} blocking={}", finding.reason, finding.blocking)?;
            }
        }
        for difference in &report.differences {
            writeln!(out, "difference {difference}")?;
        }
    }
    if let Some(p) = &response.policy {
        writeln!(
            out,
            "valid revision={} kill_switch={} client_vpn={} router_vpn={}",
            p.revision, p.kill_switch, p.client_vpn, p.router_vpn
        )?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<_> = env::args_os().skip(1).collect();
    let json = args.last().is_some_and(|s| s == "--json");
    if json {
        args.pop();
    }
    let response = match args.as_slice() {
        [cmd] if cmd == "check" => Request::Check.execute(io::stdin().lock()),
        [cmd, source, mode] if cmd == "import" && source == "passwall2" && mode == "--preview" => {
            Request::PreviewPasswall2.execute(io::stdin().lock())
        }
        _ => Response::usage(),
    };
    let mut out = io::stdout().lock();
    let result = if json {
        serde_json::to_writer(&mut out, &response)
            .map_err(io::Error::other)
            .and_then(|_| writeln!(out))
    } else {
        text(&mut out, &response)
    };
    if result.and_then(|_| out.flush()).is_ok() && response.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
