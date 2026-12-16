//! Counts only. Never attests readiness or changes configuration.
#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use minos_core::dns::openwrt::capture;
    match capture().and_then(|c| c.report(Default::default())) {
        Ok(report) => {
            let i = report.inventory;
            println!(
                "OK installed={} running={} automatic={} backup={} force={} listeners={} \
                 servers={} domains={} included={} bootstrap={} ecs={}",
                i.proxy.is_some(),
                i.proxy.as_ref().is_some_and(|p| p.running),
                i.automatic,
                i.backup_present,
                i.force_dns,
                i.proxy.map_or(0, |p| p.listeners.len()),
                i.active.servers.len(),
                i.persisted.domains.len(),
                i.included.len(),
                report
                    .endpoints
                    .iter()
                    .map(|e| e.bootstrap.len())
                    .sum::<usize>(),
                report.endpoints.iter().any(|e| e.ecs),
            );
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!("ERROR {e:?}");
            std::process::ExitCode::FAILURE
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1)
}
