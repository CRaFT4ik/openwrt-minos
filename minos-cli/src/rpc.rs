use minos_core::service::{self, Error, Method, Reply};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

const MAX_INPUT: usize = 8192;

fn methods() -> Value {
    let edit = json!({"tab":"String","payload":"String"});
    json!({"status":{},"setup":{},"setup_review":edit,"setup_poll":edit,"setup_cancel":edit,"setup_confirm":edit,"setup_finish":edit,"events":{},"site":{},"resolver":{},"recovery":{},"migration":{},"jobs":{"payload":"String"},"catalog":{"payload":"String"},"review":edit,"cancel":edit,"submit":edit,"reconnect":edit,"propose":edit,"proposal":edit,"approve":edit,"discard":edit,"trial_ready":edit,"trial_start":edit,"trial_poll":edit,"trial_finish":edit,"trial_cancel":edit})
}

// rpcd supplies the session as reserved metadata. It is never in the
// method signature. The tab nonce has no authority of its own.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(default, deserialize_with = "provided")]
    ubus_rpc_session: Option<String>,
    #[serde(default, deserialize_with = "provided")]
    tab: Option<String>,
    #[serde(default, deserialize_with = "provided")]
    payload: Option<String>,
}
fn provided<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
fn forward(dir: &Path, method: Method, input: &[u8]) -> Result<Reply, Error> {
    if input.len() > MAX_INPUT || input.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::Malformed);
    }
    let request: Envelope = serde_json::from_slice(input).map_err(|_| Error::Malformed)?;
    if matches!(
        method,
        Method::Status
            | Method::Events
            | Method::Setup
            | Method::Site
            | Method::Resolver
            | Method::Recovery
            | Method::Migration
    ) {
        if request.tab.is_some() || request.payload.is_some() {
            return Err(Error::Malformed);
        }
        return service::call(dir, method, None, None, "{}");
    }
    if matches!(method, Method::Catalog | Method::Jobs) {
        if request.tab.is_some() {
            return Err(Error::Malformed);
        }
        return service::call(
            dir,
            method,
            None,
            None,
            request.payload.as_deref().ok_or(Error::Malformed)?,
        );
    }
    let editor = request.ubus_rpc_session.as_deref().ok_or(Error::Denied)?;
    let tab = request.tab.as_deref().ok_or(Error::Denied)?;
    let payload = request.payload.as_deref().ok_or(Error::Malformed)?;
    service::call(dir, method, Some(editor), Some(tab), payload)
}

fn input() -> Result<Vec<u8>, Error> {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut bytes = Vec::with_capacity(MAX_INPUT + 1);
    let mut buf = [0; 1024];
    let mut fd = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    let mut stdin = io::stdin().lock();
    loop {
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        // SAFETY: fd is a single writable pollfd for the process input pipe.
        if left == 0 || unsafe { libc::poll(&mut fd, 1, left as i32) } <= 0 {
            return Err(Error::Unavailable);
        }
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            return Ok(bytes);
        }
        if bytes.len() + n > MAX_INPUT {
            return Err(Error::Malformed);
        }
        bytes.extend_from_slice(&buf[..n])
    }
}

/// One rpcd-exec invocation, one reply. The process deadline also covers
/// a wedged caller on stdout. Errors never include the supplied bytes.
pub fn rpcd() -> ExitCode {
    // SAFETY: dedicated one-shot binary. No other alarms or signal handlers.
    unsafe {
        libc::alarm(5);
    }
    let args: Vec<_> = env::args_os().skip(1).take(3).collect();
    let value = match args.as_slice() {
        [arg] if arg == "list" => methods(),
        [cmd, name] if cmd == "call" => {
            let method = match name.to_str() {
                Some("status") => Method::Status,
                Some("events") => Method::Events,
                Some("jobs") => Method::Jobs,
                Some("setup") => Method::Setup,
                Some("setup_review") => Method::SetupReview,
                Some("setup_poll") => Method::SetupPoll,
                Some("setup_cancel") => Method::SetupCancel,
                Some("setup_confirm") => Method::SetupConfirm,
                Some("setup_finish") => Method::SetupFinish,
                Some("site") => Method::Site,
                Some("resolver") => Method::Resolver,
                Some("recovery") => Method::Recovery,
                Some("migration") => Method::Migration,
                Some("propose") => Method::Propose,
                Some("proposal") => Method::Proposal,
                Some("approve") => Method::Approve,
                Some("discard") => Method::Discard,
                Some("trial_ready") => Method::TrialReady,
                Some("trial_start") => Method::TrialStart,
                Some("trial_poll") => Method::TrialPoll,
                Some("trial_finish") => Method::TrialFinish,
                Some("trial_cancel") => Method::TrialCancel,
                Some("reconnect") => Method::Reconnect,
                Some("catalog") => Method::Catalog,
                Some("review") => Method::Review,
                Some("cancel") => Method::Cancel,
                Some("submit") => Method::Submit,
                _ => return ExitCode::FAILURE,
            };
            match input().and_then(|bytes| forward(Path::new(super::RUNTIME), method, &bytes)) {
                Ok(reply) => json!({"result":reply}),
                Err(error) => json!({"error":error}),
            }
        }
        _ => return ExitCode::FAILURE,
    };
    let mut out = io::stdout().lock();
    if writeln!(out, "{value}").and_then(|()| out.flush()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use minos_core::{service::Unavailable, store::Store};
    use std::{fs, os::unix::fs::DirBuilderExt, sync::atomic::Ordering, thread};

    #[test]
    fn unavailable_runtime_never_commits_or_leaks_and_restart_expires() {
        let root = std::env::temp_dir().join(format!("minos-plugin-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let dir = root.join("runtime");
        let store = root.join("store");
        let editor = "ab12cd34".repeat(4);
        let tab = "ef56ab78".repeat(4);
        let start = || {
            crate::STOP.store(false, Ordering::Release);
            let store = Store::open_for_test(&store).unwrap();
            let server = crate::bind(&dir, store, Unavailable).unwrap();
            thread::spawn(move || server.run(&crate::STOP).unwrap())
        };
        let send = |method, session: &str, payload: Value| {
            let wire = json!({"ubus_rpc_session":session,"tab":tab,"payload":payload.to_string()});
            forward(&dir, method, &serde_json::to_vec(&wire).unwrap())
                .map(|r| serde_json::to_value(r).unwrap())
        };
        let status = || {
            forward(
                &dir,
                Method::Status,
                &serde_json::to_vec(&json!({"ubus_rpc_session":editor})).unwrap(),
            )
            .map(|r| serde_json::to_value(r).unwrap())
        };
        assert_eq!(status(), Err(Error::Unavailable));
        let worker = start();
        let events = || {
            let reply = forward(
                &dir,
                Method::Events,
                &serde_json::to_vec(&json!({"ubus_rpc_session":editor})).unwrap(),
            )
            .unwrap();
            let response = json!({"result":reply});
            assert!(
                !response.to_string().contains(&editor) && !response.to_string().contains(&tab)
            );
            response["result"]["events"].clone()
        };
        let payload = json!({"section":"listeners","offset":0}).to_string();
        let reply = forward(
            &dir,
            Method::Catalog,
            json!({"payload":payload,"ubus_rpc_session":editor})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(json!(reply)["items"][0]["port"], 10800);
        let catalog = |section: &str| {
            let payload = json!({"section":section,"offset":0}).to_string();
            let reply = forward(
                &dir,
                Method::Catalog,
                json!({"payload":payload}).to_string().as_bytes(),
            )
            .unwrap();
            json!(reply)["items"].clone()
        };
        assert_eq!(catalog("dns_profiles")[0]["resolver"], "system");
        assert_eq!(catalog("dns"), json!([{"id":"local"}]));
        assert_eq!(catalog("subscription_schedules"), json!([]));
        assert_eq!(catalog("updates"), json!([]));
        let row = json!({"section":"feeds","op":"insert","id":"example","index":0,"value":{"id":"example","kind":"feed"}});
        let body = |url: &str| json!({"version":1,"base_revision":"0","patch":{"row":row},"private":{"url":url}});
        assert!(matches!(
            send(
                Method::Review,
                &editor,
                body("http://hidden.example/marker")
            ),
            Err(Error::Malformed)
        ));
        let reply = send(
            Method::Review,
            &editor,
            body("https://hidden.example/marker"),
        )
        .unwrap();
        assert!(!reply.to_string().contains("marker") && reply["changes"] == json!({"row":row}));
        assert!(catalog("feeds") == json!([]) && catalog("node_details") == json!([]));
        assert_eq!(catalog("rules"), json!([]));
        assert_eq!(catalog("rule_ids"), json!([]));
        let mut profile = catalog("route_profiles")[0].clone();
        assert_eq!(profile["fallback"], "block");
        profile["fallback"] = json!("direct");
        let row = json!({"section":"route_profiles","op":"replace","id":"main","value":profile});
        let proposal = send(
            Method::Review,
            &editor,
            json!({"version":1,"base_revision":"0","patch":{"row":row}}),
        )
        .unwrap();
        assert_eq!(proposal["changes"]["row"], row);
        assert_eq!(proposal["warnings"], json!(["access_change"]));
        assert_eq!(
            send(
                Method::Submit,
                &editor,
                json!({"version":1,"base_revision":"0","acknowledge_access":true,"edit_id":proposal["edit_id"]})
            ),
            Err(Error::Unavailable)
        );
        assert_eq!(catalog("route_profiles")[0]["fallback"], "block");
        let startup = events();
        assert_eq!(startup.as_array().unwrap().len(), 1);
        assert_eq!(startup[0]["code"], "started");
        let snapshot = status().unwrap();
        assert_eq!(events()[0]["code"], "unavailable");
        assert_eq!(snapshot["runtime"], Value::Null);
        let review = || {
            send(
                Method::Review,
                &editor,
                json!({"version":1,"base_revision":"0","patch":{"kill_switch":false}}),
            )
            .unwrap()
        };
        let r = review();
        assert!(!r.to_string().contains(&editor) && !r.to_string().contains(&tab));
        assert_eq!(r["changes"]["kill_switch"], false);
        let approve = |r: Value| json!({"version":1,"base_revision":"0","acknowledge_disarm":true,"edit_id":r["edit_id"]});
        let approval = approve(r);
        assert_eq!(
            send(Method::Submit, &"1234abcd".repeat(4), approval.clone()),
            Err(Error::ExpiredEdit)
        );
        assert_eq!(
            send(Method::Submit, &editor, approval.clone()),
            Err(Error::Unavailable)
        );
        assert_eq!(
            send(Method::Submit, &editor, approval),
            Err(Error::ExpiredEdit)
        );
        let approval = approve(review());
        crate::stop(libc::SIGTERM);
        worker.join().unwrap();
        assert_eq!(status(), Err(Error::Unavailable));
        let worker = start();
        assert_eq!(
            send(Method::Submit, &editor, approval),
            Err(Error::ExpiredEdit)
        );
        assert_eq!(status().unwrap(), snapshot);
        crate::stop(libc::SIGTERM);
        worker.join().unwrap();
        assert_eq!(
            Store::open_for_test(&store)
                .unwrap()
                .load()
                .unwrap()
                .revision,
            0
        );
        fs::remove_dir_all(root).unwrap();
    }
}
