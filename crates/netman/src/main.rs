mod cli;
mod client;
mod edit;
mod mcp;
mod output;
mod setup;

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let matches = cli::command().get_matches();
    let json = matches.get_flag("json");
    if matches.subcommand_name() == Some("mcp") {
        finish_service(cli::run_mcp(&matches).await, json);
    }
    if matches.subcommand_name() == Some("service") {
        finish_service(setup::run_service(&matches).await, json);
    }
    let config = matches
        .subcommand_matches("config")
        .is_some_and(|m| m.subcommand_name() == Some("show"));
    let mut sub = &matches;
    let mut path = Vec::new();
    while let Some((name, next)) = sub.subcommand() {
        path.push(name);
        sub = next;
    }
    let list_group = if path.last() == Some(&"list") {
        path.get(path.len() - 2).copied()
    } else {
        None
    };
    match cli::run(&matches).await {
        Ok(value) => match output::result(&value, json, config, list_group) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(error) => {
            if !error.reported {
                output::error(&error, json);
            }
            ExitCode::from(error.exit_code)
        }
    }
}

// A blocked Tokio worker must not delay process termination after lifecycle::run.
fn finish_service(result: client::Result<()>, json: bool) -> ! {
    let code = match result {
        Ok(()) => 0,
        Err(error) => {
            output::error(&error, json);
            error.exit_code
        }
    };
    std::process::exit(i32::from(code));
}

#[cfg(test)]
mod tests {
    #[test]
    fn service_exit_with_blocked_worker() {
        // Exercise the same exit path as service run in an isolated process.
        const CHILD: &str = "NETMAN_TEST_BLOCKED_WORKER";
        if std::env::var_os(CHILD).is_some() {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (started, ready) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    std::thread::sleep(std::time::Duration::from_secs(30));
                });
                ready.await.unwrap();
                super::finish_service(Ok(()), false);
            });
        }
        let dir = tempfile::tempdir().unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        for key in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
        ] {
            command.env(key, dir.path());
        }
        let mut child = command
            .args(["--exact", "tests::service_exit_with_blocked_worker"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("service exit waited for the blocked worker");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
