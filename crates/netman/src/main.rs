mod cli;
mod client;
mod edit;
mod output;

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let matches = cli::command().get_matches();
    let json = matches.get_flag("json");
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
