mod cli;
mod client;
mod output;

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let matches = cli::command().get_matches();
    let json = matches.get_flag("json");
    let config = matches
        .subcommand_matches("config")
        .is_some_and(|m| m.subcommand_name() == Some("show"));
    match cli::run(&matches).await {
        Ok(value) => match output::result(&value, json, config) {
            Ok(()) => ExitCode::SUCCESS,
            Err(_) => ExitCode::FAILURE,
        },
        Err(error) => {
            output::error(&error, json);
            ExitCode::from(error.exit_code)
        }
    }
}
