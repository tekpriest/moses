use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match moses::cli::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("moses: {error:#}");
            ExitCode::FAILURE
        }
    }
}
