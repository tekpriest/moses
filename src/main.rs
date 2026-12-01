use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    if moses::dns::pushed::is_openvpn_up_hook() {
        return match moses::dns::pushed::capture_from_environment() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("moses: could not capture OpenVPN-pushed DNS options: {error:#}");
                ExitCode::FAILURE
            }
        };
    }
    match moses::cli::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("moses: {error:#}");
            ExitCode::FAILURE
        }
    }
}
