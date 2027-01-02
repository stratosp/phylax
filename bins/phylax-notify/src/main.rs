//! Session helper: shows notifications with Allow, Revert, Keep blocked and Details buttons
//! and warns if phylaxd disappears from the bus.

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .without_time()
        .init();
    let connected = async {
        Ok::<_, zbus::Error>((
            zbus::Connection::system().await?,
            zbus::Connection::session().await?,
        ))
    };
    let result = match connected.await {
        Ok((system, session)) => phylax_notify::run(system, session).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            ExitCode::FAILURE
        }
    }
}
