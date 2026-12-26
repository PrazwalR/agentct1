use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

type Error = Box<dyn std::error::Error>;

/// A setting that is present but unusable is an error: falling back to a default would
/// start the service somewhere the operator did not ask for. Empty counts as unset.
fn setting<T: FromStr>(name: &str) -> Result<Option<T>, String> {
    match env::var(name) {
        Ok(text) if !text.is_empty() => text
            .parse()
            .map(Some)
            .map_err(|_| format!("{name} is not valid: {text:?}")),
        Ok(_) | Err(env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("{name}: {e}")),
    }
}

async fn stop_signal() {
    let interrupt = async {
        tokio::signal::ctrl_c()
            .await
            .expect("cannot listen for ctrl-c");
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        signal(SignalKind::terminate())
            .expect("cannot listen for SIGTERM")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let port: u16 = setting("AGENTCTL_ENGINE_PORT")?.unwrap_or(8088);
    // Loopback-only by default, matching the Node control plane.
    let host: IpAddr = setting("AGENTCTL_ENGINE_HOST")?.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let token: Option<String> = setting("AGENTCTL_ENGINE_TOKEN")?;
    if token.is_none() && !host.is_loopback() {
        return Err(format!("refusing to listen on {host} without AGENTCTL_ENGINE_TOKEN").into());
    }

    let listener = tokio::net::TcpListener::bind(SocketAddr::from((host, port))).await?;
    println!(
        "agentctl-engine listening on http://{}",
        listener.local_addr()?
    );
    axum::serve(listener, agentctl_engine::api::app(token))
        .with_graceful_shutdown(stop_signal())
        .await?;
    Ok(())
}
