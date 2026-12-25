//! WSUP relay binary. Loopback-only by default.
//!
//! Usage: wsup-relay [--bind 127.0.0.1:8788] [--token-env WSUP_RELAY_TOKEN]

use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let mut bind: SocketAddr = "127.0.0.1:8788".parse().expect("default bind");
    let mut token_env = "WSUP_RELAY_TOKEN".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--bind" => {
                let v = args.next().expect("--bind needs a value");
                bind = v.parse().expect("--bind must be an IP:port");
            }
            "--token-env" => {
                token_env = args.next().expect("--token-env needs a value");
            }
            "-h" | "--help" => {
                println!(
                    "Usage: wsup-relay [--bind 127.0.0.1:8788] [--token-env WSUP_RELAY_TOKEN]"
                );
                println!("Binds loopback by default. The relay forwards opaque envelopes only.");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    if !bind.ip().is_loopback() {
        eprintln!(
            "WARNING: binding non-loopback address {bind}; envelopes stay opaque but \
             metadata (routing ids, timing, sizes) becomes network-visible. Loopback is the supported MVP profile."
        );
    }
    let token = std::env::var(&token_env).unwrap_or_default();
    if token.len() < 16 {
        eprintln!("refusing to start: set {token_env} to a random token of at least 16 characters");
        std::process::exit(2);
    }
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .expect("bind relay listener");
    println!("wsup-relay listening on ws://{bind}/ws (opaque envelopes only, no payload logging)");
    wsup_relay::serve(listener, &token).await;
}
