//! WSUP client binary: CLI by default, loopback UI server with --ui.
//! Cryptography stays in wsup-crypto (Rust). The UI page only calls
//! this local process over 127.0.0.1 HTTP.

use axum::extract::State;
use axum::response::{Html, IntoResponse};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use serde::Deserialize;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{Mutex, mpsc};
use wsup_client::{ClientState, FileStore, OutCommand, connect, drive};
use wsup_core::RoutingId;

#[derive(Parser, Debug)]
#[command(
    name = "wsup-client",
    about = "WSUP experimental PQ messaging client (local only)"
)]
struct Args {
    /// Relay WebSocket URL
    #[arg(long, default_value = "ws://127.0.0.1:8788/ws")]
    relay: String,
    /// Env var holding the relay token
    #[arg(long, default_value = "WSUP_RELAY_TOKEN")]
    token_env: String,
    /// Env var holding the identity-store passphrase
    #[arg(long, default_value = "WSUP_PASSPHRASE")]
    passphrase_env: String,
    /// Encrypted identity store path
    #[arg(long, default_value = ".wsup/identity.store")]
    store: String,
    /// Store mode for a NEW store: passphrase (Argon2id file) or keyring
    /// (OS credential store). Existing stores keep their mode; mismatches fail.
    #[arg(long, default_value = "passphrase")]
    store_mode: String,
    /// Migrate an existing passphrase store to keyring mode, then continue
    #[arg(long)]
    migrate_to_keyring: bool,
    /// Migrate an existing keyring store to passphrase mode, then continue
    #[arg(long)]
    migrate_to_passphrase: bool,
    /// Peer routing id (hex) to connect to at startup
    #[arg(long)]
    peer: Option<String>,
    /// Serve the loopback UI on this address instead of the CLI, e.g. 127.0.0.1:8790
    #[arg(long)]
    ui: Option<String>,
}

struct UiState {
    client: Arc<Mutex<ClientState>>,
    cmd_tx: mpsc::Sender<OutCommand>,
}

#[derive(Debug, Deserialize)]
struct SendBody {
    text: String,
}
#[derive(Debug, Deserialize)]
struct ConnectBody {
    peer: String,
}
#[derive(Debug, Deserialize)]
struct VerifyBody {
    fingerprint: String,
}

async fn status_json(State(s): State<Arc<UiState>>) -> impl IntoResponse {
    let st = s.client.lock().await.status();
    Json(serde_json::json!(st))
}

async fn messages_json(State(s): State<Arc<UiState>>) -> impl IntoResponse {
    let c = s.client.lock().await;
    Json(serde_json::json!({
        "messages": c.received,
        "events": c.events,
    }))
}

async fn send_json(State(s): State<Arc<UiState>>, Json(b): Json<SendBody>) -> impl IntoResponse {
    let _ = s.cmd_tx.send(OutCommand::Text(b.text)).await;
    Json(serde_json::json!({"ok": true}))
}

async fn connect_json(
    State(s): State<Arc<UiState>>,
    Json(b): Json<ConnectBody>,
) -> impl IntoResponse {
    match RoutingId::from_hex(&b.peer) {
        Ok(peer) => {
            let _ = s.cmd_tx.send(OutCommand::StartHandshake(peer)).await;
            Json(serde_json::json!({"ok": true}))
        }
        Err(e) => Json(serde_json::json!({"ok": false, "error": e.to_string()})),
    }
}

async fn verify_json(
    State(s): State<Arc<UiState>>,
    Json(b): Json<VerifyBody>,
) -> impl IntoResponse {
    let mut c = s.client.lock().await;
    let peer_hex = c.status().peer_routing_hex;
    let result = match peer_hex.and_then(|h| RoutingId::from_hex(&h).ok()) {
        Some(peer) => c.mark_peer_verified(peer, &b.fingerprint),
        None => Err(wsup_client::ClientError::NoPeer),
    };
    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})),
        Err(e) => Json(serde_json::json!({"ok": false, "error": e.to_string()})),
    }
}

async fn reset_trust_json(State(s): State<Arc<UiState>>) -> impl IntoResponse {
    let mut c = s.client.lock().await;
    let peer_hex = c.status().peer_routing_hex;
    let result = match peer_hex.and_then(|h| RoutingId::from_hex(&h).ok()) {
        Some(peer) => c.reset_trust(peer),
        None => Err(wsup_client::ClientError::NoPeer),
    };
    match result {
        Ok(()) => Json(serde_json::json!({"ok": true})),
        Err(e) => Json(serde_json::json!({"ok": false, "error": e.to_string()})),
    }
}

/// Poll-printer for CLI mode: prints new events/messages as they appear.
async fn printer_loop(client: Arc<Mutex<ClientState>>) {
    let mut seen_events = 0usize;
    let mut seen_msgs = 0usize;
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let c = client.lock().await;
        while seen_events < c.events.len() {
            println!("[event] {}", c.events[seen_events]);
            seen_events += 1;
        }
        while seen_msgs < c.received.len() {
            let m = &c.received[seen_msgs];
            println!("[message from {}] {}", &m.from_hex[..8], m.text);
            seen_msgs += 1;
        }
    }
}

fn env_required(name: &str, min_len: usize) -> String {
    let v = std::env::var(name).unwrap_or_default();
    if v.len() < min_len {
        eprintln!(
            "error: set {name} to a secret of at least {min_len} characters (env only, never a CLI arg)"
        );
        std::process::exit(2);
    }
    v
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let token = env_required(&args.token_env, 16);
    let store_path = std::path::PathBuf::from(&args.store);
    let need_passphrase = |args: &Args| -> String {
        let p = env_required(&args.passphrase_env, 8);
        if p.len() < 12 {
            eprintln!("warning: passphrase under 12 characters is weak; use a long random one");
        }
        p
    };
    let existing_mode = wsup_client::store_is_keyring(&store_path);
    let store: Box<dyn wsup_client::IdentityStore> = match (
        args.migrate_to_keyring,
        args.migrate_to_passphrase,
    ) {
        (true, true) => {
            eprintln!(
                "error: --migrate-to-keyring and --migrate-to-passphrase are mutually exclusive"
            );
            std::process::exit(2);
        }
        (true, false) => {
            let passphrase = need_passphrase(&args);
            match wsup_client::migrate_passphrase_to_keyring(&store_path, &passphrase) {
                Ok(s) => {
                    println!("migrated identity store to OS keyring mode");
                    Box::new(s)
                }
                Err(e) => {
                    eprintln!("migration to keyring failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        (false, true) => {
            let passphrase = need_passphrase(&args);
            match wsup_client::migrate_keyring_to_passphrase(&store_path, &passphrase) {
                Ok(s) => {
                    println!("migrated identity store to passphrase mode");
                    Box::new(s)
                }
                Err(e) => {
                    eprintln!("migration to passphrase failed: {e}");
                    std::process::exit(2);
                }
            }
        }
        (false, false) => {
            let use_keyring = match existing_mode {
                Some(true) => true,
                Some(false) => false,
                None => match args.store_mode.as_str() {
                    "keyring" => true,
                    "passphrase" => false,
                    other => {
                        eprintln!(
                            "error: --store-mode must be passphrase or keyring (got {other})"
                        );
                        std::process::exit(2);
                    }
                },
            };
            if use_keyring {
                match wsup_client::KeyringStore::load_or_create(&store_path) {
                    Ok(s) => Box::new(s),
                    Err(e) => {
                        eprintln!("identity store error: {e}");
                        eprintln!(
                            "hint: no silent fallback — use --migrate-to-passphrase only if you intend to leave keyring mode"
                        );
                        std::process::exit(2);
                    }
                }
            } else {
                let passphrase = need_passphrase(&args);
                match FileStore::load_or_create(&store_path, &passphrase) {
                    Ok(s) => Box::new(s),
                    Err(e) => {
                        eprintln!("identity store error: {e}");
                        std::process::exit(2);
                    }
                }
            }
        }
    };
    let client = ClientState::new(store).expect("client state");
    let routing = client.routing();
    println!("WSUP client (EXPERIMENTAL — local research prototype, not audited)");
    println!("your routing id : {}", routing.to_hex());
    println!("your fingerprint: {}", client.fingerprint_display());
    println!("share routing id + fingerprint with your peer through a separate channel,");
    println!("then compare fingerprints out-of-band before trusting (see /help).");

    let ws = match connect(&args.relay, &token, routing).await {
        Ok(w) => w,
        Err(e) => {
            eprintln!("relay connection failed: {e}");
            eprintln!("start the relay first:  cargo run -p wsup-relay --release");
            std::process::exit(1);
        }
    };

    let client = Arc::new(Mutex::new(client));
    let (cmd_tx, cmd_rx) = mpsc::channel::<OutCommand>(32);
    tokio::spawn(drive(client.clone(), ws, cmd_rx));

    if let Some(peer_hex) = &args.peer {
        match RoutingId::from_hex(peer_hex) {
            Ok(peer) => {
                let _ = cmd_tx.send(OutCommand::StartHandshake(peer)).await;
            }
            Err(e) => {
                eprintln!("invalid --peer: {e}");
                std::process::exit(2);
            }
        }
    }

    if let Some(ui_addr) = &args.ui {
        let ui_state = Arc::new(UiState {
            client: client.clone(),
            cmd_tx: cmd_tx.clone(),
        });
        let app = Router::new()
            .route("/", get(|| async { Html(include_str!("ui.html")) }))
            .route("/api/status", get(status_json))
            .route("/api/messages", get(messages_json))
            .route("/api/send", post(send_json))
            .route("/api/connect", post(connect_json))
            .route("/api/verify", post(verify_json))
            .route("/api/reset-trust", post(reset_trust_json))
            .with_state(ui_state);
        let listener = tokio::net::TcpListener::bind(&ui_addr)
            .await
            .expect("bind UI listener (use a 127.0.0.1 address)");
        println!("WSUP UI at http://{ui_addr}/  (loopback only — do not expose)");
        axum::serve(listener, app).await.expect("UI server");
        return;
    }

    tokio::spawn(printer_loop(client.clone()));

    println!(
        "commands: /help /status /peer <routing-hex> /connect /verify <fingerprint> /reset-trust /reset-session /quit"
    );
    println!("type a line to send it (queued until the encrypted session confirms).");
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim_end().to_string();
        if line.is_empty() {
            continue;
        }
        if let Some(cmd) = line.strip_prefix('/') {
            let mut parts = cmd.splitn(2, ' ');
            let op = parts.next().unwrap_or("");
            let arg = parts.next().unwrap_or("").trim();
            match op {
                "help" => {
                    println!("/status          show transport / session / trust separately");
                    println!("/peer <hex>      set peer routing id and start handshake");
                    println!("/connect         start handshake with current peer");
                    println!(
                        "/verify <fp>     mark peer VERIFIED iff fp matches (compare out-of-band first!)"
                    );
                    println!(
                        "/reset-trust     forget pinned peer key (only after re-verifying OOB)"
                    );
                    println!("/reset-session   drop current session; next message re-handshakes");
                    println!("/quit            exit");
                }
                "status" => {
                    let c = client.lock().await;
                    let s = c.status();
                    println!(
                        "transport={} session={} peer_trust={} peer={} pending={}",
                        if s.transport_connected {
                            "connected"
                        } else {
                            "disconnected"
                        },
                        s.session_state,
                        s.peer_trust,
                        s.peer_routing_hex.as_deref().unwrap_or("-"),
                        s.pending_count
                    );
                    if let Some(sid) = &s.session_id_hex {
                        println!("session_id={sid}");
                    }
                }
                "peer" => match RoutingId::from_hex(arg) {
                    Ok(peer) => {
                        let _ = cmd_tx.send(OutCommand::StartHandshake(peer)).await;
                    }
                    Err(e) => println!("invalid routing id: {e}"),
                },
                "connect" => {
                    let peer_hex = client.lock().await.status().peer_routing_hex;
                    match peer_hex.and_then(|h| RoutingId::from_hex(&h).ok()) {
                        Some(peer) => {
                            let _ = cmd_tx.send(OutCommand::StartHandshake(peer)).await;
                        }
                        None => println!("no peer set; use /peer <routing-hex> first"),
                    }
                }
                "verify" => {
                    let mut c = client.lock().await;
                    let peer_hex = c.status().peer_routing_hex;
                    match peer_hex.and_then(|h| RoutingId::from_hex(&h).ok()) {
                        Some(peer) => match c.mark_peer_verified(peer, arg) {
                            Ok(()) => println!("peer marked VERIFIED"),
                            Err(e) => println!("verification failed: {e}"),
                        },
                        None => println!("no peer contact pinned yet"),
                    }
                }
                "reset-trust" => {
                    let mut c = client.lock().await;
                    let peer_hex = c.status().peer_routing_hex;
                    match peer_hex.and_then(|h| RoutingId::from_hex(&h).ok()) {
                        Some(peer) => {
                            let _ = c.reset_trust(peer);
                            println!("trust reset for peer");
                        }
                        None => println!("no peer set"),
                    }
                }
                "reset-session" => {
                    client.lock().await.reset_session();
                }
                "quit" | "exit" => {
                    println!("bye");
                    return;
                }
                _ => println!("unknown command /{op} (try /help)"),
            }
        } else {
            let _ = cmd_tx.send(OutCommand::Text(line)).await;
        }
    }
}
