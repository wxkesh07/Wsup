//! WSUP relay: forwards opaque envelopes between routing IDs.
//!
//! Trust boundary: the relay parses ONLY the routing header
//! (version/kind/from/to/length) via `wsup_core::parse_header`.
//! It never sees plaintext or private keys, logs no payloads, and
//! keeps no persistent state (mailboxes die with the process).

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, mpsc};
use wsup_core::{MAX_FRAME_BYTES, RoutingId, parse_header};

const MAX_MAILBOX_PER_ID: usize = 64;
const CLIENT_QUEUE: usize = 64;
const RATE_LIMIT_PER_MIN: u64 = 120;

type Registry = Arc<Mutex<HashMap<RoutingId, (u64, mpsc::Sender<Vec<u8>>)>>>;
type Mailbox = Arc<Mutex<HashMap<RoutingId, VecDeque<Vec<u8>>>>>;

#[derive(Clone)]
pub struct RelayState {
    token_hash: [u8; 32],
    registry: Registry,
    mailbox: Mailbox,
    next_conn: Arc<AtomicU64>,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn router(token: &str) -> Router {
    let state = RelayState {
        token_hash: sha256(token.as_bytes()),
        registry: Arc::new(Mutex::new(HashMap::new())),
        mailbox: Arc::new(Mutex::new(HashMap::new())),
        next_conn: Arc::new(AtomicU64::new(1)),
    };
    Router::new()
        .route("/ws", get(ws_handler))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

pub async fn serve(listener: TcpListener, token: &str) {
    let app = router(token);
    axum::serve(listener, app)
        .await
        .expect("relay server error");
}

#[derive(serde::Deserialize, Default)]
struct ConnectQuery {
    id: Option<String>,
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    Query(q): Query<ConnectQuery>,
    headers: HeaderMap,
    State(state): State<RelayState>,
) -> Response {
    // Token auth before upgrade (header, never query string).
    let presented = headers
        .get("x-wsup-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(&sha256(presented.as_bytes()), &state.token_hash) {
        eprintln!("relay event=auth_rejected");
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let id_hex = q.id.unwrap_or_default();
    let routing = match RoutingId::from_hex(&id_hex) {
        Ok(r) => r,
        Err(_) => {
            eprintln!("relay event=bad_routing_id");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    ws.max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| handle_socket(socket, routing, state))
}

async fn handle_socket(socket: WebSocket, routing: RoutingId, state: RelayState) {
    let conn_id = state.next_conn.fetch_add(1, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CLIENT_QUEUE);
    {
        let mut reg = state.registry.lock().await;
        reg.insert(routing, (conn_id, tx));
    }
    // Drain offline mailbox (bounded) in arrival order.
    {
        let mut mb = state.mailbox.lock().await;
        if let Some(queue) = mb.remove(&routing) {
            for frame in queue {
                // Best effort: if the socket dies here the loop below ends anyway.
                let _ = state
                    .registry
                    .lock()
                    .await
                    .get(&routing)
                    .and_then(|(_, t)| t.try_send(frame).ok());
            }
        }
    }
    eprintln!("relay event=connect id={}", routing.log_prefix());

    let (mut sink, mut stream) = socket.split();
    let mut window_start = Instant::now();
    let mut count_in_window: u64 = 0;

    loop {
        tokio::select! {
            outgoing = rx.recv() => {
                match outgoing {
                    Some(frame) => {
                        if sink.send(Message::Binary(frame.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                let Some(Ok(msg)) = incoming else { break };
                let Message::Binary(bytes) = msg else {
                    // Text/ping frames are not part of the protocol; ignore pings, drop others.
                    continue;
                };
                let bytes: Vec<u8> = bytes.to_vec();

                // Rate limit: fixed 60s window per connection.
                let now = Instant::now();
                if now.duration_since(window_start) >= Duration::from_secs(60) {
                    window_start = now;
                    count_in_window = 0;
                }
                count_in_window += 1;
                if count_in_window > RATE_LIMIT_PER_MIN {
                    eprintln!("relay event=rate_limited id={}", routing.log_prefix());
                    break;
                }

                if bytes.len() > MAX_FRAME_BYTES {
                    eprintln!("relay event=oversize id={} len={}", routing.log_prefix(), bytes.len());
                    break;
                }
                let header = match parse_header(&bytes) {
                    Ok(h) => h,
                    Err(_) => {
                        eprintln!("relay event=bad_header id={}", routing.log_prefix());
                        break;
                    }
                };
                if header.from != routing || header.to == header.from {
                    eprintln!("relay event=routing_violation id={}", routing.log_prefix());
                    break;
                }

                // Route opaque bytes unchanged.
                let delivered = {
                    let reg = state.registry.lock().await;
                    match reg.get(&header.to) {
                        Some((_, tx)) => tx.try_send(bytes.clone()).is_ok(),
                        None => false,
                    }
                };
                if !delivered {
                    let mut mb = state.mailbox.lock().await;
                    let queue = mb.entry(header.to).or_default();
                    if queue.len() >= MAX_MAILBOX_PER_ID {
                        eprintln!(
                            "relay event=mailbox_full id={} to={}",
                            routing.log_prefix(),
                            header.to.log_prefix()
                        );
                    } else {
                        queue.push_back(bytes);
                    }
                }
            }
        }
    }

    // Cleanup: only remove our own registration.
    {
        let mut reg = state.registry.lock().await;
        if reg.get(&routing).map(|(c, _)| *c) == Some(conn_id) {
            reg.remove(&routing);
        }
    }
    eprintln!("relay event=disconnect id={}", routing.log_prefix());
}
