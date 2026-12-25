//! WebSocket transport driver shared by the CLI, the loopback UI
//! server, and integration tests. The relay is untrusted: this layer
//! only moves opaque frames; all security decisions happen in
//! `ClientState`/`wsup-crypto` before/after transport.

use crate::error::ClientError;
use crate::state::ClientState;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use wsup_core::RoutingId;

pub type WsStream = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

#[derive(Debug, Clone)]
pub enum OutCommand {
    /// Send (or buffer until confirmed) a text message.
    Text(String),
    /// Start an initiator handshake with this peer routing id.
    StartHandshake(RoutingId),
}

pub async fn connect(
    relay_url: &str,
    token: &str,
    routing: RoutingId,
) -> Result<WsStream, ClientError> {
    let sep = if relay_url.contains('?') { '&' } else { '?' };
    let url = format!("{relay_url}{sep}id={}", routing.to_hex());
    let mut request = url
        .into_client_request()
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    let token_value = HeaderValue::from_str(token)
        .map_err(|_| ClientError::InvalidInput("token has invalid header characters".into()))?;
    request.headers_mut().insert("x-wsup-token", token_value);
    let (ws, _resp) = connect_async(request)
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    Ok(ws)
}

/// Drive one connection until the socket closes or the command
/// channel closes. State is shared (`Arc<Mutex<ClientState>>`) so a
/// UI/CLI can poll status/messages concurrently.
pub async fn drive(
    state: Arc<Mutex<ClientState>>,
    mut ws: WsStream,
    mut cmd_rx: mpsc::Receiver<OutCommand>,
) {
    {
        let mut s = state.lock().await;
        s.set_transport_connected(true);
        s.record_event(
            "transport connected to relay (transport only — not yet an encrypted session)",
        );
    }
    loop {
        tokio::select! {
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Binary(bytes))) => {
                        let result = {
                            let mut s = state.lock().await;
                            let r = s.handle_frame(&bytes);
                            if let Err(e) = &r {
                                s.record_event(format!("rejected inbound frame: {e}"));
                            }
                            r
                        };
                        if let Ok(frames) = result {
                            frames_for_send(frames, &mut ws).await;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => {
                        let mut s = state.lock().await;
                        s.record_event(format!("transport error: {e}"));
                        break;
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(OutCommand::Text(text)) => {
                        let result = {
                            let mut s = state.lock().await;
                            let r = s.send_text(&text);
                            if let Err(e) = &r {
                                s.record_event(format!("send failed: {e}"));
                            }
                            r
                        };
                        if let Ok(frames) = result {
                            frames_for_send(frames, &mut ws).await;
                        }
                    }
                    Some(OutCommand::StartHandshake(peer)) => {
                        let result = {
                            let mut s = state.lock().await;
                            let r = s.start_session(peer);
                            if let Err(e) = &r {
                                s.record_event(format!("handshake start failed: {e}"));
                            }
                            r
                        };
                        if let Ok(frames) = result {
                            frames_for_send(frames, &mut ws).await;
                        }
                    }
                    None => break,
                }
            }
        }
    }
    let mut s = state.lock().await;
    s.set_transport_connected(false);
    s.record_event(
        "transport disconnected (session keys discarded on reconnect via fresh handshake)",
    );
    s.reset_session();
}

async fn frames_for_send(frames: Vec<Vec<u8>>, ws: &mut WsStream) {
    for frame in frames {
        if ws.send(Message::Binary(frame.into())).await.is_err() {
            break;
        }
    }
}
