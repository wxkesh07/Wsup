#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! WSUP desktop backend (Tauri 2). All cryptography and identity
//! handling live in Rust (`wsup-crypto` / `wsup-client`); the webview
//! only calls the allowlisted commands below and renders results.
//! No shell, fs, network, or dialog plugins are enabled (see
//! capabilities/default.json); the CSP in tauri.conf.json is restrictive.

use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::{Emitter, Manager, State};
use tokio::sync::{mpsc, Mutex};
use wsup_client::{
    connect, drive, migrate_keyring_to_passphrase, migrate_passphrase_to_keyring, store_is_keyring,
    ClientState, FileStore, KeyringStore, OutCommand,
};
use wsup_core::RoutingId;

#[derive(Default)]
struct AppInner {
    client: Option<Arc<Mutex<ClientState>>>,
    cmd_tx: Option<mpsc::Sender<OutCommand>>,
    store_path: Option<PathBuf>,
    store_mode: Option<String>,
    relay_url: Option<String>,
}

struct AppState {
    inner: Arc<Mutex<AppInner>>,
}

#[derive(Clone, Serialize)]
struct StatusDto {
    unlocked: bool,
    store_mode: Option<String>,
    relay_url: Option<String>,
    routing_hex: Option<String>,
    fingerprint: Option<String>,
    fingerprint_display: Option<String>,
    transport_connected: bool,
    peer_routing_hex: Option<String>,
    peer_trust: String,
    session_state: String,
    session_id_hex: Option<String>,
    pending_count: usize,
}

#[derive(Clone, Serialize)]
struct ContactDto {
    routing_hex: String,
    fingerprint: String,
    verified: bool,
}

fn err<T>(e: impl std::fmt::Display) -> Result<T, String> {
    Err(e.to_string())
}

async fn status_dto(inner: &AppInner) -> StatusDto {
    match &inner.client {
        None => StatusDto {
            unlocked: false,
            store_mode: inner.store_mode.clone(),
            relay_url: inner.relay_url.clone(),
            routing_hex: None,
            fingerprint: None,
            fingerprint_display: None,
            transport_connected: false,
            peer_routing_hex: None,
            peer_trust: "unknown".into(),
            session_state: "none".into(),
            session_id_hex: None,
            pending_count: 0,
        },
        Some(client) => {
            let c = client.lock().await;
            let s = c.status();
            StatusDto {
                unlocked: true,
                store_mode: inner.store_mode.clone(),
                relay_url: inner.relay_url.clone(),
                routing_hex: Some(s.routing_hex),
                fingerprint: Some(s.fingerprint),
                fingerprint_display: Some(s.fingerprint_display),
                transport_connected: s.transport_connected,
                peer_routing_hex: s.peer_routing_hex,
                peer_trust: s.peer_trust,
                session_state: s.session_state,
                session_id_hex: s.session_id_hex,
                pending_count: s.pending_count,
            }
        }
    }
}

async fn require_client(inner: &AppInner) -> Result<Arc<Mutex<ClientState>>, String> {
    inner
        .client
        .clone()
        .ok_or_else(|| "identity is locked".to_string())
}

#[tauri::command]
async fn app_status(state: State<'_, AppState>) -> Result<StatusDto, String> {
    let inner = state.inner.lock().await;
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn create_identity(
    state: State<'_, AppState>,
    mode: String,
    passphrase: Option<String>,
) -> Result<StatusDto, String> {
    let mut inner = state.inner.lock().await;
    if inner.client.is_some() {
        return err("identity already unlocked");
    }
    let path = inner
        .store_path
        .clone()
        .ok_or_else(|| "app data directory is not initialised".to_string())?;
    if path.exists() {
        return err("an identity store already exists; unlock it instead of overwriting");
    }
    let (client_state, applied_mode) = match mode.as_str() {
        "keyring" => {
            let store = KeyringStore::load_or_create(&path).map_err(|e| e.to_string())?;
            (
                ClientState::new(Box::new(store)).map_err(|e| e.to_string())?,
                "keyring",
            )
        }
        "passphrase" => {
            let pass = passphrase
                .ok_or_else(|| "passphrase is required for passphrase mode".to_string())?;
            if pass.len() < 8 {
                return err("passphrase must be at least 8 characters");
            }
            let store = FileStore::load_or_create(&path, &pass).map_err(|e| e.to_string())?;
            (
                ClientState::new(Box::new(store)).map_err(|e| e.to_string())?,
                "passphrase",
            )
        }
        other => return err(format!("unknown store mode: {other}")),
    };
    inner.store_mode = Some(applied_mode.to_string());
    inner.client = Some(Arc::new(Mutex::new(client_state)));
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn unlock_identity(
    state: State<'_, AppState>,
    passphrase: Option<String>,
) -> Result<StatusDto, String> {
    let mut inner = state.inner.lock().await;
    if inner.client.is_some() {
        return err("identity already unlocked");
    }
    let path = inner
        .store_path
        .clone()
        .ok_or_else(|| "app data directory is not initialised".to_string())?;
    match store_is_keyring(&path) {
        Some(true) => {
            let store = KeyringStore::load_or_create(&path).map_err(|e| e.to_string())?;
            inner.store_mode = Some("keyring".into());
            inner.client = Some(Arc::new(Mutex::new(
                ClientState::new(Box::new(store)).map_err(|e| e.to_string())?,
            )));
        }
        Some(false) => {
            let pass = passphrase
                .ok_or_else(|| "passphrase is required to unlock this store".to_string())?;
            let store = FileStore::load_or_create(&path, &pass).map_err(|e| e.to_string())?;
            inner.store_mode = Some("passphrase".into());
            inner.client = Some(Arc::new(Mutex::new(
                ClientState::new(Box::new(store)).map_err(|e| e.to_string())?,
            )));
        }
        None => return err("no identity store found; create an identity first"),
    }
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn connect_relay(
    state: State<'_, AppState>,
    url: String,
    token: String,
) -> Result<StatusDto, String> {
    let mut inner = state.inner.lock().await;
    if inner.cmd_tx.is_some() {
        return err("already connected to a relay; disconnect first");
    }
    let client = require_client(&inner).await?;
    let routing = client.lock().await.routing();
    let ws = connect(&url, &token, routing)
        .await
        .map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel::<OutCommand>(32);
    tokio::spawn(drive(client.clone(), ws, rx));
    inner.cmd_tx = Some(tx);
    inner.relay_url = Some(url);
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn disconnect(state: State<'_, AppState>) -> Result<StatusDto, String> {
    let mut inner = state.inner.lock().await;
    inner.cmd_tx = None; // drive loop ends when the command channel closes
    inner.relay_url = None;
    if let Some(client) = &inner.client {
        client.lock().await.reset_session();
    }
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn start_handshake(
    state: State<'_, AppState>,
    peer_routing_hex: String,
) -> Result<StatusDto, String> {
    let inner = state.inner.lock().await;
    let peer = RoutingId::from_hex(&peer_routing_hex).map_err(|e| e.to_string())?;
    let tx = inner
        .cmd_tx
        .clone()
        .ok_or_else(|| "not connected to a relay".to_string())?;
    tx.send(OutCommand::StartHandshake(peer))
        .await
        .map_err(|e| e.to_string())?;
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn send_message(state: State<'_, AppState>, text: String) -> Result<StatusDto, String> {
    let inner = state.inner.lock().await;
    let tx = inner
        .cmd_tx
        .clone()
        .ok_or_else(|| "not connected to a relay".to_string())?;
    tx.send(OutCommand::Text(text))
        .await
        .map_err(|e| e.to_string())?;
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn list_contacts(state: State<'_, AppState>) -> Result<Vec<ContactDto>, String> {
    let inner = state.inner.lock().await;
    let client = require_client(&inner).await?;
    let c = client.lock().await;
    Ok(c.store()
        .data()
        .contacts
        .iter()
        .map(|contact| ContactDto {
            routing_hex: contact.routing.to_hex(),
            fingerprint: wsup_crypto::identity::fingerprint_of(&contact.public_key),
            verified: contact.verified,
        })
        .collect())
}

#[tauri::command]
async fn list_messages(
    state: State<'_, AppState>,
) -> Result<Vec<wsup_client::ReceivedMessage>, String> {
    let inner = state.inner.lock().await;
    let client = require_client(&inner).await?;
    let messages = client.lock().await.received.clone();
    Ok(messages)
}

#[tauri::command]
async fn list_events(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let inner = state.inner.lock().await;
    let client = require_client(&inner).await?;
    let events = client.lock().await.events.clone();
    Ok(events)
}

#[tauri::command]
async fn mark_verified(
    state: State<'_, AppState>,
    peer_routing_hex: String,
    fingerprint: String,
) -> Result<StatusDto, String> {
    let inner = state.inner.lock().await;
    let client = require_client(&inner).await?;
    let peer = RoutingId::from_hex(&peer_routing_hex).map_err(|e| e.to_string())?;
    client
        .lock()
        .await
        .mark_peer_verified(peer, &fingerprint)
        .map_err(|e| e.to_string())?;
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn reset_trust(
    state: State<'_, AppState>,
    peer_routing_hex: String,
) -> Result<StatusDto, String> {
    let inner = state.inner.lock().await;
    let client = require_client(&inner).await?;
    let peer = RoutingId::from_hex(&peer_routing_hex).map_err(|e| e.to_string())?;
    client
        .lock()
        .await
        .reset_trust(peer)
        .map_err(|e| e.to_string())?;
    Ok(status_dto(&inner).await)
}

#[tauri::command]
async fn reset_session(state: State<'_, AppState>) -> Result<StatusDto, String> {
    let inner = state.inner.lock().await;
    let client = require_client(&inner).await?;
    client.lock().await.reset_session();
    Ok(status_dto(&inner).await)
}

async fn replace_client_after_migration(
    inner: &mut AppInner,
    new_client: ClientState,
    mode: &str,
) -> StatusDto {
    inner.cmd_tx = None; // stop transport drive for the old state
    inner.relay_url = None;
    inner.store_mode = Some(mode.to_string());
    inner.client = Some(Arc::new(Mutex::new(new_client)));
    status_dto(inner).await
}

#[tauri::command]
async fn migrate_to_keyring(
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<StatusDto, String> {
    let mut inner = state.inner.lock().await;
    let path = inner
        .store_path
        .clone()
        .ok_or_else(|| "no store path".to_string())?;
    let store = migrate_passphrase_to_keyring(&path, &passphrase).map_err(|e| e.to_string())?;
    let client = ClientState::new(Box::new(store)).map_err(|e| e.to_string())?;
    Ok(replace_client_after_migration(&mut inner, client, "keyring").await)
}

#[tauri::command]
async fn migrate_to_passphrase(
    state: State<'_, AppState>,
    passphrase: String,
) -> Result<StatusDto, String> {
    let mut inner = state.inner.lock().await;
    let path = inner
        .store_path
        .clone()
        .ok_or_else(|| "no store path".to_string())?;
    let store = migrate_keyring_to_passphrase(&path, &passphrase).map_err(|e| e.to_string())?;
    let client = ClientState::new(Box::new(store)).map_err(|e| e.to_string())?;
    Ok(replace_client_after_migration(&mut inner, client, "passphrase").await)
}

fn main() {
    tauri::Builder::default()
        .manage(AppState {
            inner: Arc::new(Mutex::new(AppInner::default())),
        })
        .setup(|app| {
            let state = app.state::<AppState>();
            let inner_handle = state.inner.clone();
            if let Ok(data_dir) = app.path().app_data_dir() {
                let _ = std::fs::create_dir_all(&data_dir);
                let path = data_dir.join("identity.store");
                let mode = store_is_keyring(&path).map(|is_keyring| {
                    if is_keyring { "keyring" } else { "passphrase" }.to_string()
                });
                let inner = inner_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let mut guard = inner.lock().await;
                    guard.store_path = Some(path);
                    guard.store_mode = mode;
                });
            }
            // Watcher: emit a lightweight change event when messages/events grow.
            let handle = app.handle().clone();
            let inner = inner_handle.clone();
            tauri::async_runtime::spawn(async move {
                let mut seen_messages = 0usize;
                let mut seen_events = 0usize;
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    let client = {
                        let guard = inner.lock().await;
                        guard.client.clone()
                    };
                    let Some(client) = client else { continue };
                    let (messages, events) = {
                        let c = client.lock().await;
                        (c.received.len(), c.events.len())
                    };
                    if messages != seen_messages || events != seen_events {
                        seen_messages = messages;
                        seen_events = events;
                        let _ = handle.emit(
                            "wsup-changed",
                            serde_json::json!({"messages": messages, "events": events}),
                        );
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_status,
            create_identity,
            unlock_identity,
            connect_relay,
            disconnect,
            start_handshake,
            send_message,
            list_contacts,
            list_messages,
            list_events,
            mark_verified,
            reset_trust,
            reset_session,
            migrate_to_keyring,
            migrate_to_passphrase
        ])
        .run(tauri::generate_context!())
        .expect("error while running WSUP desktop application");
}
