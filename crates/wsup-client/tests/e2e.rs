//! Two independent client states over the real relay (acceptance core):
//! authenticated handshake, encrypted exchange both ways, trust states.

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use wsup_client::{ClientState, MemoryStore, OutCommand, connect, drive};
use wsup_core::RoutingId;

const TOKEN: &str = "e2e-token-at-least-16-chars";

async fn wait_for<F: Fn(&ClientState) -> bool>(state: &Arc<Mutex<ClientState>>, what: &str, f: F) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        {
            let s = state.lock().await;
            if f(&s) {
                return;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timeout waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn two_clients_exchange_encrypted_text_via_relay() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(wsup_relay::serve(listener, TOKEN));
    let relay_url = format!("ws://{addr}/ws");

    let a = Arc::new(Mutex::new(
        ClientState::new(Box::new(MemoryStore::new().unwrap())).unwrap(),
    ));
    let b = Arc::new(Mutex::new(
        ClientState::new(Box::new(MemoryStore::new().unwrap())).unwrap(),
    ));
    let (a_routing, b_routing, b_fingerprint) = {
        let sa = a.lock().await;
        let sb = b.lock().await;
        (sa.routing(), sb.routing(), sb.fingerprint())
    };

    let ws_a = connect(&relay_url, TOKEN, a_routing).await.unwrap();
    let ws_b = connect(&relay_url, TOKEN, b_routing).await.unwrap();
    let (a_cmd, a_rx) = mpsc::channel::<OutCommand>(32);
    let (b_cmd, b_rx) = mpsc::channel::<OutCommand>(32);
    tokio::spawn(drive(a.clone(), ws_a, a_rx));
    tokio::spawn(drive(b.clone(), ws_b, b_rx));

    // A initiates; sending text is queued until confirmation.
    a_cmd
        .send(OutCommand::StartHandshake(b_routing))
        .await
        .unwrap();
    a_cmd
        .send(OutCommand::Text("hello B, this is encrypted".into()))
        .await
        .unwrap();

    wait_for(&b, "B receives A's message", |s| {
        s.received
            .iter()
            .any(|m| m.text == "hello B, this is encrypted")
    })
    .await;

    wait_for(&a, "A established", |s| {
        s.status().session_state == "established"
    })
    .await;
    wait_for(&b, "B established", |s| {
        s.status().session_state == "established"
    })
    .await;

    // Before OOB comparison: trust must read unverified, never "verified".
    {
        let sa = a.lock().await;
        assert_eq!(sa.peer_trust_label(), "unverified");
        assert_eq!(sa.status().session_state, "established");
        assert!(sa.status().transport_connected);
        assert!(sa.status().session_id_hex.is_some());
    }

    // B replies; A receives end-to-end encrypted text.
    b_cmd
        .send(OutCommand::Text("reply from B".into()))
        .await
        .unwrap();
    wait_for(&a, "A receives B's reply", |s| {
        s.received.iter().any(|m| m.text == "reply from B")
    })
    .await;

    // A marks B verified using B's fingerprint (simulating OOB comparison).
    {
        let mut sa = a.lock().await;
        sa.mark_peer_verified(b_routing, &b_fingerprint).unwrap();
        assert_eq!(sa.peer_trust_label(), "verified");
    }

    // Wrong fingerprint must fail and not change trust state.
    {
        let mut sa = a.lock().await;
        assert!(sa.mark_peer_verified(b_routing, &"00".repeat(32)).is_err());
        assert_eq!(sa.peer_trust_label(), "verified");
    }
}

#[tokio::test]
async fn wrong_relay_token_fails_connect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(wsup_relay::serve(listener, TOKEN));
    let id = RoutingId::new_random().unwrap();
    assert!(
        connect(&format!("ws://{addr}/ws"), "wrong-token-000000000", id)
            .await
            .is_err()
    );
}
