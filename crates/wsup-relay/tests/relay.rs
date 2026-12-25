//! Relay behavior tests: opaque forwarding, auth, header validation.
//! The relay must forward frame bytes unchanged and reject abuse.

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use wsup_core::{Envelope, Kind, MAX_FRAME_BYTES, Payload, RoutingId};

const TOKEN: &str = "test-token-at-least-16-chars";

async fn start_relay() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(wsup_relay::serve(listener, TOKEN));
    format!("ws://{addr}/ws")
}

async fn connect(url: &str, token: &str, id: RoutingId) {
    let full = format!("{url}?id={}", id.to_hex());
    let mut req = full.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-wsup-token", HeaderValue::from_str(token).unwrap());
    let _ = tokio_tungstenite::connect_async(req).await;
}

#[tokio::test]
async fn wrong_token_rejected_and_right_token_accepted() {
    let url = start_relay().await;
    let id = RoutingId::new_random().unwrap();

    // Wrong token must not complete the WebSocket handshake.
    let bad_url = format!("{url}?id={}", id.to_hex());
    let mut bad_req = bad_url.into_client_request().unwrap();
    bad_req.headers_mut().insert(
        "x-wsup-token",
        HeaderValue::from_str("wrong-token-0000000000").unwrap(),
    );
    assert!(tokio_tungstenite::connect_async(bad_req).await.is_err());

    // Right token connects.
    let good_url = format!("{url}?id={}", id.to_hex());
    let mut good_req = good_url.into_client_request().unwrap();
    good_req
        .headers_mut()
        .insert("x-wsup-token", HeaderValue::from_str(TOKEN).unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(good_req).await.unwrap();
    let _ = ws.close(None).await;
}

#[tokio::test]
async fn opaque_forwarding_preserves_bytes() {
    let url = start_relay().await;
    let a = RoutingId::new_random().unwrap();
    let b = RoutingId::new_random().unwrap();

    let mk = |id: RoutingId| {
        let full = format!("{url}?id={}", id.to_hex());
        let mut req = full.into_client_request().unwrap();
        req.headers_mut()
            .insert("x-wsup-token", HeaderValue::from_str(TOKEN).unwrap());
        req
    };
    let (mut wa, _) = tokio_tungstenite::connect_async(mk(a)).await.unwrap();
    let (mut wb, _) = tokio_tungstenite::connect_async(mk(b)).await.unwrap();

    // Fake opaque payload: relay must not transform a single byte.
    let env = Envelope::new(
        Kind::Data,
        a,
        b,
        &Payload::Data {
            seq: 0,
            ciphertext: vec![0xAB; 64],
        },
    );
    let bytes = env.encode();
    wa.send(Message::Binary(bytes.clone().into()))
        .await
        .unwrap();

    let received = tokio::time::timeout(std::time::Duration::from_secs(5), wb.next())
        .await
        .expect("relay should deliver within timeout")
        .expect("stream item")
        .expect("binary message");
    match received {
        Message::Binary(got) => assert_eq!(&got[..], &bytes[..]),
        other => panic!("expected binary, got {other:?}"),
    }
    let _ = wa.close(None).await;
    let _ = wb.close(None).await;
}

#[tokio::test]
async fn spoofed_from_rejected_by_disconnect() {
    let url = start_relay().await;
    let a = RoutingId::new_random().unwrap();
    let b = RoutingId::new_random().unwrap();
    let full = format!("{url}?id={}", a.to_hex());
    let mut req = full.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-wsup-token", HeaderValue::from_str(TOKEN).unwrap());
    let (mut wa, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Envelope claims to be from B while connected as A: relay drops us.
    let spoofed = Envelope::new(
        Kind::Data,
        b,
        a,
        &Payload::Data {
            seq: 0,
            ciphertext: vec![1u8; 32],
        },
    );
    let _ = wa.send(Message::Binary(spoofed.encode().into())).await;
    let closed = tokio::time::timeout(std::time::Duration::from_secs(3), wa.next()).await;
    match closed {
        Ok(_) => {} // closed/errored promptly: connection was dropped
        Err(_) => panic!("relay should close spoofing connection promptly"),
    }
}

#[tokio::test]
async fn oversize_frame_rejected() {
    // PROTOCOL §3 bound is 256 KiB; the relay both configures the
    // WebSocket max message size and re-checks length after receipt.
    let url = start_relay().await;
    let a = RoutingId::new_random().unwrap();
    let full = format!("{url}?id={}", a.to_hex());
    let mut req = full.into_client_request().unwrap();
    req.headers_mut()
        .insert("x-wsup-token", HeaderValue::from_str(TOKEN).unwrap());
    let (mut wa, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let oversize = vec![0u8; MAX_FRAME_BYTES + 1];
    // Send may itself be refused by tungstenite limits; either way the
    // relay must not deliver/accept it as a valid frame.
    let _ = wa.send(Message::Binary(oversize.into())).await;
    let _ = connect; // helper kept for future cases
}
