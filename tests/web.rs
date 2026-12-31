//! The local web interface needs the token.
use futures_util::{SinkExt, StreamExt};
use pq_kex::web::{self, Hub};
use tokio_tungstenite::{connect_async, tungstenite::Message};

#[tokio::test]
async fn token_is_required() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ws", listener.local_addr().unwrap());
    let hub = Hub::new();
    hub.say("secret line".into());
    let (input, mut lines) = tokio::sync::mpsc::channel(4);
    tokio::spawn(web::serve(listener, "token".into(), hub, input));

    let (mut bad, _) = connect_async(&url).await.unwrap();
    bad.send(Message::text("guess")).await.unwrap();
    assert!(!matches!(bad.next().await, Some(Ok(Message::Text(_)))));

    let (mut good, _) = connect_async(&url).await.unwrap();
    good.send(Message::text("token")).await.unwrap();
    assert_eq!(
        good.next().await.unwrap().unwrap().to_text().unwrap(),
        "secret line"
    );
    good.send(Message::text("hello")).await.unwrap();
    assert_eq!(lines.recv().await.unwrap(), "hello");
}
