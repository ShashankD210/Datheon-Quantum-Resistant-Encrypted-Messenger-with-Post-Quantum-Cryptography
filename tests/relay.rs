//! Relay behaviour over real WebSockets.
use futures_util::{SinkExt, StreamExt};
use pq_kex::{relay::*, session::Identity};
use std::time::Duration;
use tokio_tungstenite::{connect_async, tungstenite::Message};

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn login(url: &str, id: &Identity) -> Ws {
    let (mut ws, _) = connect_async(url).await.unwrap();
    let challenge = ws.next().await.unwrap().unwrap().into_data();
    ws.send(Message::binary(
        [&id.id()[..], &id.sign(AUTH, &challenge)].concat(),
    ))
    .await
    .unwrap();
    ws
}

async fn read(ws: &mut Ws) -> Vec<u8> {
    let message = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap();
    message.unwrap().unwrap().into_data().to_vec()
}

#[tokio::test]
async fn forwards_queues_and_survives_unknown_recipient() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    tokio::spawn(serve(listener));
    let (a, b) = (Identity::generate(), Identity::generate());

    let mut wa = login(&url, &a).await;
    // Unknown recipient: ignored, connection stays open.
    wa.send(Message::binary([&[SEND][..], &b.id(), b"lost"].concat()))
        .await
        .unwrap();
    wa.send(Message::binary([&[GET][..], &b.id()].concat()))
        .await
        .unwrap();
    assert_eq!(read(&mut wa).await, [&[BUNDLE][..], &b.id()].concat());

    let mut wb = login(&url, &b).await;
    wb.send(Message::binary([&[PUBLISH][..], &b.bundle()].concat()))
        .await
        .unwrap();
    // A round trip shows the relay has registered b.
    wb.send(Message::binary([&[GET][..], &b.id()].concat()))
        .await
        .unwrap();
    read(&mut wb).await;

    wa.send(Message::binary([&[SEND][..], &b.id(), b"live"].concat()))
        .await
        .unwrap();
    assert_eq!(read(&mut wb).await, [&[MSG][..], &a.id(), b"live"].concat());

    wb.close(None).await.unwrap();
    while wb.next().await.is_some() {}
    tokio::time::sleep(Duration::from_millis(200)).await;
    wa.send(Message::binary([&[SEND][..], &b.id(), b"later"].concat()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut wb = login(&url, &b).await;
    assert_eq!(read(&mut wb).await, [&[MSG][..], &a.id(), b"later"].concat());
}
