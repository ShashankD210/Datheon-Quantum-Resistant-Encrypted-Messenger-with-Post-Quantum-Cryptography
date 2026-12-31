//! Local web interface. Keys and cryptography stay in this process; the browser only
//! shows text and sends typed lines. It listens on the loopback address and needs a token.

use futures_util::{SinkExt, StreamExt};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::{broadcast, mpsc},
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    accept_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

const PAGE: &str = include_str!("web.html");
const HISTORY: usize = 500;
const MAX_INPUT: usize = 16 * 1024;
const WAIT: Duration = Duration::from_secs(10);

/// Sends each output line to the terminal and to connected browsers.
#[derive(Clone)]
pub struct Hub(Arc<Mutex<(Vec<String>, broadcast::Sender<String>)>>);

#[macro_export]
macro_rules! say {
    ($hub:expr, $($arg:tt)*) => { $hub.say(format!($($arg)*)) };
}

impl Hub {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new((Vec::new(), broadcast::channel(256).0))))
    }

    pub fn say(&self, line: String) {
        println!("{line}");
        if let Ok(mut inner) = self.0.lock() {
            if inner.0.len() >= HISTORY {
                inner.0.remove(0);
            }
            inner.0.push(line.clone());
            let _ = inner.1.send(line);
        }
    }

    fn subscribe(&self) -> Option<(Vec<String>, broadcast::Receiver<String>)> {
        let inner = self.0.lock().ok()?;
        Some((inner.0.clone(), inner.1.subscribe()))
    }
}

pub async fn serve(listener: TcpListener, token: String, hub: Hub, input: mpsc::Sender<String>) {
    while let Ok((stream, _)) = listener.accept().await {
        tokio::spawn(browser(stream, token.clone(), hub.clone(), input.clone()));
    }
}

/// The first bytes of the request, without consuming them.
async fn request_start(stream: &TcpStream) -> Option<[u8; 8]> {
    let mut start = [0u8; 8];
    loop {
        match stream.peek(&mut start).await.ok()? {
            0 => return None,
            n if n >= 7 => return Some(start),
            _ => sleep(Duration::from_millis(20)).await,
        }
    }
}

async fn browser(mut stream: TcpStream, token: String, hub: Hub, input: mpsc::Sender<String>) -> Option<()> {
    let start = timeout(WAIT, request_start(&stream)).await.ok()??;
    if !start.starts_with(b"GET /ws") {
        let mut request = [0u8; 4096];
        let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut request)
            .await
            .ok()?;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'\r\n\
             Cache-Control: no-store\r\nConnection: close\r\n\r\n{PAGE}",
            PAGE.len()
        );
        stream.write_all(response.as_bytes()).await.ok()?;
        return stream.shutdown().await.ok();
    }
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_INPUT))
        .max_frame_size(Some(MAX_INPUT));
    let mut ws = timeout(WAIT, accept_async_with_config(stream, Some(config)))
        .await
        .ok()?
        .ok()?;
    let first = timeout(WAIT, ws.next()).await.ok()??.ok()?;
    if first.to_text().ok()? != token {
        return None;
    }
    let (history, mut live) = hub.subscribe()?;
    for line in history {
        ws.send(Message::text(line)).await.ok()?;
    }
    loop {
        tokio::select! {
            line = live.recv() => ws.send(Message::text(line.ok()?)).await.ok()?,
            incoming = ws.next() => {
                let message = incoming?.ok()?;
                if message.is_text() {
                    input.send(message.to_text().ok()?.to_owned()).await.ok()?;
                }
            }
        }
    }
}
