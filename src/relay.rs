//! Blind relay: stores signed bundles and forwards opaque payloads.
//! Client to relay: [PUBLISH, bundle] | [GET, id] | [SEND, to, payload]
//! Relay to client: [BUNDLE, id, bundle] | [MSG, from, payload]

use ed25519_dalek::{Signature, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use tokio_tungstenite::{
    accept_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};

pub const PUBLISH: u8 = 1;
pub const GET: u8 = 2;
pub const SEND: u8 = 3;
pub const BUNDLE: u8 = 0x82;
pub const MSG: u8 = 0x83;
pub const AUTH: &[u8] = b"pq relay auth v1";

const MAX_FRAME: usize = 16 * 1024;
const QUEUE: usize = 64;
const MAX_USERS: usize = 1000;
const MAX_CONNECTIONS: usize = 200;
const PER_SECOND: u32 = 20;
const PER_IP: usize = 10;

#[derive(Default)]
struct User {
    bundle: Option<Vec<u8>>,
    pending: Vec<Vec<u8>>,
    online: Option<mpsc::Sender<Vec<u8>>>,
}

type Users = Arc<Mutex<HashMap<[u8; 32], User>>>;

pub async fn serve(listener: TcpListener) -> std::io::Result<()> {
    let users = Users::default();
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let by_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::default();
    loop {
        let (stream, addr) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        {
            let Ok(mut map) = by_ip.lock() else { continue };
            let open = map.entry(addr.ip()).or_default();
            if *open >= PER_IP {
                continue;
            }
            *open += 1;
        }
        let (users, by_ip) = (users.clone(), by_ip.clone());
        tokio::spawn(async move {
            let _slot = slot;
            client(stream, users).await;
            if let Ok(mut map) = by_ip.lock()
                && let Some(open) = map.get_mut(&addr.ip())
            {
                *open -= 1;
                if *open == 0 {
                    map.remove(&addr.ip());
                }
            }
        });
    }
}

async fn client(stream: TcpStream, users: Users) -> Option<()> {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let wait = Duration::from_secs(10);
    let mut ws = tokio::time::timeout(wait, accept_async_with_config(stream, Some(config)))
        .await
        .ok()?
        .ok()?;

    // Prove ownership of the identity key.
    let challenge = *crate::session::random32();
    ws.send(Message::binary(challenge.to_vec())).await.ok()?;
    let reply = tokio::time::timeout(wait, ws.next())
        .await
        .ok()??
        .ok()?
        .into_data();
    if reply.len() != 96 {
        return None;
    }
    let id: [u8; 32] = reply[..32].try_into().ok()?;
    VerifyingKey::from_bytes(&id)
        .ok()?
        .verify_strict(
            &[AUTH, &challenge].concat(),
            &Signature::from_slice(&reply[32..]).ok()?,
        )
        .ok()?;

    let (tx, mut rx) = mpsc::channel(QUEUE * 2);
    {
        let mut map = users.lock().ok()?;
        if !map.contains_key(&id) && map.len() >= MAX_USERS {
            // Make room by forgetting identities that are offline with nothing queued.
            map.retain(|_, u| !u.pending.is_empty() || u.online.as_ref().is_some_and(|o| !o.is_closed()));
            if map.len() >= MAX_USERS {
                return None;
            }
        }
        let user = map.entry(id).or_default();
        for frame in user.pending.drain(..) {
            let _ = tx.try_send(frame);
        }
        user.online = Some(tx.clone());
    }

    let (mut window, mut count) = (Instant::now(), 0);
    loop {
        tokio::select! {
            // A client that stops reading must not hold its connection slot forever.
            Some(out) = rx.recv() => tokio::time::timeout(wait, ws.send(Message::binary(out))).await.ok()?.ok()?,
            incoming = ws.next() => {
                let Some(Ok(m)) = incoming else { break };
                if !m.is_binary() { continue }
                if window.elapsed() >= Duration::from_secs(1) { (window, count) = (Instant::now(), 0); }
                count += 1;
                if count > PER_SECOND { break }
                handle(&users, id, &m.into_data(), &tx)?;
            }
        }
    }
    let mut map = users.lock().ok()?;
    let user = map.get_mut(&id)?;
    if user.online.as_ref().is_some_and(|o| o.same_channel(&tx)) {
        user.online = None;
    }
    Some(())
}

fn handle(users: &Users, from: [u8; 32], frame: &[u8], reply: &mpsc::Sender<Vec<u8>>) -> Option<()> {
    let (&kind, body) = frame.split_first()?;
    let mut map = users.lock().ok()?;
    match kind {
        PUBLISH if body.len() == crate::session::BUNDLE_LEN => {
            map.get_mut(&from)?.bundle = Some(body.to_vec())
        }
        GET => {
            let id: [u8; 32] = body.try_into().ok()?;
            let bundle = map.get(&id).and_then(|u| u.bundle.clone()).unwrap_or_default();
            let _ = reply.try_send([&[BUNDLE][..], &id, &bundle].concat());
        }
        SEND if body.len() > 32 => {
            let to: [u8; 32] = body[..32].try_into().ok()?;
            // Only deliver to identities that have connected before.
            let Some(user) = map.get_mut(&to) else {
                return Some(());
            };
            let out = [&[MSG][..], &from, &body[32..]].concat();
            match &user.online {
                Some(tx) if !tx.is_closed() => {
                    let _ = tx.try_send(out);
                }
                _ if user.pending.len() < QUEUE => user.pending.push(out),
                _ => {}
            }
        }
        _ => return None,
    }
    Some(())
}
