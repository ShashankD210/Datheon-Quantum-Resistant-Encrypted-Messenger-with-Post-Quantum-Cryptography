//! Terminal client: `msg listen` or `msg chat <peer-id>`.
//! The identity is stored encrypted in $KEYFILE (default `identity.key`).
use futures_util::{SinkExt, StreamExt};
use pq_kex::{
    keystore,
    relay::*,
    say,
    session::*,
    web::{self, Hub},
};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use zeroize::Zeroizing;

const INIT: u8 = 1;
const TEXT: u8 = 2;
type AnyError = Box<dyn std::error::Error>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn frame(to: &[u8; 32], kind: u8, data: &[u8]) -> Message {
    Message::binary([&[SEND][..], to, &[kind], data].concat())
}

/// Escapes control and text-direction characters so a peer cannot drive or spoof the terminal.
fn printable(bytes: &[u8]) -> String {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if unsafe_char(c) {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn show(hub: &Hub, session: &mut Session, ciphertext: &[u8]) {
    match session.decrypt(ciphertext) {
        Ok(p) => {
            let (turn, _, n) = session.ratchet_position();
            say!(hub, "< {}", printable(&p));
            say!(
                hub,
                "  [verified and decrypted: ratchet turn {turn}, {n} received in this chain]"
            );
        }
        Err(e) => say!(hub, "! dropped a message: {e:?}"),
    }
}

fn banner(hub: &Hub, me: &[u8; 32], peer: &[u8; 32]) {
    say!(hub, "peer: {}", hex(peer));
    say!(hub, "safety number: {}", safety_number(me, peer));
    say!(hub, "algorithms: X25519 + ML-KEM-768, Ed25519, AES-256-GCM");
    say!(
        hub,
        "Compare the safety number over another channel before trusting this chat."
    );
}

#[tokio::main]
async fn main() {
    let code = match run().await {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    };
    // Exit now; a pending terminal read would otherwise keep the process open.
    std::process::exit(code);
}

async fn run() -> Result<(), AnyError> {
    let hub = Hub::new();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let web_ui = args.iter().any(|a| a == "--web");
    args.retain(|a| a != "--web");
    let target = match args.first().map(String::as_str) {
        Some("listen") => None,
        Some("chat") => Some(args.get(1).and_then(|s| unhex(s)).ok_or("bad peer ID")?),
        _ => return Err("usage: msg [--web] listen | msg [--web] chat <peer-id>".into()),
    };
    let url = std::env::var("RELAY").unwrap_or_else(|_| "ws://127.0.0.1:9000".into());
    let path = std::env::var("KEYFILE").unwrap_or_else(|_| "identity.key".into());
    let password = Zeroizing::new(rpassword::prompt_password("key file password: ")?);
    if !std::path::Path::new(&path).exists() {
        let again = Zeroizing::new(rpassword::prompt_password("repeat the new password: ")?);
        if *again != *password {
            return Err("passwords do not match".into());
        }
    }
    let me = keystore::load_or_create(path.as_ref(), &password)?;
    let (mut ws, _) = connect_async(url).await?;

    let challenge = ws.next().await.ok_or("relay closed")??.into_data();
    ws.send(Message::binary(
        [&me.id()[..], &me.sign(AUTH, &challenge)].concat(),
    ))
    .await?;
    ws.send(Message::binary([&[PUBLISH][..], &me.bundle()].concat()))
        .await?;
    say!(hub, "your ID: {}", hex(&me.id()));

    let mut chat: Option<([u8; 32], Session)> = None;
    // An incoming request waiting for the user's answer, with the messages held until then.
    let mut request: Option<([u8; 32], Session, Vec<Vec<u8>>)> = None;
    if let Some(peer) = target {
        ws.send(Message::binary([&[GET][..], &peer].concat())).await?;
    }
    let (input, mut lines) = mpsc::channel::<String>(32);
    if web_ui {
        let port = std::env::var("WEB_PORT").unwrap_or_else(|_| "8080".into());
        let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await?;
        let token: String = hex(&random32()[..16]);
        println!("open http://{}/#{token}", listener.local_addr()?);
        tokio::spawn(web::serve(listener, token, hub.clone(), input));
    } else {
        tokio::spawn(async move {
            let mut stdin = BufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(line)) = stdin.next_line().await {
                if input.send(line).await.is_err() {
                    break;
                }
            }
        });
    }

    loop {
        tokio::select! {
            incoming = ws.next() => {
                let data = incoming.ok_or("relay closed")??.into_data();
                if data.len() < 33 { continue }
                let from: [u8; 32] = data[1..33].try_into()?;
                let body = &data[33..];
                match data[0] {
                    BUNDLE if chat.is_none() && Some(from) == target => {
                        if body.is_empty() {
                            return Err("the relay has no keys for that ID; start the listener first".into());
                        }
                        let (init, mut session) = me.start(&from, body).map_err(|e| format!("bundle rejected: {e:?}"))?;
                        ws.send(frame(&from, INIT, &init)).await?;
                        // Lets the other side start replying.
                        let hello = session.encrypt(b"(connected)").ok_or("no sending chain")?;
                        ws.send(frame(&from, TEXT, &hello)).await?;
                        banner(&hub, &me.id(), &from);
                        chat = Some((from, session));
                    }
                    MSG => match (body.split_first(), &mut chat, &mut request) {
                        (Some((&INIT, init)), None, None) if target.is_none() => match me.accept(init) {
                            Ok((peer, session)) if peer == from => {
                                banner(&hub, &me.id(), &peer);
                                say!(hub, "Accept this chat? [y/N]");
                                request = Some((peer, session, Vec::new()));
                            }
                            _ => say!(hub, "! rejected a session request (stale or invalid)"),
                        },
                        (Some((&TEXT, ct)), Some((peer, session)), _) if *peer == from => show(&hub, session, ct),
                        (Some((&TEXT, ct)), None, Some((peer, _, held))) if *peer == from && held.len() < 32 => held.push(ct.to_vec()),
                        (Some((&INIT, _)), _, _) if target.is_none() => say!(hub, "! ignored another session request; restart to take a new one"),
                        _ => {}
                    },
                    _ => {}
                }
            }
            line = lines.recv() => {
                let Some(line) = line else { break };
                if line.len() > 4000 { say!(hub, "! too long"); continue }
                if line.trim().is_empty() { continue }
                if line.trim() == "/inspect" {
                    match &chat {
                        Some((peer, session)) => {
                            banner(&hub, &me.id(), peer);
                            let (turn, sent, received) = session.ratchet_position();
                            say!(hub, "ratchet: turn {turn}, sent {sent}, received {received} in current chains");
                            say!(hub, "post-quantum: ML-KEM in the handshake only; later turns use X25519");
                        }
                        None if request.is_some() => say!(hub, "answer y or N to the pending request first"),
                        None => say!(hub, "! not connected yet"),
                    }
                    continue;
                }
                if let Some((peer, mut session, held)) = request.take() {
                    if line.trim().eq_ignore_ascii_case("y") {
                        say!(hub, "accepted");
                        for ct in held { show(&hub, &mut session, &ct); }
                        chat = Some((peer, session));
                    } else {
                        say!(hub, "declined");
                    }
                    continue;
                }
                match &mut chat {
                    Some((peer, session)) => match session.encrypt(line.as_bytes()) {
                        Some(ct) => {
                            ws.send(frame(peer, TEXT, &ct)).await?;
                            say!(hub, "  [sent, ratchet message {}]", session.sent());
                        }
                        None => say!(hub, "! waiting for the peer's first message"),
                    },
                    None => say!(hub, "! not connected yet"),
                }
            }
        }
    }
    ws.close(None).await?;
    Ok(())
}
