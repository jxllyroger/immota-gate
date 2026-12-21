use crate::{Engine, check_fast, log_ev};
use std::fs::File;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};
use tokio::net::UdpSocket;

pub async fn run_dns(
    bind: &str,
    upstream: &str,
    engine: Arc<RwLock<Engine>>,
    logger: Option<Arc<Mutex<File>>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sock = Arc::new(UdpSocket::bind(bind).await?);
    let up_addr: SocketAddr = upstream.parse()?;
    println!("[SYS] immota-gate DNS active on {} -> {}", bind, up_addr);

    let mut buf = [0u8; 512];
    loop {
        let Ok((len, peer)) = sock.recv_from(&mut buf).await else { continue; };
        if len < 12 { continue; }

        let pkt = buf[..len].to_vec();
        let eng = Arc::clone(&engine);
        let log = logger.clone();
        let s = Arc::clone(&sock);

        tokio::spawn(async move {
            let Some((dom, qtype, qend)) = parse_question(&pkt) else {
                return;
            };

            let blocked_cat = {
                let g = eng.read().unwrap();
                check_fast(&dom, &g).map(String::from)
            };

            if let Some(cat) = blocked_cat {
                log_ev(&log, "BLOCK", &peer.to_string(), &dom, &cat);
                let resp = build_sinkhole(&pkt, qtype, qend);
                let _ = s.send_to(&resp, peer).await;
                return;
            }

            log_ev(&log, "ALLOW", &peer.to_string(), &dom, "dns");
            if let Ok(fwd) = UdpSocket::bind("0.0.0.0:0").await {
                if fwd.send_to(&pkt, up_addr).await.is_ok() {
                    let mut rbuf = [0u8; 512];
                    let res = tokio::time::timeout(
                        std::time::Duration::from_secs(3),
                        fwd.recv(&mut rbuf),
                    ).await;
                    if let Ok(Ok(rlen)) = res {
                        let _ = s.send_to(&rbuf[..rlen], peer).await;
                    }
                }
            }
        });
    }
}

fn parse_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < pkt.len() {
        let len = pkt[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len > 63 || pos + 1 + len > pkt.len() {
            return None;
        }
        let lbl = String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + len]);
        labels.push(lbl.into_owned());
        pos += 1 + len;
    }
    if pos + 4 > pkt.len() || labels.is_empty() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    Some((labels.join("."), qtype, pos + 4))
}

fn build_sinkhole(req: &[u8], qtype: u16, qend: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(qend + 32);
    out.extend_from_slice(&req[0..2]); // Transaction ID
    out.extend_from_slice(&[0x81, 0x80]); // Standard response, no error
    out.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    let ancount: u16 = if qtype == 1 || qtype == 28 { 1 } else { 0 };
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS & AR = 0
    out.extend_from_slice(&req[12..qend]); // Original question

    if qtype == 1 {
        // A record -> 0.0.0.0 (TTL 60s)
        out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c, 0x00, 0x04]);
        out.extend_from_slice(&[0, 0, 0, 0]);
    } else if qtype == 28 {
        // AAAA record -> :: (TTL 60s)
        out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01]);
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c, 0x00, 0x10]);
        out.extend_from_slice(&[0u8; 16]);
    }
    out
}
