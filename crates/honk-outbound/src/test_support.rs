//! Shared helpers for outbound unit tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// DNS response with one HTTPS answer carrying the given ech SvcParam
/// (`None` → NODATA), for the discovery stub server.
fn https_response(query: &[u8], ech: Option<&[u8]>, ttl: u32) -> Vec<u8> {
    let mut resp = query.to_vec();
    resp[2] = 0x81;
    resp[3] = 0x80;
    let Some(ech) = ech else {
        resp[6] = 0;
        resp[7] = 0;
        return resp;
    };
    resp[6] = 0;
    resp[7] = 1;
    resp.extend_from_slice(&[0xC0, 0x0C]); // name pointer to question
    resp.extend_from_slice(&65u16.to_be_bytes()); // TYPE HTTPS
    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
    resp.extend_from_slice(&ttl.to_be_bytes());
    let mut rdata = vec![0, 1, 0]; // ServiceMode priority 1, root target name
    rdata.extend_from_slice(&5u16.to_be_bytes()); // SvcParam key ech
    rdata.extend_from_slice(&(ech.len() as u16).to_be_bytes());
    rdata.extend_from_slice(ech);
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata);
    resp
}

/// Stub UDP DNS server answering every query with the canned HTTPS
/// response, counting queries. Installed via the bootstrap resolver.
pub(crate) async fn spawn_https_dns(
    ech: Option<Vec<u8>>,
    ttl: u32,
) -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::AtomicUsize;
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let count2 = count.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = server.recv_from(&mut buf).await {
            count2.fetch_add(1, Ordering::SeqCst);
            let resp = https_response(&buf[..n], ech.as_deref(), ttl);
            server.send_to(&resp, peer).await.ok();
        }
    });
    (addr, count)
}
