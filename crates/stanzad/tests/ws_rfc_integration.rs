//! RFC 7395 (XMPP over WebSocket) and RFC 6455 (WebSocket) compliance tests.

use std::sync::Arc;
use std::time::Duration;

use stanzad::handlers::HandlerContext;
use stanzad::jid::BareJid;
use stanzad::router::Router;
use stanzad::store::MemoryStore;
use stanzad::test_support::Must;
use stanzad::ws::{NS_FRAMING, handle_ws_connection, read_text_frame};
use stanzad::xml::MAX_STANZA_BYTES;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

async fn spawn_ws_server() -> Result<(std::net::SocketAddr, tokio::task::JoinHandle<()>), String> {
    let store = Arc::new(MemoryStore::new());
    let router = Arc::new(Router::new());
    let ctx = Arc::new(HandlerContext::new(
        BareJid::parse("example.com").must()?,
        store,
        router,
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.must()?;
    let addr = listener.local_addr().must()?;
    let handle = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            handle_ws_connection(tcp, "/xmpp-websocket", ctx).await;
        }
    });
    Ok((addr, handle))
}

async fn do_upgrade(client: &mut TcpStream) -> Result<String, String> {
    let req = "GET /xmpp-websocket HTTP/1.1\r\n\
               Host: example.com\r\n\
               Upgrade: websocket\r\n\
               Connection: Upgrade\r\n\
               Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
               Sec-WebSocket-Protocol: xmpp\r\n\
               Sec-WebSocket-Version: 13\r\n\r\n";
    client.write_all(req.as_bytes()).await.must()?;
    client.flush().await.must()?;
    let mut resp = vec![0_u8; 512];
    let n = timeout(Duration::from_secs(2), client.read(&mut resp))
        .await
        .must()?
        .must()?;
    Ok(std::str::from_utf8(&resp[..n]).must()?.to_owned())
}

async fn send_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    fin: bool,
    opcode: u8,
    masked: bool,
    payload: &[u8],
) -> Result<(), String> {
    let mut out = Vec::with_capacity(14 + payload.len());
    let first = (if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F);
    out.push(first);
    let mask_bit = if masked { 0x80 } else { 0x00 };
    if payload.len() <= 125 {
        out.push(mask_bit | u8::try_from(payload.len()).must()?);
    } else if payload.len() <= usize::from(u16::MAX) {
        out.push(mask_bit | 126);
        out.extend_from_slice(&u16::try_from(payload.len()).must()?.to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&u64::try_from(payload.len()).must()?.to_be_bytes());
    }
    if masked {
        let mask = [0x37_u8, 0xFA, 0x21, 0x3D];
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    writer.write_all(&out).await.must()?;
    writer.flush().await.must()?;
    Ok(())
}

async fn recv_raw_server_frame(client: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>, String> {
    let mut hdr = [0_u8; 2];
    match timeout(Duration::from_secs(2), client.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("timed out waiting for server ws frame".to_owned()),
    }
    let opcode = hdr[0] & 0x0F;
    let len_code = hdr[1] & 0x7F;
    let len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0_u8; 2];
            client.read_exact(&mut ext).await.must()?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0_u8; 8];
            client.read_exact(&mut ext).await.must()?;
            usize::try_from(u64::from_be_bytes(ext)).must()?
        }
        _ => return Err("invalid length".to_owned()),
    };
    let mut data = vec![0_u8; len];
    client.read_exact(&mut data).await.must()?;
    Ok(Some((opcode, data)))
}

#[tokio::test]
async fn ws_rfc_fragmented_message_splits_multibyte_utf8() -> Result<(), String> {
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    assert!(
        do_upgrade(&mut client)
            .await?
            .contains("101 Switching Protocols")
    );

    // Split a 4-byte emoji inside an attribute across FIN=0 and continuation frames.
    let full = format!(
        "<open xmlns=\"{NS_FRAMING}\" to=\"example.com\" id=\"\u{1F30D}\" version=\"1.0\"/>"
    );
    let bytes = full.as_bytes();
    let emoji_start = full.find('\u{1F30D}').must()?;
    let split = emoji_start + 2; // right in the middle of the 4-byte UTF-8 sequence

    send_frame(&mut client, false, 0x01, true, &bytes[..split]).await?;
    send_frame(&mut client, true, 0x00, true, &bytes[split..]).await?;

    let open = timeout(Duration::from_secs(2), read_text_frame(&mut client))
        .await
        .must()?
        .must()?
        .must()?;
    assert!(open.contains("<open"), "expected <open>, got {open}");

    server.abort();
    Ok(())
}

#[tokio::test]
async fn ws_rfc_interleaved_ping_pong_between_fragments() -> Result<(), String> {
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    assert!(
        do_upgrade(&mut client)
            .await?
            .contains("101 Switching Protocols")
    );

    let full = format!("<open xmlns=\"{NS_FRAMING}\" to=\"example.com\" version=\"1.0\"/>");
    let bytes = full.as_bytes();
    let mid = bytes.len() / 2;

    send_frame(&mut client, false, 0x01, true, &bytes[..mid]).await?;
    send_frame(&mut client, true, 0x09, true, b"ping-mid").await?;

    let (pong_op, pong_payload) = recv_raw_server_frame(&mut client).await?.must()?;
    assert_eq!(pong_op, 0x0A, "expected Pong opcode 0x0A");
    assert_eq!(pong_payload, b"ping-mid");

    send_frame(&mut client, true, 0x00, true, &bytes[mid..]).await?;
    let (open_op, open_data) = recv_raw_server_frame(&mut client).await?.must()?;
    assert_eq!(open_op, 0x01);
    assert!(std::str::from_utf8(&open_data).must()?.contains("<open"));

    server.abort();
    Ok(())
}

#[tokio::test]
async fn ws_rfc_rejects_unmasked_client_frame() -> Result<(), String> {
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    assert!(
        do_upgrade(&mut client)
            .await?
            .contains("101 Switching Protocols")
    );

    let msg = format!("<open xmlns=\"{NS_FRAMING}\" to=\"example.com\" version=\"1.0\"/>");
    // RFC 6455 §5.1: server MUST reject unmasked client frames.
    send_frame(&mut client, true, 0x01, false, msg.as_bytes()).await?;

    let (op, data) = recv_raw_server_frame(&mut client).await?.must()?;
    let text = std::str::from_utf8(&data).unwrap_or("");
    assert!(
        op == 0x08 || text.contains("not-well-formed"),
        "unmasked client frame must be rejected; got op={op:#x} text={text}"
    );
    server.await.must()?;
    Ok(())
}

#[tokio::test]
async fn ws_rfc_rejects_oversized_frame() -> Result<(), String> {
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    assert!(
        do_upgrade(&mut client)
            .await?
            .contains("101 Switching Protocols")
    );

    let big = vec![b'A'; MAX_STANZA_BYTES + 1];
    // Server may reject and close immediately after reading the oversized header.
    let _ = send_frame(&mut client, true, 0x01, true, &big).await;

    let (op, data) = recv_raw_server_frame(&mut client).await?.must()?;
    assert_eq!(op, 0x01);
    let text = std::str::from_utf8(&data).must()?;
    assert!(text.contains("policy-violation"), "got: {text}");
    server.await.must()?;
    Ok(())
}

#[tokio::test]
async fn ws_rfc_rejects_invalid_utf8_text_frame() -> Result<(), String> {
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    assert!(
        do_upgrade(&mut client)
            .await?
            .contains("101 Switching Protocols")
    );

    send_frame(&mut client, true, 0x01, true, &[0xFF, 0xFE, 0xFD]).await?;

    let frame = timeout(Duration::from_secs(2), read_text_frame(&mut client))
        .await
        .must()?
        .must()?
        .must()?;
    assert!(frame.contains("not-well-formed"), "got: {frame}");
    server.await.must()?;
    Ok(())
}

#[tokio::test]
async fn ws_rfc_close_handshake_and_framing_close() -> Result<(), String> {
    // Part 1: RFC 7395 <close/>
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    assert!(
        do_upgrade(&mut client)
            .await?
            .contains("101 Switching Protocols")
    );
    send_frame(
        &mut client,
        true,
        0x01,
        true,
        format!("<close xmlns=\"{NS_FRAMING}\"/>").as_bytes(),
    )
    .await?;
    let (op, data) = recv_raw_server_frame(&mut client).await?.must()?;
    assert_eq!(op, 0x01);
    assert!(std::str::from_utf8(&data).must()?.contains("<close"));
    server.await.must()?;

    // Part 2: RFC 6455 Close frame (0x08) must receive Close echo (0x08).
    let (addr2, server2) = spawn_ws_server().await?;
    let mut client2 = TcpStream::connect(addr2).await.must()?;
    assert!(
        do_upgrade(&mut client2)
            .await?
            .contains("101 Switching Protocols")
    );
    send_frame(&mut client2, true, 0x08, true, &1000_u16.to_be_bytes()).await?;
    let reply = recv_raw_server_frame(&mut client2).await?;
    let (op2, _) = reply.ok_or_else(|| "expected RFC 6455 Close frame echo, got EOF".to_owned())?;
    assert_eq!(op2, 0x08, "expected Close opcode 0x08 echo");
    server2.await.must()?;
    Ok(())
}

#[tokio::test]
async fn ws_rfc_wrong_path_404_and_missing_subprotocol_400() -> Result<(), String> {
    // Wrong HTTP request path -> 404 Not Found
    let (addr, server) = spawn_ws_server().await?;
    let mut client = TcpStream::connect(addr).await.must()?;
    let wrong_path = "GET /wrong-path HTTP/1.1\r\n\
                      Host: example.com\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      Sec-WebSocket-Protocol: xmpp\r\n\
                      Sec-WebSocket-Version: 13\r\n\r\n";
    client.write_all(wrong_path.as_bytes()).await.must()?;
    client.flush().await.must()?;
    let mut resp = vec![0_u8; 512];
    let n = timeout(Duration::from_secs(2), client.read(&mut resp))
        .await
        .must()?
        .must()?;
    let resp_str = std::str::from_utf8(&resp[..n]).must()?;
    assert!(
        resp_str.contains("404 Not Found"),
        "expected 404 Not Found for wrong path, got: {resp_str}"
    );
    server.await.must()?;

    // Missing Sec-WebSocket-Protocol -> 400 Bad Request
    let (addr2, server2) = spawn_ws_server().await?;
    let mut client2 = TcpStream::connect(addr2).await.must()?;
    let missing_proto = "GET /xmpp-websocket HTTP/1.1\r\n\
                         Host: example.com\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                         Sec-WebSocket-Version: 13\r\n\r\n";
    client2.write_all(missing_proto.as_bytes()).await.must()?;
    client2.flush().await.must()?;
    let mut resp2 = vec![0_u8; 512];
    let n2 = timeout(Duration::from_secs(2), client2.read(&mut resp2))
        .await
        .must()?
        .must()?;
    let resp2_str = std::str::from_utf8(&resp2[..n2]).must()?;
    assert!(resp2_str.contains("400 Bad Request"), "got: {resp2_str}");
    server2.await.must()?;

    // Wrong Sec-WebSocket-Protocol -> 400 Bad Request
    let (addr3, server3) = spawn_ws_server().await?;
    let mut client3 = TcpStream::connect(addr3).await.must()?;
    let wrong_proto = "GET /xmpp-websocket HTTP/1.1\r\n\
                       Host: example.com\r\n\
                       Upgrade: websocket\r\n\
                       Connection: Upgrade\r\n\
                       Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                       Sec-WebSocket-Protocol: chat\r\n\
                       Sec-WebSocket-Version: 13\r\n\r\n";
    client3.write_all(wrong_proto.as_bytes()).await.must()?;
    client3.flush().await.must()?;
    let mut resp3 = vec![0_u8; 512];
    let n3 = timeout(Duration::from_secs(2), client3.read(&mut resp3))
        .await
        .must()?
        .must()?;
    let resp3_str = std::str::from_utf8(&resp3[..n3]).must()?;
    assert!(resp3_str.contains("400 Bad Request"), "got: {resp3_str}");
    server3.await.must()?;
    Ok(())
}
