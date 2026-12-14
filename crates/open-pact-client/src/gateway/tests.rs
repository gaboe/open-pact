use super::*;
use std::io::Write;

#[test]
fn plain_http_only_to_this_machine_unless_insecure_dev() {
    for ok in [
        "https://pact.example.com",
        "http://localhost:8080",
        "http://127.0.0.1:8080/",
        "http://[::1]:8080",
    ] {
        assert!(check_scheme(ok, false).is_ok(), "{ok}");
    }
    for bad in [
        "http://pact.example.com",
        "http://localhost.pact.example.com",
        "http://10.0.0.1",
    ] {
        assert!(check_scheme(bad, false).is_err(), "{bad}");
        assert!(check_scheme(bad, true).is_ok(), "{bad}");
    }
    assert!(check_scheme("ftp://pact.example.com", true).is_err());
}

/// A gateway that answers one request with a chunked body, `chunks` of 64 KiB, or with no end
/// at all when `chunks` is None. Returns its URL and the count of bytes it wrote.
async fn chunked_body(
    chunks: Option<usize>,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let written = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sent = written.clone();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        let _ = stream.read(&mut request).await;
        if stream
            .write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let mut chunk = b"10000\r\n".to_vec();
        chunk.extend(std::iter::repeat_n(b'x', 0x10000));
        chunk.extend_from_slice(b"\r\n");
        for _ in 0..chunks.unwrap_or(usize::MAX) {
            if stream.write_all(&chunk).await.is_err() {
                return;
            }
            sent.fetch_add(0x10000, std::sync::atomic::Ordering::SeqCst);
        }
        let _ = stream.write_all(b"0\r\n\r\n").await;
    });
    (url, written)
}

#[tokio::test]
async fn a_body_with_no_length_is_read_in_chunks_and_stops_at_the_limit() {
    let (url, _) = chunked_body(None).await;
    let response = http_client().unwrap().get(&url).send().await.unwrap();

    // A reader that buffers the whole body never returns from a body that has no end.
    let error = tokio::time::timeout(Duration::from_secs(20), read_limited(response, 1 << 20))
        .await
        .expect("the read stops at the limit")
        .unwrap_err();

    assert!(error.to_string().contains("larger than 1 MiB"), "{error}");
}

#[tokio::test]
async fn a_body_within_the_limit_is_read_whole() {
    let (url, written) = chunked_body(Some(3)).await;
    let response = http_client().unwrap().get(&url).send().await.unwrap();

    let body = read_limited(response, 1 << 20).await.unwrap();

    assert_eq!(body.len(), 3 * 0x10000);
    assert_eq!(
        written.load(std::sync::atomic::Ordering::SeqCst),
        body.len()
    );
}

#[tokio::test]
async fn http_client_gives_up_on_a_gateway_that_never_answers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/manifest", listener.local_addr().unwrap());
    let _silent = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let http = http_client_with(Duration::from_secs(5), Duration::from_millis(300)).unwrap();
    let started = std::time::Instant::now();
    let error = http.get(&url).send().await.unwrap_err();
    assert!(error.is_timeout(), "{error}");
    assert!(started.elapsed() < Duration::from_secs(5));
}
