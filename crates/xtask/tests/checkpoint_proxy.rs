mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct Proxy {
    child: Child,
    port: u16,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A gateway that answers every request with "upstream <method> <path> <body>".
fn upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let mut length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header.trim().is_empty() {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let text = format!(
                "upstream {} {}",
                line.trim(),
                String::from_utf8_lossy(&body)
            );
            write!(
                stream,
                "HTTP/1.1 418 teapot\r\ncontent-type: text/x-test\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                text.len()
            )
            .unwrap();
        }
    });
    url
}

fn start(gateway: &str, checkpoint: &std::path::Path, dir: &TempDir) -> Proxy {
    let port_file = dir.path().join("port");
    let child = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["checkpoint-proxy"])
        .arg(&port_file)
        .arg(gateway)
        .arg(checkpoint)
        .spawn()
        .unwrap();
    let mut proxy = Proxy { child, port: 0 };
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(port) = std::fs::read_to_string(&port_file)
            .unwrap_or_default()
            .parse()
        {
            proxy.port = port;
            return proxy;
        }
        assert!(Instant::now() < until, "the proxy wrote no port");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Sends a raw request and returns the whole answer text.
fn send(proxy: &Proxy, request: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    stream.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn test_serves_the_note_and_reads_it_again_per_request() {
    let dir = TempDir::new().unwrap();
    let note = dir.path().join("note");
    std::fs::write(&note, "first note\n").unwrap();
    let proxy = start(&upstream(), &note, &dir);
    let get = "GET /v1/log/checkpoint?x=1 HTTP/1.1\r\nhost: x\r\n\r\n";
    let first = send(&proxy, get);
    assert!(first.starts_with("HTTP/1.0 200"), "{first}");
    assert!(
        first.contains("content-type: text/plain; charset=utf-8"),
        "{first}"
    );
    assert!(first.ends_with("first note\n"), "{first}");
    std::fs::write(&note, "second note\n").unwrap();
    assert!(send(&proxy, get).ends_with("second note\n"));
}

#[test]
fn test_forwards_every_other_request() {
    let dir = TempDir::new().unwrap();
    let note = dir.path().join("note");
    std::fs::write(&note, "note").unwrap();
    let proxy = start(&format!("{}/", upstream()), &note, &dir);
    let got = send(&proxy, "GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n");
    assert!(got.starts_with("HTTP/1.0 418"), "{got}");
    assert!(got.contains("content-type: text/x-test"), "{got}");
    assert!(got.ends_with("upstream GET /healthz HTTP/1.1 "), "{got}");
    let post = send(
        &proxy,
        "POST /v1/claim HTTP/1.1\r\nhost: x\r\ncontent-type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}",
    );
    assert!(
        post.ends_with("upstream POST /v1/claim HTTP/1.1 {\"a\":1}"),
        "{post}"
    );
    let post_checkpoint = send(
        &proxy,
        "POST /v1/log/checkpoint HTTP/1.1\r\nhost: x\r\ncontent-length: 0\r\n\r\n",
    );
    assert!(
        post_checkpoint.contains("upstream POST /v1/log/checkpoint"),
        "{post_checkpoint}"
    );
}

#[cfg(unix)]
#[test]
fn test_forwards_to_an_https_gateway_through_curl() {
    let dir = TempDir::new().unwrap();
    let note = dir.path().join("note");
    std::fs::write(&note, "note").unwrap();
    let stubs = common::StubBin::new();
    stubs.add(
        "curl",
        "cat > /dev/null; printf 'HTTP/2 418 \\r\\ncontent-type: text/x-test\\r\\n\\r\\nvia curl'",
    );
    let port_file = dir.path().join("port");
    let child = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["checkpoint-proxy"])
        .arg(&port_file)
        .arg("https://pact.example.com")
        .arg(&note)
        .env("PATH", stubs.path_env())
        .spawn()
        .unwrap();
    let mut proxy = Proxy { child, port: 0 };
    let until = Instant::now() + Duration::from_secs(20);
    while proxy.port == 0 {
        if let Ok(port) = std::fs::read_to_string(&port_file)
            .unwrap_or_default()
            .parse()
        {
            proxy.port = port;
        }
        assert!(Instant::now() < until, "the proxy wrote no port");
        std::thread::sleep(Duration::from_millis(20));
    }
    let got = send(&proxy, "GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n");
    assert!(got.starts_with("HTTP/1.0 418"), "{got}");
    assert!(got.ends_with("via curl"), "{got}");
    let call = &stubs.calls("curl")[0];
    assert!(
        call.contains(&"https://pact.example.com/healthz".to_string()),
        "{call:?}"
    );
}

#[test]
fn test_refuses_a_gateway_that_is_neither_http_nor_https() {
    let dir = TempDir::new().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["checkpoint-proxy"])
        .arg(dir.path().join("port"))
        .args(["ftp://pact.example.com"])
        .arg(dir.path().join("note"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("http://"));
}
