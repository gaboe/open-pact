//! Plays a dishonest gateway for smoke and demo: serves the note in the checkpoint file at
//! GET /v1/log/checkpoint, read on every request, and forwards every other request to the real
//! gateway over plain HTTP. Writes its port to the port file.

use anyhow::{Context, Result, bail};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;

#[derive(clap::Args)]
pub struct Args {
    pub port_file: PathBuf,
    pub gateway_url: String,
    pub checkpoint_file: PathBuf,
}

/// One HTTP answer.
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Sends one HTTPS request through curl, which the scripts that use the proxy already need.
fn request_https(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Response> {
    let mut command = std::process::Command::new("curl");
    command.args(curl_args(method, url, content_type, body.is_some()));
    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("run curl")?;
    let mut stdin = child.stdin.take().context("curl stdin")?;
    let body = body.unwrap_or_default().to_vec();
    let sender = thread::spawn(move || stdin.write_all(&body));
    let out = child.wait_with_output()?;
    let _ = sender.join();
    if !out.status.success() {
        bail!(
            "curl {url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    parse_curl_answer(&out.stdout)
}

/// The curl arguments for one request. The body goes to curl only when the request has one: curl
/// otherwise adds an empty body and a Content-Type to a GET. The CONNECT answer of an HTTPS proxy
/// is suppressed, so it never reads as the answer.
fn curl_args(method: &str, url: &str, content_type: Option<&str>, has_body: bool) -> Vec<String> {
    let mut args: Vec<String> = ["-sS", "-i", "--suppress-connect-headers", "-X", method]
        .map(String::from)
        .to_vec();
    if let Some(content_type) = content_type {
        args.extend(["-H".to_string(), format!("content-type: {content_type}")]);
    }
    if has_body {
        args.extend(["--data-binary".to_string(), "@-".to_string()]);
    }
    args.push(url.to_string());
    args
}

/// Reads the answer that curl printed. Skips 1xx answers and any "Connection established" block.
fn parse_curl_answer(stdout: &[u8]) -> Result<Response> {
    let mut rest = stdout;
    loop {
        let end = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .context("bad curl answer")?;
        let head = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 4..];
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .with_context(|| format!("bad status line {head:?}"))?;
        let connect = head
            .lines()
            .next()
            .is_some_and(|line| line.trim_end().ends_with("Connection established"));
        if (100..200).contains(&status) || connect {
            continue;
        }
        let headers: Vec<(String, String)> = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        return Ok(Response {
            status,
            content_type: header(&headers, "content-type").unwrap_or_default(),
            body: rest.to_vec(),
        });
    }
}

/// Sends one request over HTTP/1.1 (HTTPS through curl) and reads the whole answer.
pub fn request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&[u8]>,
) -> Result<Response> {
    if url.starts_with("https://") {
        return request_https(method, url, content_type, body);
    }
    let rest = match url.strip_prefix("http://") {
        Some(rest) => rest,
        None => bail!("only http:// and https:// gateways are supported here, not {url}"),
    };
    let (host, path) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => (rest, "/"),
    };
    let address = if host.contains(':') {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    let mut stream = TcpStream::connect(&address).with_context(|| format!("connect {address}"))?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nhost: {host}\r\nconnection: close\r\n");
    if let Some(content_type) = content_type {
        head.push_str(&format!("content-type: {content_type}\r\n"));
    }
    if let Some(body) = body {
        head.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if let Some(body) = body {
        stream.write_all(body)?;
    }
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .with_context(|| format!("bad status line {status_line:?}"))?;
    let headers = read_head(&mut reader)?;
    let mut body = Vec::new();
    if header(&headers, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut size = String::new();
            reader.read_line(&mut size)?;
            let size = usize::from_str_radix(size.trim().split(';').next().unwrap_or(""), 16)
                .context("bad chunk size")?;
            if size == 0 {
                break;
            }
            let mut chunk = vec![0; size];
            reader.read_exact(&mut chunk)?;
            body.extend(chunk);
            let mut crlf = String::new();
            reader.read_line(&mut crlf)?;
        }
    } else if let Some(length) = header(&headers, "content-length") {
        let length: usize = length.trim().parse().context("bad content-length")?;
        body = vec![0; length];
        reader.read_exact(&mut body)?;
    } else {
        reader.read_to_end(&mut body)?;
    }
    Ok(Response {
        status,
        content_type: header(&headers, "content-type").unwrap_or_default(),
        body,
    })
}

/// Reads header lines up to the empty line.
fn read_head(reader: &mut impl BufRead) -> Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim_end().is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Ok(headers)
}

fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn reply(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> Result<()> {
    let head = format!(
        "HTTP/1.0 {status} \r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    Ok(())
}

fn serve(mut stream: TcpStream, upstream: &str, checkpoint_file: &Path) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(path)) = (parts.next(), parts.next()) else {
        return Ok(());
    };
    let headers = read_head(&mut reader)?;
    if method != "GET" && method != "POST" {
        return reply(&mut stream, 501, "text/plain", b"unsupported method");
    }
    if method == "GET" && path.split('?').next() == Some("/v1/log/checkpoint") {
        let note = std::fs::read(checkpoint_file)?;
        return reply(&mut stream, 200, "text/plain; charset=utf-8", &note);
    }
    let length: usize = header(&headers, "content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let content_type = header(&headers, "content-type");
    let answer = request(
        method,
        &format!("{upstream}{path}"),
        content_type.as_deref(),
        (length > 0).then_some(body.as_slice()),
    )?;
    reply(
        &mut stream,
        answer.status,
        &answer.content_type,
        &answer.body,
    )
}

pub fn run(args: Args) -> Result<()> {
    let upstream = args.gateway_url.trim_end_matches('/').to_string();
    if !upstream.starts_with("http://") && !upstream.starts_with("https://") {
        bail!("checkpoint-proxy supports only an http:// or https:// gateway, not {upstream}");
    }
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(&args.port_file, listener.local_addr()?.port().to_string())?;
    for stream in listener.incoming() {
        let stream = stream?;
        let upstream = upstream.clone();
        let checkpoint_file = args.checkpoint_file.clone();
        thread::spawn(move || {
            let _ = serve(stream, &upstream, &checkpoint_file);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_https_answer_skips_the_proxy_connect_block() {
        let out = b"HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 418 I'm a teapot\r\ncontent-type: text/x-fixture\r\n\r\nfictional upstream 418\n";
        let answer = parse_curl_answer(out).unwrap();
        assert_eq!(answer.status, 418);
        assert_eq!(answer.content_type, "text/x-fixture");
        assert_eq!(answer.body, b"fictional upstream 418\n");
    }

    #[test]
    fn an_empty_get_sends_no_body_and_no_content_type() {
        let args = curl_args("GET", "https://gateway.example/healthz", None, false);
        assert!(
            !args.iter().any(|a| a == "--data-binary" || a == "-H"),
            "{args:?}"
        );
        assert!(
            args.iter().any(|a| a == "--suppress-connect-headers"),
            "{args:?}"
        );
    }

    #[test]
    fn a_post_sends_its_body_on_stdin() {
        let args = curl_args(
            "POST",
            "https://gateway.example/v1/claim",
            Some("application/json"),
            true,
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--data-binary" && w[1] == "@-"),
            "{args:?}"
        );
    }
}
