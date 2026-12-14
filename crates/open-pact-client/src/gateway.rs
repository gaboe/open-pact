//! HTTP to the gateway: the TLS client, timeouts, retries, and the shared response types.

use anyhow::{Context, Result, bail};
use open_pact_core::Endorsement;
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
pub(crate) struct PublishedManifest {
    pub(crate) toml: String,
    pub(crate) company: Endorsement,
}

pub(crate) fn is_retryable_http_error(error: &reqwest::Error) -> bool {
    !error.is_decode()
        && (error.is_connect()
            || error.is_timeout()
            || error.is_request()
            || error.is_body()
            || error
                .status()
                .is_some_and(|status| status.is_server_error()))
}

#[derive(Deserialize)]
pub(crate) struct Nonce {
    pub(crate) nonce: String,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub(crate) enum Response {
    Accepted {
        warnings: Vec<String>,
        certificate_pem: Option<String>,
        ca_pem: String,
        log_checkpoint: Option<String>,
    },
    Denied {
        reasons: Vec<String>,
        /// Failures that still have a grace; an older gateway sends none.
        #[serde(default)]
        warnings: Vec<String>,
    },
}

pub(crate) fn base(gateway: &str) -> &str {
    gateway.trim_end_matches('/')
}

pub(crate) fn check_scheme(gateway: &str, insecure_dev: bool) -> Result<()> {
    let url = reqwest::Url::parse(gateway).with_context(|| format!("gateway URL {gateway:?}"))?;
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme() {
        "https" => Ok(()),
        "http" if local || insecure_dev => Ok(()),
        "http" => bail!(
            "refusing plain http:// to {gateway}: the invitation code and claims would travel unencrypted. \
             Use https://, or --insecure-dev for a development gateway"
        ),
        other => bail!("unsupported gateway URL scheme {other:?}"),
    }
}

/// The TLS settings of every HTTPS client of this crate. The provider is aws-lc-rs, whose default
/// group list starts with the hybrid X25519MLKEM768 key exchange. The roots are the Mozilla set of
/// the webpki-roots crate plus `extra_roots`, the same trust as reqwest 0.12. The operating system
/// store plays no part: it is a different trust policy, and it can be empty.
pub(crate) fn tls_config(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::ClientConfig> {
    let mut config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(root_store(extra_roots)?)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

pub(crate) fn root_store(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots {
        roots.add(root.clone())?;
    }
    Ok(roots)
}

/// A reqwest builder that uses [`tls_config`]. reqwest ignores roots added to a client with
/// preconfigured TLS, so a root goes in `extra_roots`.
pub(crate) fn client_builder(
    extra_roots: &[rustls::pki_types::CertificateDer<'static>],
) -> Result<reqwest::ClientBuilder> {
    Ok(reqwest::Client::builder().use_preconfigured_tls(tls_config(extra_roots)?))
}

const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The API never redirects, so a redirect cannot move the client from https to http. A stalled
/// gateway ends the request, so a scheduled run cannot hang for ever.
pub(crate) fn http_client() -> Result<reqwest::Client> {
    http_client_with(HTTP_CONNECT_TIMEOUT, HTTP_REQUEST_TIMEOUT)
}

pub(crate) fn http_client_with(connect: Duration, request: Duration) -> Result<reqwest::Client> {
    Ok(client_builder(&[])?
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect)
        .timeout(request)
        .build()?)
}

pub(crate) async fn get_text(http: &reqwest::Client, url: String) -> Result<String> {
    http.get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()?
        .text()
        .await
        .with_context(|| format!("GET {url}"))
}

pub(crate) async fn get_json<T: for<'de> Deserialize<'de>>(
    http: &reqwest::Client,
    url: String,
) -> Result<T> {
    http.get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?
        .error_for_status()?
        .json()
        .await
        .with_context(|| format!("GET {url}"))
}

/// The body of `response`, read chunk by chunk. It stops with an error at the first chunk that
/// takes the body over `limit`, so a gateway that sends more never fills this device's memory.
pub(crate) async fn read_limited(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let too_large = || anyhow::anyhow!("the history is larger than {} MiB", limit >> 20);
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
