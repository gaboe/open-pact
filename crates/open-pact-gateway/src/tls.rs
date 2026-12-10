//! The TLS settings of every outgoing HTTPS client of the gateway (the Entra client and the
//! witness pushes).
//!
//! reqwest 0.13 verifies certificates through the operating system by default. The gateway image
//! is FROM scratch and has no CA store, so that default fails when the client is built. These
//! clients trust the Mozilla roots of the webpki-roots crate instead, the same trust as reqwest
//! 0.12, and use the aws-lc-rs provider, whose default group list starts with the hybrid
//! X25519MLKEM768 key exchange.

use std::sync::Arc;

use rustls::{ClientConfig, RootCertStore};

fn root_store() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

#[allow(
    clippy::expect_used,
    reason = "the aws-lc-rs provider is built in and supports the default protocol versions"
)]
fn client_config(roots: RootCertStore) -> ClientConfig {
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("the aws-lc-rs provider supports the default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// A reqwest builder with the TLS settings above. reqwest ignores roots that are added to a client
/// with preconfigured TLS, so a test root goes through [`client_builder_trusting`].
pub(crate) fn client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(client_config(root_store()))
}

/// Like [`client_builder`], and also trusts the PEM certificate `ca_pem`. Tests only.
#[cfg(test)]
pub(crate) fn client_builder_trusting(ca_pem: &str) -> reqwest::ClientBuilder {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = root_store();
    roots
        .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
        .unwrap();
    reqwest::Client::builder().use_preconfigured_tls(client_config(roots))
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::*;

    #[test]
    fn the_config_prefers_x25519_mlkem768_and_trusts_the_webpki_roots() {
        let config = client_config(root_store());
        assert_eq!(
            config.crypto_provider().kx_groups[0].name(),
            NamedGroup::X25519MLKEM768
        );
        assert!(!root_store().is_empty());
    }

    #[test]
    fn the_client_builds() {
        client_builder().build().expect("the client builds");
    }
}
