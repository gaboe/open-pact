//! Sign-in with Microsoft Entra ID. `GET /join` starts an authorization code flow with PKCE and
//! `GET /v1/entra/callback` finishes it: it verifies the ID token, creates the same one-time
//! invitation that IT creates with `invite`, and shows a page that opens the desktop client.
//! Both routes answer 404 unless the three `ENTRA_*` settings are present.
//!
//! The ID token is verified here, on aws-lc-rs, with no JWT or OIDC crate: Entra signs ID tokens with
//! RS256 only, and the crates that would do it need the rsa crate (RUSTSEC-2023-0071).
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use axum::Extension;
use axum::extract::rejection::QueryRejection;
use axum::extract::{ConnectInfo, Query};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use open_pact_core::{Invitation, PublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::App;
use crate::invitations::{self, EntraUser};
use crate::ratelimit::Limiter;

/// The state cookie on http, for a loopback test setup.
const COOKIE: &str = "op_entra_state";
/// The state cookie on https. The `__Host-` prefix needs `Secure`, `Path=/` and no `Domain`, so
/// a sibling subdomain cannot plant it.
const HOST_COOKIE: &str = "__Host-op_entra_state";
const CALLBACK_PATH: &str = "/v1/entra/callback";
const DEFAULT_AUTHORITY: &str = "https://login.microsoftonline.com";
/// How long a started sign-in stays valid.
const LOGIN_MINUTES: u8 = 10;
/// How many started sign-ins the table holds at most. Bounds the rows an anonymous caller adds.
const LOGINS_MAX: i64 = 10_000;
/// How long the invitation of a sign-in works.
const INVITATION_MINUTES: i64 = 15;
/// The clock skew that the exp and nbf checks tolerate, in seconds.
const SKEW: i64 = 300;
const KEYS_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const KEYS_RETRY: Duration = Duration::from_secs(60);

pub struct Entra {
    /// The Directory (tenant) ID, a lowercase GUID. The `iss` and `tid` claims hold the GUID.
    tenant: String,
    /// The Application (client) ID, a lowercase GUID. The `aud` claim holds it.
    client_id: String,
    client_secret: String,
    authority: reqwest::Url,
    /// The address of the gateway: no path, no query, no fragment.
    public_url: reqwest::Url,
    /// The https address of the page with the installers, from `GATEWAY_DOWNLOAD_URL`. None: no download section.
    download_url: Option<reqwest::Url>,
    pub auto_approve: bool,
    /// Counts `/join` requests per address, so one client cannot fill the login table.
    join_limiter: Limiter,
    http: reqwest::Client,
    keys: tokio::sync::Mutex<Option<Jwks>>,
}

/// The `AUTO_APPROVE` setting of the gateway: whether it approves every enrolled device.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AutoApprove {
    On,
    Off,
}

/// The sign-in as `status` reports it. It holds no secret: `client_secret` only says that one is set.
#[derive(serde::Serialize)]
pub struct Summary {
    join_url: String,
    tenant_id: String,
    client_id: String,
    /// The Entra setting alone.
    auto_approve: bool,
    /// Whether the gateway approves a device that joins through Entra: `AUTO_APPROVE` or the Entra setting.
    approves_devices: bool,
    client_secret: &'static str,
}

impl Summary {
    /// The line of `status` without `--json`.
    pub fn line(&self) -> String {
        format!(
            "entra on: tenant {}, auto approve {}, join {}",
            self.tenant_id, self.auto_approve, self.join_url
        )
    }
}

struct Jwks {
    keys: Arc<HashMap<String, RsaKey>>,
    fetched: Instant,
}

pub(crate) struct RsaKey {
    pub(crate) n: Vec<u8>,
    pub(crate) e: Vec<u8>,
}

pub(crate) struct Expected<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) tenant: &'a str,
    pub(crate) nonce: &'a str,
}

/// Why an ID token was refused.
#[derive(Debug, PartialEq)]
pub(crate) enum Refusal {
    Malformed,
    Algorithm,
    UnknownKey,
    Signature,
    Issuer,
    Audience,
    Tenant,
    Nonce,
    Expired,
    NotYetValid,
    NoUser,
}

impl Refusal {
    fn code(&self) -> &'static str {
        match self {
            Refusal::Malformed => "id_token_malformed",
            Refusal::Algorithm => "id_token_algorithm",
            Refusal::UnknownKey => "id_token_unknown_key",
            Refusal::Signature => "id_token_signature",
            Refusal::Issuer => "id_token_issuer",
            Refusal::Audience => "id_token_audience",
            Refusal::Tenant => "id_token_tenant",
            Refusal::Nonce => "id_token_nonce",
            Refusal::Expired => "id_token_expired",
            Refusal::NotYetValid => "id_token_not_yet_valid",
            Refusal::NoUser => "id_token_no_user",
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Refusal::Tenant => "Your account belongs to another organization.",
            Refusal::Expired | Refusal::NotYetValid => {
                "Microsoft's token is outside its time window. Check the clock of the gateway."
            }
            _ => "The sign-in answer did not verify.",
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: Option<String>,
    kid: Option<String>,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    tid: String,
    nonce: String,
    exp: i64,
    nbf: Option<i64>,
    oid: String,
    preferred_username: Option<String>,
    email: Option<String>,
    name: Option<String>,
}

fn decode_json<T: serde::de::DeserializeOwned>(part: &str) -> Result<T, Refusal> {
    let bytes = B64.decode(part).map_err(|_| Refusal::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| Refusal::Malformed)
}

/// The `kid` of the token header, before anything is verified. Only picks the key to fetch.
fn key_id(token: &str) -> Option<String> {
    decode_json::<Header>(token.split('.').next()?).ok()?.kid
}

/// Checks the signature of `token` with the key that its `kid` names in `keys` (never a key from
/// the token), then the claims. Only RS256 passes: none, HS256 and every other algorithm are
/// refused before any key is read.
pub(crate) fn verify_id_token(
    token: &str,
    keys: &HashMap<String, RsaKey>,
    expected: &Expected,
    now: i64,
) -> Result<EntraUser, Refusal> {
    let mut parts = token.split('.');
    let (Some(head), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refusal::Malformed);
    };
    let header: Header = decode_json(head)?;
    if header.alg.as_deref() != Some("RS256") {
        return Err(Refusal::Algorithm);
    }
    let key = header
        .kid
        .as_deref()
        .and_then(|kid| keys.get(kid))
        .ok_or(Refusal::UnknownKey)?;
    let signature = B64.decode(signature).map_err(|_| Refusal::Malformed)?;
    let signed = &token[..head.len() + 1 + payload.len()];
    RsaPublicKeyComponents {
        n: &key.n,
        e: &key.e,
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
    .map_err(|_| Refusal::Signature)?;

    let claims: Claims = decode_json(payload)?;
    if claims.iss != expected.issuer {
        return Err(Refusal::Issuer);
    }
    if claims.aud != expected.client_id {
        return Err(Refusal::Audience);
    }
    if claims.tid != expected.tenant {
        return Err(Refusal::Tenant);
    }
    if claims.nonce != expected.nonce {
        return Err(Refusal::Nonce);
    }
    if claims.exp.saturating_add(SKEW) <= now {
        return Err(Refusal::Expired);
    }
    if claims.nbf.is_some_and(|nbf| nbf > now.saturating_add(SKEW)) {
        return Err(Refusal::NotYetValid);
    }
    let email = [claims.preferred_username, claims.email]
        .into_iter()
        .flatten()
        .find(|email| !email.is_empty());
    match email {
        Some(email) if !claims.oid.is_empty() => Ok(EntraUser {
            oid: claims.oid,
            email,
            name: claims.name.unwrap_or_default(),
        }),
        _ => Err(Refusal::NoUser),
    }
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

fn is_guid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// An http(s) URL with a host, no query and no fragment: both addresses are extended with paths
/// and query parameters, which a query or a fragment in the base would break.
fn base_url(name: &str, value: &str) -> anyhow::Result<reqwest::Url> {
    let mut url = reqwest::Url::parse(value)
        .ok()
        .filter(|url| matches!(url.scheme(), "https" | "http") && url.host_str().is_some())
        .ok_or_else(|| anyhow::anyhow!("{name} must be an http(s) URL with a host"))?;
    if url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("{name} must have no query and no fragment");
    }
    // Every trailing slash goes, as before: the paths are pushed segment by segment, and a
    // trailing empty segment would stay in front of them.
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    Ok(url)
}

/// Whether the authority of a URL, the part between `://` and the first `/`, `?` or `#`, holds an `@`.
/// A user name or a password comes before that `@`, and an empty one still counts.
fn authority_has_user_info(value: &str) -> bool {
    let after_scheme = value.split_once("://").map_or(value, |(_, rest)| rest);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    authority.contains('@')
}

fn is_loopback(url: &reqwest::Url) -> bool {
    match url.host_str() {
        Some("localhost") => true,
        Some(host) => host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()),
        None => false,
    }
}

/// `GATEWAY_DOWNLOAD_URL`: the https address of the page with the installers. Unset or blank means no download section.
pub fn download_url_from_env() -> anyhow::Result<Option<reqwest::Url>> {
    parse_download_url(std::env::var("GATEWAY_DOWNLOAD_URL"))
}

/// Reads the result of `std::env::var` for `GATEWAY_DOWNLOAD_URL`. Only an unset variable means no
/// download section. A value that is not UTF-8 is an error that names the variable.
pub(crate) fn parse_download_url(
    value: Result<String, std::env::VarError>,
) -> anyhow::Result<Option<reqwest::Url>> {
    let text = match value {
        Ok(text) => text,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!(
                "GATEWAY_DOWNLOAD_URL must be UTF-8 text, an https URL such as https://example.com/open-pact/releases"
            )
        }
    };
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    reqwest::Url::parse(text)
        .ok()
        .filter(|url| url.scheme() == "https" && url.host_str().is_some())
        .map(Some)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "GATEWAY_DOWNLOAD_URL must be an https URL, for example https://example.com/open-pact/releases"
            )
        })
}

fn number(get: &impl Fn(&str) -> Option<String>, name: &str, default: u64) -> anyhow::Result<u64> {
    match get(name).filter(|v| !v.trim().is_empty()) {
        None => Ok(default),
        Some(text) => text
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("{name} must be a whole number")),
    }
}

impl Entra {
    /// None unless `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET` are set.
    pub fn from_env() -> anyhow::Result<Option<Entra>> {
        Entra::from_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_lookup(
        get: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Option<Entra>> {
        let value = |name: &str| get(name).filter(|v| !v.trim().is_empty());
        let (tenant, client_id, client_secret) = (
            value("ENTRA_TENANT_ID"),
            value("ENTRA_CLIENT_ID"),
            value("ENTRA_CLIENT_SECRET"),
        );
        let auto_approve =
            crate::parse_flag("ENTRA_AUTO_APPROVE", get("ENTRA_AUTO_APPROVE").as_deref())
                .map_err(|_| anyhow::anyhow!("ENTRA_AUTO_APPROVE must be true or false"))?;
        let (Some(tenant), Some(client_id), Some(client_secret)) =
            (tenant, client_id, client_secret)
        else {
            let set = [
                value("ENTRA_TENANT_ID").is_some(),
                value("ENTRA_CLIENT_ID").is_some(),
                value("ENTRA_CLIENT_SECRET").is_some(),
            ];
            if set.contains(&true) {
                anyhow::bail!(
                    "ENTRA_TENANT_ID, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET must be set together"
                );
            }
            if auto_approve {
                anyhow::bail!(
                    "ENTRA_AUTO_APPROVE=true needs ENTRA_TENANT_ID, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET"
                );
            }
            return Ok(None);
        };
        let tenant = tenant.trim().to_ascii_lowercase();
        if !is_guid(&tenant) {
            anyhow::bail!(
                "ENTRA_TENANT_ID must be the Directory (tenant) ID, a GUID, not a domain name"
            );
        }
        let client_id = client_id.trim().to_ascii_lowercase();
        if !is_guid(&client_id) {
            anyhow::bail!("ENTRA_CLIENT_ID must be the Application (client) ID, a GUID");
        }
        let public_url = value("PUBLIC_URL").ok_or_else(|| {
            anyhow::anyhow!(
                "PUBLIC_URL is required when the Entra sign-in is on: it names the redirect URI"
            )
        })?;
        let public_url = public_url.trim();
        if authority_has_user_info(public_url) {
            anyhow::bail!(
                "PUBLIC_URL must have no user name and no password: the address goes into the join link"
            );
        }
        let public_url = base_url("PUBLIC_URL", public_url)?;
        if public_url.path() != "/" {
            anyhow::bail!(
                "PUBLIC_URL must have no path when the Entra sign-in is on: the routes sit at the root"
            );
        }
        let authority = value("ENTRA_AUTHORITY").unwrap_or_else(|| DEFAULT_AUTHORITY.to_owned());
        let authority = base_url("ENTRA_AUTHORITY", authority.trim())?;
        if authority.scheme() != "https" && !is_loopback(&authority) {
            anyhow::bail!(
                "ENTRA_AUTHORITY must be an https URL (http only for a loopback address): the client secret goes there"
            );
        }
        let join_max = number(&get, "ENTRA_JOIN_MAX_PER_WINDOW", 1000)?;
        if join_max == 0 {
            anyhow::bail!("ENTRA_JOIN_MAX_PER_WINDOW must be at least 1: 0 refuses every sign-in");
        }
        let join_window = number(&get, "ENTRA_JOIN_WINDOW_SECS", 60)?;
        if join_window == 0 {
            anyhow::bail!(
                "ENTRA_JOIN_WINDOW_SECS must be at least 1: a window of 0 seconds counts nothing"
            );
        }
        let join_limiter = Limiter::new(
            join_max.try_into()?,
            Duration::from_secs(join_window),
            100_000,
        );
        let http = crate::tls::client_builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Some(Entra {
            tenant,
            client_id,
            client_secret: client_secret.trim().to_owned(),
            authority,
            public_url,
            auto_approve,
            join_limiter,
            http,
            keys: tokio::sync::Mutex::new(None),
            download_url: None,
        }))
    }

    /// Sets the download address that the sign-in pages show. Called once at start.
    pub fn with_download_url(mut self, download_url: Option<reqwest::Url>) -> Self {
        self.download_url = download_url;
        self
    }

    /// The startup line.
    pub fn describe(&self) -> String {
        format!(
            "Entra sign-in at {}/join for tenant {}; ENTRA_AUTO_APPROVE={}",
            self.public_base(),
            self.tenant,
            self.auto_approve
        )
    }

    /// What `status` reports about the sign-in. `gateway_auto_approve` is the `AUTO_APPROVE` setting of the
    /// gateway, which also approves a device that joins through Entra. The client secret never leaves
    /// this module.
    pub fn summary(&self, gateway_auto_approve: AutoApprove) -> Summary {
        Summary {
            join_url: format!("{}/join", self.public_base()),
            tenant_id: self.tenant.clone(),
            client_id: self.client_id.clone(),
            auto_approve: self.auto_approve,
            approves_devices: gateway_auto_approve == AutoApprove::On || self.auto_approve,
            client_secret: "set",
        }
    }

    /// The address of the gateway without a trailing slash, as the invitation holds it.
    fn public_base(&self) -> String {
        self.public_url.as_str().trim_end_matches('/').to_owned()
    }

    fn redirect_uri(&self) -> String {
        let mut url = self.public_url.clone();
        url.set_path(CALLBACK_PATH);
        url.to_string()
    }

    #[allow(
        clippy::expect_used,
        reason = "the authority is an http(s) URL, which has path segments"
    )]
    fn endpoint(&self, path: &str) -> String {
        let mut url = self.authority.clone();
        url.path_segments_mut()
            .expect("an http URL has path segments")
            .pop_if_empty()
            .push(&self.tenant)
            .extend(path.split('/'));
        url.to_string()
    }

    fn https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    fn cookie_name(&self) -> &'static str {
        if self.https() { HOST_COOKIE } else { COOKIE }
    }

    fn issuer(&self) -> String {
        self.endpoint("v2.0")
    }

    /// The keys of the tenant. Fetched when the cache is empty or older than a day, and again when
    /// it lacks `kid` and the last fetch was more than a minute ago. A failed fetch keeps the cache.
    async fn key_set(&self, kid: &str) -> anyhow::Result<Arc<HashMap<String, RsaKey>>> {
        let mut cache = self.keys.lock().await;
        let stale = match cache.as_ref() {
            None => true,
            Some(jwks) => {
                let age = jwks.fetched.elapsed();
                age > KEYS_MAX_AGE || (!jwks.keys.contains_key(kid) && age > KEYS_RETRY)
            }
        };
        if stale {
            match self.fetch_keys().await {
                Ok(keys) => {
                    *cache = Some(Jwks {
                        keys: Arc::new(keys),
                        fetched: Instant::now(),
                    });
                }
                Err(error) if cache.is_none() => return Err(error),
                Err(_) => {}
            }
        }
        cache
            .as_ref()
            .map(|jwks| jwks.keys.clone())
            .ok_or_else(|| anyhow::anyhow!("the key cache is empty"))
    }

    async fn fetch_keys(&self) -> anyhow::Result<HashMap<String, RsaKey>> {
        let response = self
            .http
            .get(self.endpoint("discovery/v2.0/keys"))
            .send()
            .await?
            .error_for_status()?;
        let set: KeySet = serde_json::from_slice(&response.bytes().await?)?;
        let mut keys = HashMap::new();
        for jwk in set.keys {
            let (Some(kid), Some(n), Some(e)) = (jwk.kid, jwk.n, jwk.e) else {
                continue;
            };
            if jwk.kty != "RSA" {
                continue;
            }
            if let (Ok(n), Ok(e)) = (B64.decode(n), B64.decode(e)) {
                keys.insert(kid, RsaKey { n, e });
            }
        }
        Ok(keys)
    }
}

fn random_token() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}

/// A value for a log line: no control characters, at most 100 characters.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(100)
        .collect()
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The link that opens the desktop client. An opi1 text holds only base64url and one colon.
fn deep_link(opi1: &str) -> String {
    format!("open-pact://join?invitation={}", opi1.replace(':', "%3A"))
}

fn success_page(email: &str, opi1: &str, download: Option<&reqwest::Url>) -> Html<String> {
    let install = download.map_or_else(String::new, |url| {
        format!(
            r#"<h2>1. Install open-pact</h2>
<p>Don't have open-pact yet? Download it, install it, then come back to this page. Keep this page open: the invitation below works once, for {INVITATION_MINUTES} minutes.</p>
<p><a class="button" href="{href}" target="_blank" rel="noopener">Download open-pact</a></p>
<h2>2. Open the invitation</h2>
"#,
            href = escape(url.as_str()),
        )
    });
    let body = format!(
        r#"<p>Signed in as <strong>{email}</strong>.</p>
{install}<p><a class="button" href="{link}">Open in open-pact</a></p>
<p class="muted">The button opens the open-pact app. This invitation works once, for {INVITATION_MINUTES} minutes.</p>
<details>
<summary>The app does not open</summary>
<p>Copy the invitation and paste it into open-pact:</p>
<pre id="code">{opi1}</pre>
<button type="button" onclick="navigator.clipboard.writeText(document.getElementById('code').textContent)">Copy</button>
<p>Or run in a terminal:</p>
<pre>open-pact-client join '{opi1}'</pre>
</details>"#,
        email = escape(email),
        install = install,
        link = escape(&deep_link(opi1)),
        opi1 = escape(opi1),
    );
    Html(format!(
        include_str!("entra.html"),
        title = "Join open-pact",
        body = body
    ))
}

fn failure_page(reason: &str) -> Html<String> {
    let body = format!(
        r#"<p>{}</p>
<p><a href="/join">Start again</a></p>"#,
        escape(reason)
    );
    Html(format!(
        include_str!("entra.html"),
        title = "Sign-in failed",
        body = body
    ))
}

/// A page answer with the headers that keep it out of caches, frames and referrers.
fn page(status: StatusCode, html: Html<String>, cookie: Option<String>) -> Response {
    let mut response = (status, html).into_response();
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if let Some(cookie) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        headers.insert(header::SET_COOKIE, cookie);
    }
    response
}

/// Whether a refusal clears the state cookie, so a refused sign-in leaves nothing in the browser.
/// Clear it only when the cookie belongs to this request: a request that carries another sign-in's
/// state must not cancel the sign-in of the cookie.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StateCookie {
    Clear,
    Keep,
}

/// One refusal: one log line and one failure page. `state_cookie` says what happens to the cookie.
fn refuse(
    entra: &Entra,
    status: StatusCode,
    code: &str,
    detail: &str,
    reason: &str,
    state_cookie: StateCookie,
) -> Response {
    eprintln!("entra join refused: {code} ({})", clean(detail));
    page(
        status,
        failure_page(reason),
        (state_cookie == StateCookie::Clear).then(|| cookie(entra, "", 0)),
    )
}

fn cookie(entra: &Entra, value: &str, max_age: u32) -> String {
    let (secure, path) = if entra.https() {
        ("; Secure", "/")
    } else {
        ("", CALLBACK_PATH)
    };
    let name = entra.cookie_name();
    format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .map(str::to_owned)
}

/// What a callback with `?error=` may show: an AADSTS code, or an OAuth error value such as
/// `access_denied`. Anything else could be text that someone chose, so it is not shown.
fn shown_error<'a>(error: &'a str, description: &'a str) -> Option<&'a str> {
    aadsts(description).or_else(|| {
        let plain = (1..=40).contains(&error.len())
            && error.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        plain.then_some(error)
    })
}

/// What the log line of a refused callback holds: the same bounded value the page shows, or a
/// fixed text. The query is free text until the state has matched, and even then it is not a log
/// line to copy.
fn microsoft_detail<'a>(error: &'a str, description: &'a str) -> &'a str {
    shown_error(error, description).unwrap_or("no AADSTS code and no OAuth error value")
}

/// The first `AADSTS<digits>` code in `text`.
fn aadsts(text: &str) -> Option<&str> {
    let start = text.find("AADSTS")?;
    let rest = &text[start..];
    let digits = rest["AADSTS".len()..]
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    (digits > 0).then(|| &rest[.."AADSTS".len() + digits])
}

/// Starts a sign-in: deletes the old ones, then adds one while fewer than `cap` wait. Every
/// replica takes the same advisory lock first, so the count and the insert cannot interleave with
/// another replica's, as in `nonces::issue`. Returns the state, the nonce and the PKCE verifier,
/// or `None` at the cap.
pub(crate) async fn begin_login(
    db: &PgPool,
    cap: i64,
) -> sqlx::Result<Option<(String, String, String)>> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('open-pact entra logins'))")
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM entra_logins WHERE created_at < now() - make_interval(mins => $1)")
        .bind(i32::from(LOGIN_MINUTES))
        .execute(&mut *tx)
        .await?;
    let (state, nonce, verifier) = (random_token(), random_token(), random_token());
    let inserted = sqlx::query(
        "INSERT INTO entra_logins (state, nonce, verifier) SELECT $1, $2, $3 \
         WHERE (SELECT count(*) FROM entra_logins) < $4",
    )
    .bind(&state)
    .bind(&nonce)
    .bind(&verifier)
    .bind(cap)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok((inserted == 1).then_some((state, nonce, verifier)))
}

/// `GET /join`: records a login and sends the browser to Microsoft.
pub async fn join(
    Extension(app): Extension<App>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    let Some(entra) = app.entra.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = Instant::now();
    if !entra.join_limiter.admit(peer.ip(), now) {
        return refuse(
            entra,
            StatusCode::TOO_MANY_REQUESTS,
            "join_rate",
            "too many sign-ins from this address",
            "Too many sign-ins were started from this address. Try again in a minute.",
            StateCookie::Keep,
        );
    }
    let (state, nonce, verifier) = match begin_login(&app.db, LOGINS_MAX).await {
        Ok(Some(started)) => started,
        Ok(None) => {
            return refuse(
                entra,
                StatusCode::SERVICE_UNAVAILABLE,
                "too_many_logins",
                "the entra_logins table is full",
                "Too many sign-ins are in progress. Try again in a few minutes.",
                StateCookie::Keep,
            );
        }
        Err(error) => {
            return refuse(
                entra,
                StatusCode::INTERNAL_SERVER_ERROR,
                "database",
                &error.to_string(),
                "The gateway could not start the sign-in. Try again.",
                StateCookie::Keep,
            );
        }
    };
    let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
    let url = reqwest::Url::parse_with_params(
        &entra.endpoint("oauth2/v2.0/authorize"),
        [
            ("client_id", entra.client_id.as_str()),
            ("response_type", "code"),
            ("redirect_uri", &entra.redirect_uri()),
            ("response_mode", "query"),
            ("scope", "openid profile email"),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ],
    );
    let location = url
        .ok()
        .and_then(|url| HeaderValue::from_str(url.as_str()).ok());
    let Some(location) = location else {
        return refuse(
            entra,
            StatusCode::INTERNAL_SERVER_ERROR,
            "authorize_url",
            "the authorize URL is not valid",
            "The gateway could not start the sign-in. Check ENTRA_AUTHORITY.",
            StateCookie::Keep,
        );
    };
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, location);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&cookie(entra, &state, u32::from(LOGIN_MINUTES) * 60))
    {
        headers.insert(header::SET_COOKIE, value);
    }
    response
}

/// `HEAD /join`: answers that the route is there, and starts nothing. A health check or a link
/// preview must not take a place in the table of sign-ins.
pub async fn join_head(Extension(app): Extension<App>) -> Response {
    if app.entra.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut response = StatusCode::OK.into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct TokenAnswer {
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenError {
    error: Option<String>,
    error_description: Option<String>,
}

/// `GET /v1/entra/callback`: the end of the sign-in. The query is taken as a result, so a bad query
/// of a disabled route is still a 404 and one of an enabled route gets the failure page. Nothing
/// is shown, and no cookie is cleared, until the state of the query is the one of the cookie.
pub async fn callback(
    Extension(app): Extension<App>,
    query: Result<Query<CallbackQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Response {
    let Some(entra) = app.entra.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let bad = StatusCode::BAD_REQUEST;
    let foreign = |detail: &str| {
        refuse(
            entra,
            bad,
            "state_cookie",
            detail,
            "This sign-in did not start in this browser. Start again.",
            StateCookie::Keep,
        )
    };
    let Ok(Query(query)) = query else {
        return foreign("the query has a repeated or unreadable parameter");
    };
    let own = cookie_value(&headers, entra.cookie_name());
    let Some(state) = query
        .state
        .as_deref()
        .filter(|state| !state.is_empty() && own.as_deref() == Some(*state))
    else {
        return foreign("the state is not the one of the browser cookie");
    };
    if let Some(error) = &query.error {
        let description = query.error_description.as_deref().unwrap_or_default();
        let reason = match shown_error(error, description) {
            Some(shown) => format!("Microsoft did not sign you in: {shown}"),
            None => "Microsoft did not sign you in.".to_owned(),
        };
        let detail = microsoft_detail(error, description);
        return refuse(
            entra,
            bad,
            "microsoft_error",
            detail,
            &reason,
            StateCookie::Clear,
        );
    }
    let Some(code) = query.code.as_deref() else {
        return refuse(
            entra,
            bad,
            "no_code",
            "no code in the query",
            "Microsoft sent no sign-in code. Start again.",
            StateCookie::Clear,
        );
    };
    let login: Result<Option<(String, String, bool)>, _> = sqlx::query_as(
        "DELETE FROM entra_logins WHERE state = $1 \
         RETURNING nonce, verifier, created_at > now() - make_interval(mins => $2)",
    )
    .bind(state)
    .bind(i32::from(LOGIN_MINUTES))
    .fetch_optional(&app.db)
    .await;
    let (nonce, verifier) = match login {
        Ok(Some((nonce, verifier, true))) => (nonce, verifier),
        Ok(Some((_, _, false))) => {
            return refuse(
                entra,
                bad,
                "state_expired",
                "the sign-in is older than 10 minutes",
                "The sign-in took longer than 10 minutes. Start again.",
                StateCookie::Clear,
            );
        }
        Ok(None) => {
            return refuse(
                entra,
                bad,
                "state_unknown",
                "the state is not in the table",
                "This sign-in link was already used. Start again.",
                StateCookie::Clear,
            );
        }
        Err(error) => {
            return refuse(
                entra,
                StatusCode::INTERNAL_SERVER_ERROR,
                "database",
                &error.to_string(),
                "The gateway could not finish the sign-in. Try again.",
                StateCookie::Clear,
            );
        }
    };

    let token = entra
        .http
        .post(entra.endpoint("oauth2/v2.0/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", entra.client_id.as_str()),
            ("client_secret", entra.client_secret.as_str()),
            ("code", code),
            ("redirect_uri", &entra.redirect_uri()),
            ("code_verifier", &verifier),
            ("scope", "openid profile email"),
        ])
        .send()
        .await;
    let (status, body) = match token {
        Ok(response) => {
            let status = response.status();
            match response.bytes().await {
                Ok(body) => (status, body),
                Err(error) => return unreachable_microsoft(entra, &error.to_string()),
            }
        }
        Err(error) => return unreachable_microsoft(entra, &error.to_string()),
    };
    if !status.is_success() {
        let error: TokenError = serde_json::from_slice(&body).unwrap_or(TokenError {
            error: None,
            error_description: None,
        });
        let shown = aadsts(error.error_description.as_deref().unwrap_or_default())
            .map(str::to_owned)
            .or(error.error.as_deref().map(clean))
            .unwrap_or_else(|| status.as_u16().to_string());
        return refuse(
            entra,
            bad,
            "token_endpoint",
            &shown,
            &format!("Microsoft refused the sign-in ({shown})."),
            StateCookie::Clear,
        );
    }
    let id_token = serde_json::from_slice::<TokenAnswer>(&body)
        .ok()
        .and_then(|answer| answer.id_token);
    let Some(id_token) = id_token else {
        return refuse(
            entra,
            bad,
            Refusal::Malformed.code(),
            "the token answer has no id_token",
            Refusal::Malformed.reason(),
            StateCookie::Clear,
        );
    };

    let issuer = entra.issuer();
    let expected = Expected {
        issuer: &issuer,
        client_id: &entra.client_id,
        tenant: &entra.tenant,
        nonce: &nonce,
    };
    let keys = match entra.key_set(&key_id(&id_token).unwrap_or_default()).await {
        Ok(keys) => keys,
        Err(error) => return unreachable_microsoft(entra, &error.to_string()),
    };
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let user = match verify_id_token(&id_token, &keys, &expected, now) {
        Ok(user) => user,
        Err(refusal) => {
            return refuse(
                entra,
                bad,
                refusal.code(),
                "",
                refusal.reason(),
                StateCookie::Clear,
            );
        }
    };

    let note: String = user.email.chars().take(200).collect();
    let created = invitations::create(
        &app.db,
        time::Duration::minutes(INVITATION_MINUTES),
        &note,
        Some(&user),
    )
    .await;
    let (code, expires) = match created {
        Ok(created) => created,
        Err(error) => {
            return refuse(
                entra,
                StatusCode::INTERNAL_SERVER_ERROR,
                "database",
                &error.to_string(),
                "The gateway could not create the invitation. Try again.",
                StateCookie::Clear,
            );
        }
    };
    let opi1 = Invitation::new(
        &entra.public_base(),
        &PublicKey::from(&app.keys.manifest),
        &app.log.key,
        code,
    )
    .encode();
    eprintln!(
        "entra join: invitation for {} (oid {}), expires {}",
        clean(&user.email),
        clean(&user.oid),
        open_pact_core::timestamp::rfc3339_secs(expires)
    );
    page(
        StatusCode::OK,
        success_page(&user.email, &opi1, entra.download_url.as_ref()),
        Some(cookie(entra, "", 0)),
    )
}

fn unreachable_microsoft(entra: &Entra, detail: &str) -> Response {
    refuse(
        entra,
        StatusCode::BAD_GATEWAY,
        "token_unreachable",
        detail,
        "Microsoft did not answer. Try again.",
        StateCookie::Clear,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testentra::{self, CLIENT_ID, TENANT, TestKey};
    use serde_json::{Value, json};

    const NOW: i64 = 1_800_000_000;
    const NONCE: &str = "fictional-nonce";

    fn verify(token: &str) -> Result<EntraUser, Refusal> {
        let issuer = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
        let expected = Expected {
            issuer: &issuer,
            client_id: CLIENT_ID,
            tenant: TENANT,
            nonce: NONCE,
        };
        verify_id_token(token, &TestKey::new().keys(), &expected, NOW)
    }

    fn token_with(edit: impl FnOnce(&mut Value)) -> String {
        let mut claims = testentra::claims(NONCE, NOW);
        edit(&mut claims);
        TestKey::new().sign(&claims)
    }

    #[test]
    fn a_valid_token_gives_the_user() {
        let user = verify(&token_with(|_| {})).unwrap();
        assert_eq!(user.oid, "00000000-0000-4000-8000-0000000000a1");
        assert_eq!(user.email, "alex.example@example.com");
        assert_eq!(user.name, "Alex Example");
    }

    #[test]
    fn the_email_claim_is_the_fallback_for_the_username() {
        let token = token_with(|c| {
            c.as_object_mut().unwrap().remove("preferred_username");
            c["email"] = json!("mail.example@example.com");
        });
        assert_eq!(verify(&token).unwrap().email, "mail.example@example.com");
        let token = token_with(|c| {
            c.as_object_mut().unwrap().remove("preferred_username");
        });
        assert_eq!(verify(&token).unwrap_err(), Refusal::NoUser);
    }

    #[test]
    fn a_token_without_an_oid_is_refused() {
        let token = token_with(|c| {
            c.as_object_mut().unwrap().remove("oid");
        });
        assert_eq!(verify(&token).unwrap_err(), Refusal::Malformed);
        let token = token_with(|c| c["oid"] = json!(""));
        assert_eq!(verify(&token).unwrap_err(), Refusal::NoUser);
    }

    fn join_lookup(name: &str, text: &str) -> anyhow::Result<Option<Entra>> {
        Entra::from_lookup(|key| match key {
            "ENTRA_TENANT_ID" => Some(TENANT.to_owned()),
            "ENTRA_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
            "ENTRA_CLIENT_SECRET" => Some("fictional-secret".to_owned()),
            "PUBLIC_URL" => Some("https://pact.example.com".to_owned()),
            key if key == name => Some(text.to_owned()),
            _ => None,
        })
    }

    #[test]
    fn a_zero_join_limit_is_refused_at_start() {
        let err = join_lookup("ENTRA_JOIN_MAX_PER_WINDOW", "0")
            .err()
            .expect("refused");
        assert!(
            err.to_string().contains("ENTRA_JOIN_MAX_PER_WINDOW"),
            "{err}"
        );
    }

    #[test]
    fn a_zero_join_window_is_refused_at_start() {
        let err = join_lookup("ENTRA_JOIN_WINDOW_SECS", "0")
            .err()
            .expect("refused");
        assert!(err.to_string().contains("ENTRA_JOIN_WINDOW_SECS"), "{err}");
    }

    #[test]
    fn only_rs256_passes() {
        let key = TestKey::new();
        let claims = testentra::claims(NONCE, NOW);
        for alg in ["HS256", "none", "RS384", "ES256", "rs256", ""] {
            let token = key.sign_with(&json!({"alg": alg, "kid": testentra::KID}), &claims);
            assert_eq!(verify(&token).unwrap_err(), Refusal::Algorithm, "{alg}");
        }
        let token = key.sign_with(&json!({"kid": testentra::KID}), &claims);
        assert_eq!(verify(&token).unwrap_err(), Refusal::Algorithm);
        // An unsigned token with alg none and no signature part.
        let unsigned = format!(
            "{}.{}.",
            B64.encode(r#"{"alg":"none"}"#),
            B64.encode(claims.to_string())
        );
        assert_eq!(verify(&unsigned).unwrap_err(), Refusal::Algorithm);
    }

    #[test]
    fn a_missing_or_unknown_kid_is_refused() {
        let key = TestKey::new();
        let claims = testentra::claims(NONCE, NOW);
        let token = key.sign_with(&json!({"alg": "RS256"}), &claims);
        assert_eq!(verify(&token).unwrap_err(), Refusal::UnknownKey);
        let token = key.sign_with(&json!({"alg": "RS256", "kid": "other"}), &claims);
        assert_eq!(verify(&token).unwrap_err(), Refusal::UnknownKey);
    }

    #[test]
    fn a_changed_payload_or_signature_is_refused() {
        let token = token_with(|_| {});
        let parts: Vec<&str> = token.split('.').collect();
        let mut claims: Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
        claims["oid"] = json!("00000000-0000-4000-8000-0000000000ff");
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            B64.encode(claims.to_string()),
            parts[2]
        );
        assert_eq!(verify(&forged).unwrap_err(), Refusal::Signature);
        let short = format!("{}.{}.{}", parts[0], parts[1], B64.encode([1u8; 8]));
        assert_eq!(verify(&short).unwrap_err(), Refusal::Signature);
    }

    #[test]
    fn a_token_from_another_key_is_refused() {
        // A key with the right kid but other numbers: the token carries no key, so the gateway
        // cannot be made to trust one.
        let mut keys = TestKey::new().keys();
        keys.get_mut(testentra::KID).unwrap().n[3] ^= 1;
        let issuer = format!("https://login.microsoftonline.com/{TENANT}/v2.0");
        let expected = Expected {
            issuer: &issuer,
            client_id: CLIENT_ID,
            tenant: TENANT,
            nonce: NONCE,
        };
        let token = token_with(|_| {});
        assert_eq!(
            verify_id_token(&token, &keys, &expected, NOW).unwrap_err(),
            Refusal::Signature
        );
    }

    #[test]
    fn malformed_tokens_are_refused() {
        for token in ["", "a", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert_eq!(verify(token).unwrap_err(), Refusal::Malformed, "{token:?}");
        }
    }

    #[test]
    fn each_claim_is_checked() {
        let cases: [(&str, Value, Refusal); 4] = [
            (
                "iss",
                json!("https://login.microsoftonline.com/other/v2.0"),
                Refusal::Issuer,
            ),
            (
                "aud",
                json!("00000000-0000-4000-8000-0000000000bb"),
                Refusal::Audience,
            ),
            (
                "tid",
                json!("00000000-0000-4000-8000-0000000000cc"),
                Refusal::Tenant,
            ),
            ("nonce", json!("another-nonce"), Refusal::Nonce),
        ];
        for (claim, value, refusal) in cases {
            let token = token_with(|c| c[claim] = value.clone());
            assert_eq!(verify(&token).unwrap_err(), refusal, "{claim}");
        }
    }

    #[test]
    fn the_time_window_has_five_minutes_of_skew() {
        let late = token_with(|c| c["exp"] = json!(NOW - 301));
        assert_eq!(verify(&late).unwrap_err(), Refusal::Expired);
        let edge = token_with(|c| c["exp"] = json!(NOW - 299));
        assert!(verify(&edge).is_ok());
        let early = token_with(|c| c["nbf"] = json!(NOW + 301));
        assert_eq!(verify(&early).unwrap_err(), Refusal::NotYetValid);
        let edge = token_with(|c| c["nbf"] = json!(NOW + 299));
        assert!(verify(&edge).is_ok());
    }

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    const CONFIG: [(&str, &str); 4] = [
        ("ENTRA_TENANT_ID", TENANT),
        ("ENTRA_CLIENT_ID", CLIENT_ID),
        ("ENTRA_CLIENT_SECRET", "fictional-client-secret"),
        ("PUBLIC_URL", "https://pact.example.com/"),
    ];

    #[test]
    fn the_status_summary_names_the_sign_in_and_never_the_secret() {
        let entra = Entra::from_lookup(lookup(&CONFIG)).unwrap().unwrap();
        let value = serde_json::to_value(entra.summary(AutoApprove::Off)).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "join_url": "https://pact.example.com/join",
                "tenant_id": TENANT,
                "client_id": CLIENT_ID,
                "auto_approve": false,
                "approves_devices": false,
                "client_secret": "set",
            })
        );
        assert!(!value.to_string().contains("fictional-client-secret"));
        let approved = serde_json::to_value(entra.summary(AutoApprove::On)).unwrap();
        assert_eq!(approved["auto_approve"], false);
        assert_eq!(approved["approves_devices"], true);
        let mut auto = CONFIG.to_vec();
        auto.push(("ENTRA_AUTO_APPROVE", "true"));
        let auto = Entra::from_lookup(lookup(&auto)).unwrap().unwrap();
        let value = serde_json::to_value(auto.summary(AutoApprove::Off)).unwrap();
        assert_eq!(value["auto_approve"], true);
        assert_eq!(value["approves_devices"], true);
    }

    #[test]
    fn a_refusal_names_the_setting_and_never_its_value() {
        let cases = [
            ("ENTRA_TENANT_ID", "fictional-tenant.example.com"),
            ("ENTRA_CLIENT_ID", "fictional-client-value"),
            ("ENTRA_AUTO_APPROVE", "fictional-flag-value"),
            ("ENTRA_JOIN_MAX_PER_WINDOW", "fictional-number-value"),
            ("ENTRA_AUTHORITY", "http://fictional-authority.example.com"),
            (
                "PUBLIC_URL",
                "https://fictional-user:fictional-password@pact.example.com",
            ),
            ("PUBLIC_URL", "https://pact.example.com/fictional-path"),
            ("PUBLIC_URL", "https://pact.example.com/?fictional-query=1"),
            ("PUBLIC_URL", "https://@pact.example.com"),
            ("PUBLIC_URL", "https://:@pact.example.com"),
            ("PUBLIC_URL", "pact.fictional-host"),
        ];
        for (name, value) in cases {
            let mut pairs = CONFIG.to_vec();
            pairs.retain(|(key, _)| *key != name);
            pairs.push((name, value));
            let error = Entra::from_lookup(lookup(&pairs))
                .err()
                .unwrap_or_else(|| panic!("{name}={value} is refused"));
            let text = format!("{error:#}");
            assert!(text.contains(name), "{text}");
            assert!(!text.contains(value), "{text}");
            assert!(!text.contains("fictional-password"), "{text}");
        }
    }

    #[test]
    fn the_settings_make_the_feature_or_refuse() {
        assert!(
            Entra::from_lookup(lookup(&[("PUBLIC_URL", "https://pact.example.com")]))
                .unwrap()
                .is_none()
        );
        let entra = Entra::from_lookup(lookup(&CONFIG)).unwrap().unwrap();
        assert_eq!(
            entra.redirect_uri(),
            "https://pact.example.com/v1/entra/callback"
        );
        assert_eq!(
            entra.issuer(),
            format!("https://login.microsoftonline.com/{TENANT}/v2.0")
        );
        assert!(!entra.auto_approve);

        let mut two = CONFIG.to_vec();
        two.remove(2);
        assert!(Entra::from_lookup(lookup(&two)).is_err());
        let mut domain = CONFIG.to_vec();
        domain[0] = ("ENTRA_TENANT_ID", "contoso.example.com");
        assert!(Entra::from_lookup(lookup(&domain)).is_err());
        let mut no_url = CONFIG.to_vec();
        no_url.remove(3);
        assert!(Entra::from_lookup(lookup(&no_url)).is_err());
        let mut bad_url = CONFIG.to_vec();
        bad_url[3] = ("PUBLIC_URL", "pact.example.com");
        assert!(Entra::from_lookup(lookup(&bad_url)).is_err());
        assert!(
            Entra::from_lookup(lookup(&[("ENTRA_AUTO_APPROVE", "true")])).is_err(),
            "auto approve without the sign-in"
        );
        let mut on = CONFIG.to_vec();
        on.push(("ENTRA_AUTO_APPROVE", "true"));
        assert!(
            Entra::from_lookup(lookup(&on))
                .unwrap()
                .unwrap()
                .auto_approve
        );
        let mut sovereign = CONFIG.to_vec();
        sovereign.push(("ENTRA_AUTHORITY", "https://login.microsoftonline.us/"));
        let entra = Entra::from_lookup(lookup(&sovereign)).unwrap().unwrap();
        assert_eq!(
            entra.endpoint("oauth2/v2.0/token"),
            format!("https://login.microsoftonline.us/{TENANT}/oauth2/v2.0/token")
        );
    }

    #[test]
    fn every_trailing_slash_of_the_two_addresses_goes() {
        let mut pairs = CONFIG.to_vec();
        pairs.push(("ENTRA_AUTHORITY", "https://login.microsoftonline.us//"));
        pairs.retain(|(key, _)| *key != "PUBLIC_URL");
        pairs.push(("PUBLIC_URL", "https://pact.example.com//"));
        let entra = Entra::from_lookup(lookup(&pairs)).unwrap().unwrap();
        assert_eq!(
            entra.endpoint("oauth2/v2.0/token"),
            format!("https://login.microsoftonline.us/{TENANT}/oauth2/v2.0/token")
        );
        assert_eq!(entra.public_base(), "https://pact.example.com");
        assert_eq!(
            entra.redirect_uri(),
            "https://pact.example.com/v1/entra/callback"
        );
    }

    #[test]
    fn the_log_line_of_a_refused_callback_holds_the_shown_value_or_a_fixed_text() {
        assert_eq!(
            microsoft_detail("access_denied", "AADSTS65004: declined"),
            "AADSTS65004"
        );
        assert_eq!(
            microsoft_detail("access_denied", "free text"),
            "access_denied"
        );
        let fixed = microsoft_detail("Call the helpdesk at 555", "free text");
        assert!(!fixed.contains("helpdesk") && !fixed.is_empty(), "{fixed}");
    }

    #[test]
    fn the_page_escapes_what_it_shows_and_the_link_has_one_escape() {
        assert_eq!(
            escape(r#"<script>"x"&'y'</script>"#),
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;"
        );
        let page = success_page("<b>a@example.com</b>", "opi1:abc_-DEF", None).0;
        assert!(!page.contains("<b>a@example.com"));
        assert!(page.contains("&lt;b&gt;a@example.com"));
        assert!(page.contains(r#"href="open-pact://join?invitation=opi1%3Aabc_-DEF""#));
        assert!(page.contains("open-pact-client join 'opi1:abc_-DEF'"));
        assert!(
            failure_page("<i>no</i>")
                .0
                .contains("&lt;i&gt;no&lt;/i&gt;")
        );
    }

    #[test]
    fn the_download_section_appears_only_with_a_url() {
        let without = success_page("a@example.com", "opi1:abc", None).0;
        assert!(!without.contains("Install open-pact"), "{without}");
        assert!(!without.contains("Download open-pact"), "{without}");
        let url = reqwest::Url::parse("https://example.com/open-pact/releases?tag=latest&lang=en")
            .unwrap();
        let with = success_page("a@example.com", "opi1:abc", Some(&url)).0;
        let install = with.find("1. Install open-pact").expect("install heading");
        let open = with.find("2. Open the invitation").expect("open heading");
        let button = with.find("Open in open-pact").expect("open button");
        assert!(install < open && open < button, "{with}");
        assert!(
            with.contains("Keep this page open: the invitation below works once, for 15 minutes.")
        );
        assert!(with.contains(
            r#"<a class="button" href="https://example.com/open-pact/releases?tag=latest&amp;lang=en" target="_blank" rel="noopener">Download open-pact</a>"#
        ));
    }

    #[test]
    fn the_download_url_must_be_https() {
        use std::env::VarError;
        assert_eq!(parse_download_url(Err(VarError::NotPresent)).unwrap(), None);
        assert_eq!(parse_download_url(Ok("  ".to_owned())).unwrap(), None);
        assert!(
            parse_download_url(Ok("https://example.com/open-pact/releases".to_owned()))
                .unwrap()
                .is_some()
        );
        for bad in [
            "http://example.com/open-pact",
            "ftp://example.com/open-pact",
            "example.com/open-pact",
            "https://",
        ] {
            let err = parse_download_url(Ok(bad.to_owned())).expect_err("refused");
            assert!(err.to_string().contains("GATEWAY_DOWNLOAD_URL"), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_download_url_that_is_not_utf8_is_refused_by_name() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let raw = std::env::VarError::NotUnicode(OsString::from_vec(vec![b'h', b't', 0xff]));
        let err = parse_download_url(Err(raw)).expect_err("refused");
        assert!(err.to_string().contains("GATEWAY_DOWNLOAD_URL"), "{err}");
    }

    #[test]
    fn an_aadsts_code_is_found_in_the_description() {
        assert_eq!(
            aadsts("AADSTS7000215: Invalid client secret provided. Trace ID: x"),
            Some("AADSTS7000215")
        );
        assert_eq!(aadsts("nothing here"), None);
        assert_eq!(aadsts("AADSTS: none"), None);
    }

    #[test]
    fn the_state_cookie_is_read_from_a_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=b; op_entra_state=xyz; __Host-op_entra_state=host; c=d"),
        );
        assert_eq!(cookie_value(&headers, COOKIE).as_deref(), Some("xyz"));
        assert_eq!(cookie_value(&headers, HOST_COOKIE).as_deref(), Some("host"));
        let mut other = HeaderMap::new();
        other.insert(
            header::COOKIE,
            HeaderValue::from_static("op_entra_state_x=1"),
        );
        assert_eq!(cookie_value(&other, COOKIE), None);
    }

    #[test]
    fn the_cookie_is_host_bound_on_https_and_plain_on_http() {
        let https = Entra::from_lookup(lookup(&CONFIG)).unwrap().unwrap();
        let set = cookie(&https, "abc", 600);
        assert_eq!(
            set,
            "__Host-op_entra_state=abc; Path=/; Max-Age=600; HttpOnly; SameSite=Lax; Secure"
        );
        let mut loopback = CONFIG.to_vec();
        loopback[3] = ("PUBLIC_URL", "http://127.0.0.1:8080");
        let http = Entra::from_lookup(lookup(&loopback)).unwrap().unwrap();
        assert_eq!(
            cookie(&http, "abc", 0),
            "op_entra_state=abc; Path=/v1/entra/callback; Max-Age=0; HttpOnly; SameSite=Lax"
        );
    }

    #[test]
    fn a_callback_error_shows_only_a_code_or_a_plain_value() {
        assert_eq!(
            shown_error("access_denied", "AADSTS65004: declined"),
            Some("AADSTS65004")
        );
        assert_eq!(
            shown_error("access_denied", "free text"),
            Some("access_denied")
        );
        assert_eq!(shown_error("Call the helpdesk at 555", ""), None);
        assert_eq!(shown_error("<b>x</b>", ""), None);
        assert_eq!(shown_error("", ""), None);
        assert_eq!(shown_error(&"a".repeat(41), ""), None);
        assert_eq!(
            shown_error(&"a".repeat(40), ""),
            Some("a".repeat(40).as_str())
        );
    }

    #[test]
    fn the_two_addresses_take_no_query_no_fragment_and_no_path_for_the_gateway() {
        let with = |name: &'static str, value: &'static str| {
            let mut pairs = CONFIG.to_vec();
            pairs.retain(|(key, _)| *key != name);
            pairs.push((name, value));
            Entra::from_lookup(lookup(&pairs)).map(|entra| entra.is_some())
        };
        for bad in [
            "https://pact.example.com?region=eu",
            "https://pact.example.com/?region=eu",
            "https://pact.example.com#top",
            "https://pact.example.com/gw",
            "https://pact.example.com/gw/",
        ] {
            assert!(with("PUBLIC_URL", bad).is_err(), "PUBLIC_URL {bad}");
        }
        for good in [
            "https://pact.example.com",
            "https://pact.example.com/",
            "http://localhost:8080",
        ] {
            assert!(with("PUBLIC_URL", good).unwrap(), "PUBLIC_URL {good}");
        }
        for bad in [
            "https://login.microsoftonline.com?x=1",
            "https://login.microsoftonline.com/#x",
            "http://login.microsoftonline.com",
            "http://pact.example.com:9000",
        ] {
            assert!(
                with("ENTRA_AUTHORITY", bad).is_err(),
                "ENTRA_AUTHORITY {bad}"
            );
        }
        for good in [
            "https://login.microsoftonline.us",
            "http://localhost:9000",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
        ] {
            assert!(
                with("ENTRA_AUTHORITY", good).unwrap(),
                "ENTRA_AUTHORITY {good}"
            );
        }
    }

    #[test]
    fn the_secret_is_trimmed_and_the_client_id_is_a_lowercase_guid() {
        let mut pairs = CONFIG.to_vec();
        pairs[2] = ("ENTRA_CLIENT_SECRET", "fictional-client-secret\n");
        let entra = Entra::from_lookup(lookup(&pairs)).unwrap().unwrap();
        assert_eq!(entra.client_secret, "fictional-client-secret");

        let upper = CLIENT_ID.to_ascii_uppercase();
        let mut pairs = CONFIG.to_vec();
        pairs[1] = ("ENTRA_CLIENT_ID", upper.as_str());
        let entra = Entra::from_lookup(lookup(&pairs)).unwrap().unwrap();
        assert_eq!(entra.client_id, CLIENT_ID);

        let mut pairs = CONFIG.to_vec();
        pairs[1] = ("ENTRA_CLIENT_ID", "contoso-app");
        assert!(Entra::from_lookup(lookup(&pairs)).is_err());
    }
}
