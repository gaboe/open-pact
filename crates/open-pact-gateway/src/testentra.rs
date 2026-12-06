//! A fake Microsoft Entra ID for the gateway tests: the token endpoint and the key set of one
//! tenant, signed with a test-only RSA key. The key in testdata/entra-test-rsa.pk8 is generated for
//! these tests and protects nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::PublicKeyComponents;
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::entra::RsaKey;

pub const TENANT: &str = "00000000-0000-4000-8000-000000000001";
pub const CLIENT_ID: &str = "00000000-0000-4000-8000-000000000002";
pub const SECRET: &str = "fictional-client-secret";
pub const KID: &str = "test-key-1";

pub struct TestKey {
    pair: RsaKeyPair,
}

impl TestKey {
    pub fn new() -> TestKey {
        let der = include_bytes!("testdata/entra-test-rsa.pk8");
        TestKey {
            pair: RsaKeyPair::from_pkcs8(der).expect("the test key parses"),
        }
    }

    fn components(&self) -> PublicKeyComponents<Vec<u8>> {
        PublicKeyComponents::<Vec<u8>>::from(self.pair.public_key())
    }

    pub fn keys(&self) -> HashMap<String, RsaKey> {
        let c = self.components();
        HashMap::from([(KID.to_owned(), RsaKey { n: c.n, e: c.e })])
    }

    pub fn jwks(&self) -> Value {
        let c = self.components();
        json!({"keys": [{"kty": "RSA", "use": "sig", "kid": KID, "n": B64.encode(c.n), "e": B64.encode(c.e)}]})
    }

    /// A compact JWS over `claims` with the header `header`.
    pub fn sign_with(&self, header: &Value, claims: &Value) -> String {
        let signed = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let mut signature = vec![0; self.pair.public_key().modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signed.as_bytes(),
                &mut signature,
            )
            .expect("the test key signs");
        format!("{signed}.{}", B64.encode(signature))
    }

    pub fn sign(&self, claims: &Value) -> String {
        self.sign_with(&json!({"alg": "RS256", "kid": KID, "typ": "JWT"}), claims)
    }
}

/// The claims of a good ID token for a sign-in with `nonce`, valid around `now`.
pub fn claims(nonce: &str, now: i64) -> Value {
    json!({
        "iss": format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
        "aud": CLIENT_ID,
        "tid": TENANT,
        "nonce": nonce,
        "iat": now,
        "nbf": now,
        "exp": now + 3600,
        "oid": "00000000-0000-4000-8000-0000000000a1",
        "preferred_username": "alex.example@example.com",
        "name": "Alex Example",
    })
}

/// What the next token request gets.
pub struct TokenPlan {
    pub claims: Value,
    /// The PKCE challenge of the sign-in. The fake checks the verifier against it.
    pub challenge: String,
    /// An answer that replaces the ID token, such as a 401 from Microsoft.
    pub answer: Option<(u16, Value)>,
}

struct Inner {
    key: TestKey,
    plan: Mutex<Option<TokenPlan>>,
    requests: Mutex<Vec<HashMap<String, String>>>,
}

pub struct FakeEntra {
    pub url: String,
    inner: Arc<Inner>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for FakeEntra {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl FakeEntra {
    pub async fn start() -> FakeEntra {
        let inner = Arc::new(Inner {
            key: TestKey::new(),
            plan: Mutex::new(None),
            requests: Mutex::new(Vec::new()),
        });
        let router = Router::new()
            .route("/{tenant}/oauth2/v2.0/token", post(token))
            .route("/{tenant}/discovery/v2.0/keys", get(keys))
            .with_state(inner.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        FakeEntra { url, inner, server }
    }

    pub fn plan(&self, plan: TokenPlan) {
        *self.inner.plan.lock().unwrap() = Some(plan);
    }

    /// The forms that reached the token endpoint, oldest first.
    pub fn token_requests(&self) -> Vec<HashMap<String, String>> {
        self.inner.requests.lock().unwrap().clone()
    }
}

async fn keys(State(inner): State<Arc<Inner>>, Path(tenant): Path<String>) -> Response {
    if tenant != TENANT {
        return StatusCode::NOT_FOUND.into_response();
    }
    Json(inner.key.jwks()).into_response()
}

async fn token(
    State(inner): State<Arc<Inner>>,
    Path(tenant): Path<String>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    inner.requests.lock().unwrap().push(form.clone());
    let error = |status: u16, body: Value| {
        (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    };
    let plan = inner.plan.lock().unwrap();
    let Some(plan) = plan.as_ref() else {
        return error(500, json!({"error": "no plan"}));
    };
    if tenant != TENANT || form.get("client_id").map(String::as_str) != Some(CLIENT_ID) {
        return error(
            400,
            json!({"error": "invalid_request", "error_description": "AADSTS700016: Application not found in the directory."}),
        );
    }
    if form.get("client_secret").map(String::as_str) != Some(SECRET) {
        return error(
            401,
            json!({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}),
        );
    }
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if B64.encode(Sha256::digest(verifier.as_bytes())) != plan.challenge {
        return error(
            400,
            json!({"error": "invalid_grant", "error_description": "AADSTS501481: The code_verifier does not match the code_challenge."}),
        );
    }
    if let Some((status, body)) = &plan.answer {
        return error(*status, body.clone());
    }
    Json(json!({"token_type": "Bearer", "id_token": inner.key.sign(&plan.claims)})).into_response()
}
