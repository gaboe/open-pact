//! The Entra sign-in against a fake Microsoft and a real database.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, header};
use tower::ServiceExt;

use super::*;
use crate::entra::{AutoApprove, Entra, begin_login};
use crate::testentra::{self, CLIENT_ID, FakeEntra, TENANT, TokenPlan};
use crate::tests::{DEMO, TEST_KEK, post_json, test_app_entra};

const NOTE_EMAIL: &str = "alex.example@example.com";
const OTHER_COOKIE: &str = "__Host-op_entra_state=another-state";

struct Fixture {
    app: Router,
    db: PgPool,
    fake: FakeEntra,
}

async fn fixture(auto_approve: AutoApprove) -> Fixture {
    fixture_with(auto_approve, &[]).await
}

async fn fixture_with(auto_approve: AutoApprove, extra: &[(&str, &str)]) -> Fixture {
    let fake = FakeEntra::start().await;
    let entra = entra_for(&fake, auto_approve, extra);
    let (app, db) = test_app_entra(
        DEMO,
        100,
        100,
        10,
        AutoApprove::Off,
        None,
        None,
        Some(Arc::new(entra)),
    )
    .await;
    Fixture { app, db, fake }
}

fn entra_for(fake: &FakeEntra, auto_approve: AutoApprove, extra: &[(&str, &str)]) -> Entra {
    let auto = if auto_approve == AutoApprove::On {
        "true"
    } else {
        "false"
    };
    Entra::from_lookup(|name| {
        if let Some((_, value)) = extra.iter().find(|(key, _)| *key == name) {
            return Some((*value).to_owned());
        }
        Some(
            match name {
                "ENTRA_TENANT_ID" => TENANT,
                "ENTRA_CLIENT_ID" => CLIENT_ID,
                "ENTRA_CLIENT_SECRET" => testentra::SECRET,
                "ENTRA_AUTHORITY" => &fake.url,
                "PUBLIC_URL" => "https://pact.example.com",
                "ENTRA_AUTO_APPROVE" => auto,
                _ => return None,
            }
            .to_owned(),
        )
    })
    .unwrap()
    .unwrap()
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, String) {
    request(app, Method::GET, uri, cookie, [192, 0, 2, 7]).await
}

/// One request from the address `peer`, as the server gives it to the handlers.
async fn request(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    peer: [u8; 4],
) -> (StatusCode, HeaderMap, String) {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let mut request = request.body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
    let response = app.clone().oneshot(request).await.unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, String::from_utf8(body.to_vec()).unwrap())
}

/// A started sign-in: what Microsoft got in the redirect, and the cookie of the browser.
struct Started {
    state: String,
    nonce: String,
    challenge: String,
    cookie: String,
}

async fn start(app: &Router) -> Started {
    let (status, headers, _) = get(app, "/join", None).await;
    assert_eq!(status, StatusCode::FOUND);
    let location = reqwest::Url::parse(headers[header::LOCATION].to_str().unwrap()).unwrap();
    let param = |name: &str| {
        location
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_else(|| panic!("{name} missing in {location}"))
    };
    assert_eq!(param("client_id"), CLIENT_ID);
    assert_eq!(param("response_type"), "code");
    assert_eq!(param("response_mode"), "query");
    assert_eq!(param("scope"), "openid profile email");
    assert_eq!(param("code_challenge_method"), "S256");
    assert_eq!(
        param("redirect_uri"),
        "https://pact.example.com/v1/entra/callback"
    );
    assert_eq!(location.path(), format!("/{TENANT}/oauth2/v2.0/authorize"));
    let set_cookie = headers[header::SET_COOKIE].to_str().unwrap();
    for part in [
        "Path=/;",
        "Max-Age=600",
        "HttpOnly",
        "SameSite=Lax",
        "Secure",
    ] {
        assert!(set_cookie.contains(part), "{part} missing in {set_cookie}");
    }
    let cookie = set_cookie.split(';').next().unwrap().to_owned();
    assert_eq!(cookie, format!("__Host-op_entra_state={}", param("state")));
    assert!(!set_cookie.contains("Domain"), "{set_cookie}");
    Started {
        state: param("state"),
        nonce: param("nonce"),
        challenge: param("code_challenge"),
        cookie,
    }
}

/// The fake answers as the authority it is served from, as the real one does.
fn plan_for(fake: &FakeEntra, started: &Started, edit: impl FnOnce(&mut Value)) -> TokenPlan {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let mut claims = testentra::claims(&started.nonce, now);
    claims["iss"] = json!(format!("{}/{TENANT}/v2.0", fake.url));
    edit(&mut claims);
    TokenPlan {
        claims,
        challenge: started.challenge.clone(),
        answer: None,
    }
}

async fn finish(
    app: &Router,
    started: &Started,
    cookie: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let uri = format!(
        "/v1/entra/callback?code=fictional-code&state={}",
        started.state
    );
    get(app, &uri, cookie).await
}

/// The whole sign-in with the ID token claims changed by `edit`.
async fn sign_in(f: &Fixture, edit: impl FnOnce(&mut Value)) -> (StatusCode, HeaderMap, String) {
    let started = start(&f.app).await;
    f.fake.plan(plan_for(&f.fake, &started, edit));
    finish(&f.app, &started, Some(&started.cookie)).await
}

async fn count(db: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(db)
        .await
        .unwrap()
}

fn opi1_of(page: &str) -> String {
    let start = page
        .find(r#"<pre id="code">"#)
        .expect("the page holds the invitation")
        + r#"<pre id="code">"#.len();
    let end = start + page[start..].find("</pre>").unwrap();
    page[start..end].to_owned()
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn feature_off_answers_404() {
    let (app, db) = test_app_entra(DEMO, 100, 100, 10, AutoApprove::Off, None, None, None).await;
    for uri in ["/join", "/v1/entra/callback?code=x&state=y"] {
        let (status, _, body) = get(&app, uri, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert!(body.is_empty());
    }
    assert_eq!(count(&db, "entra_logins").await, 0);
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_sign_in_creates_an_entra_invitation() {
    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    assert_eq!(count(&f.db, "entra_logins").await, 1);
    f.fake.plan(plan_for(&f.fake, &started, |_| {}));
    let (status, headers, page) = finish(&f.app, &started, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::OK, "{page}");

    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    assert!(
        headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert!(page.contains(NOTE_EMAIL));
    assert!(page.contains("open-pact://join?invitation=opi1%3A"));

    let opi1 = opi1_of(&page);
    let invitation = Invitation::decode(&opi1).unwrap();
    assert_eq!(invitation.gateway, "https://pact.example.com");
    let keys = Keys::load_or_create(&f.db, &SealingKey::new(&TEST_KEK))
        .await
        .unwrap();
    assert_eq!(
        invitation.company,
        PublicKey::from(&keys.manifest).fingerprint()
    );
    let row: (String, String, String, String, f64) = sqlx::query_as(
        "SELECT note, entra_oid, entra_email, entra_name, \
         extract(epoch FROM expires_at - created_at)::float8 FROM invitations WHERE hash = $1",
    )
    .bind(invitation.code.hash().as_str())
    .fetch_one(&f.db)
    .await
    .unwrap();
    assert_eq!(row.0, NOTE_EMAIL);
    assert_eq!(row.1, "00000000-0000-4000-8000-0000000000a1");
    assert_eq!(row.2, NOTE_EMAIL);
    assert_eq!(row.3, "Alex Example");
    assert!((row.4 - 900.0).abs() < 1.0, "lifetime {}", row.4);
    assert_eq!(count(&f.db, "entra_logins").await, 0);
    assert_eq!(f.fake.token_requests().len(), 1);
    let sent = &f.fake.token_requests()[0];
    assert_eq!(sent["grant_type"], "authorization_code");
    assert_eq!(sent["code"], "fictional-code");
    assert_eq!(
        sent["redirect_uri"],
        "https://pact.example.com/v1/entra/callback"
    );
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_name_with_markup_is_escaped_on_the_page() {
    let f = fixture(AutoApprove::Off).await;
    let (status, _, page) = sign_in(&f, |c| {
        c["preferred_username"] = json!("<img src=x onerror=alert(1)>@example.com");
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!page.contains("<img"), "{page}");
    assert!(page.contains("&lt;img"));
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_wrong_tenant_or_nonce_creates_no_invitation() {
    let f = fixture(AutoApprove::Off).await;
    let (status, _, page) = sign_in(&f, |c| {
        c["tid"] = json!("00000000-0000-4000-8000-0000000000cc")
    })
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        page.contains("Your account belongs to another organization."),
        "{page}"
    );
    let (status, _, page) = sign_in(&f, |c| c["nonce"] = json!("another-nonce")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        page.contains("The sign-in answer did not verify."),
        "{page}"
    );
    let (status, _, page) = sign_in(&f, |c| c["exp"] = json!(1)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("Check the clock of the gateway."), "{page}");
    assert!(page.contains(r#"<a href="/join">Start again</a>"#));
    assert_eq!(count(&f.db, "invitations").await, 0);
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_replayed_state_works_once() {
    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    f.fake.plan(plan_for(&f.fake, &started, |_| {}));
    let first = finish(&f.app, &started, Some(&started.cookie)).await;
    assert_eq!(first.0, StatusCode::OK);
    let (status, _, page) = finish(&f.app, &started, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("already used"), "{page}");
    assert_eq!(count(&f.db, "invitations").await, 1);
    assert_eq!(f.fake.token_requests().len(), 1);
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn an_expired_state_is_refused() {
    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    f.fake.plan(plan_for(&f.fake, &started, |_| {}));
    sqlx::query("UPDATE entra_logins SET created_at = now() - interval '11 minutes'")
        .execute(&f.db)
        .await
        .unwrap();
    let (status, _, page) = finish(&f.app, &started, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("longer than 10 minutes"), "{page}");
    assert_eq!(count(&f.db, "invitations").await, 0);
    assert!(f.fake.token_requests().is_empty());
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_started_sign_in_older_than_ten_minutes_is_deleted_by_the_next_start() {
    let f = fixture(AutoApprove::Off).await;
    start(&f.app).await;
    sqlx::query("UPDATE entra_logins SET created_at = now() - interval '11 minutes'")
        .execute(&f.db)
        .await
        .unwrap();
    start(&f.app).await;
    assert_eq!(count(&f.db, "entra_logins").await, 1);
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_callback_without_the_cookie_of_the_browser_is_refused() {
    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    f.fake.plan(plan_for(&f.fake, &started, |_| {}));
    for cookie in [None, Some(OTHER_COOKIE)] {
        let (status, _, page) = finish(&f.app, &started, cookie).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cookie:?}");
        assert!(page.contains("did not start in this browser"), "{page}");
    }
    assert_eq!(count(&f.db, "entra_logins").await, 1, "the row stays");
    assert!(f.fake.token_requests().is_empty());
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn microsoft_errors_are_named_on_the_page() {
    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    let mut plan = plan_for(&f.fake, &started, |_| {});
    plan.answer = Some((
        401,
        json!({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}),
    ));
    f.fake.plan(plan);
    let (status, _, page) = finish(&f.app, &started, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("AADSTS7000215"), "{page}");
    assert_eq!(count(&f.db, "invitations").await, 0);

    let started = start(&f.app).await;
    let uri = format!(
        "/v1/entra/callback?error=access_denied&error_description=AADSTS65004%3A+declined&state={}",
        started.state
    );
    let (status, _, page) = get(&f.app, &uri, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(page.contains("AADSTS65004"), "{page}");
}

/// Enrols a device with `code` and returns the state the gateway gave it.
async fn enrol(f: &Fixture, code: open_pact_core::InvitationCode) -> String {
    let manifest = Manifest::parse(DEMO.as_bytes()).unwrap();
    let mut tx = f.db.begin().await.unwrap();
    translog::append(
        &mut tx,
        EntryKind::ManifestPublished,
        json!({"manifest": manifest.hash().as_str()}),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let keys = Keys::load_or_create(&f.db, &SealingKey::new(&TEST_KEK))
        .await
        .unwrap();
    let owner = open_pact_core::dev_key::generate();
    let device_key = open_pact_core::dev_key::generate();
    let signed = open_pact_core::SignedManifest {
        toml: DEMO.into(),
        company: Endorsement::sign(&keys.manifest, manifest.hash()),
        owner: Endorsement::sign(&owner, manifest.hash()),
    };
    let request = EnrolRequest::sign(signed, code, &owner, &device_key).unwrap();
    let (status, body) = post_json(
        &f.app,
        "/v1/enroll",
        &serde_json::to_value(request).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["state"].as_str().unwrap().to_owned()
}

async fn entra_code(f: &Fixture) -> open_pact_core::InvitationCode {
    let (status, _, page) = sign_in(f, |_| {}).await;
    assert_eq!(status, StatusCode::OK);
    Invitation::decode(&opi1_of(&page)).unwrap().code
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn entra_auto_approve_approves_an_entra_invitation() {
    let f = fixture(AutoApprove::On).await;
    let code = entra_code(&f).await;
    assert_eq!(enrol(&f, code).await, "approved");
    assert_eq!(
        count(&f.db, "log_entries WHERE kind = 'device_approved'").await,
        1
    );
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn entra_auto_approve_leaves_a_manual_invitation_pending() {
    let f = fixture(AutoApprove::On).await;
    let (code, _) = invitations::create(&f.db, time::Duration::hours(1), "manual", None)
        .await
        .unwrap();
    assert_eq!(enrol(&f, code).await, "pending");
    assert_eq!(
        count(&f.db, "log_entries WHERE kind = 'device_approved'").await,
        0
    );
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn an_entra_invitation_is_pending_when_entra_auto_approve_is_off() {
    let f = fixture(AutoApprove::Off).await;
    let code = entra_code(&f).await;
    assert_eq!(enrol(&f, code).await, "pending");
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn join_counts_requests_per_address_before_it_writes() {
    let f = fixture_with(AutoApprove::Off, &[("ENTRA_JOIN_MAX_PER_WINDOW", "3")]).await;
    for _ in 0..3 {
        let (status, _, _) = request(&f.app, Method::GET, "/join", None, [192, 0, 2, 9]).await;
        assert_eq!(status, StatusCode::FOUND);
    }
    let (status, headers, page) = request(&f.app, Method::GET, "/join", None, [192, 0, 2, 9]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{page}");
    assert!(page.contains("Too many sign-ins were started from this address"));
    assert!(headers.get(header::SET_COOKIE).is_none());
    assert_eq!(
        count(&f.db, "entra_logins").await,
        3,
        "the refused request wrote nothing"
    );
    let (status, _, _) = request(&f.app, Method::GET, "/join", None, [192, 0, 2, 10]).await;
    assert_eq!(
        status,
        StatusCode::FOUND,
        "another address still starts a sign-in"
    );
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_head_request_to_join_writes_no_login() {
    let f = fixture(AutoApprove::Off).await;
    let (status, headers, body) =
        request(&f.app, Method::HEAD, "/join", None, [192, 0, 2, 7]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::SET_COOKIE).is_none());
    assert!(headers.get(header::LOCATION).is_none());
    assert!(body.is_empty());
    assert_eq!(count(&f.db, "entra_logins").await, 0);

    let (app, db) = test_app_entra(DEMO, 100, 100, 10, AutoApprove::Off, None, None, None).await;
    let (status, _, _) = request(&app, Method::HEAD, "/join", None, [192, 0, 2, 7]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(count(&db, "entra_logins").await, 0);
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn concurrent_logins_never_pass_the_cap_and_old_ones_do_not_count() {
    let db = crate::testdb::fresh().await;
    let starts: Vec<_> = (0..40)
        .map(|_| {
            let db = db.clone();
            tokio::spawn(async move { begin_login(&db, 15).await.unwrap() })
        })
        .collect();
    let mut started = 0;
    for start in starts {
        started += i64::from(start.await.unwrap().is_some());
    }
    assert_eq!(started, 15);
    assert_eq!(count(&db, "entra_logins").await, 15);

    sqlx::query("UPDATE entra_logins SET created_at = now() - interval '11 minutes'")
        .execute(&db)
        .await
        .unwrap();
    assert!(begin_login(&db, 15).await.unwrap().is_some());
    assert_eq!(count(&db, "entra_logins").await, 1);
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_bad_query_is_a_404_when_the_feature_is_off_and_a_failure_page_when_it_is_on() {
    let uri = "/v1/entra/callback?code=x&code=y&state=s";
    let (app, _db) = test_app_entra(DEMO, 100, 100, 10, AutoApprove::Off, None, None, None).await;
    let (status, _, body) = get(&app, uri, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.is_empty());

    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    let (status, headers, page) = get(&f.app, uri, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        page.contains(r#"<a href="/join">Start again</a>"#),
        "{page}"
    );
    assert!(headers.get(header::SET_COOKIE).is_none());
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_refused_callback_clears_only_the_cookie_of_its_own_sign_in() {
    let f = fixture(AutoApprove::Off).await;
    let first = start(&f.app).await;
    let second = start(&f.app).await;
    // The browser holds the cookie of the second sign-in; the answer of the first one arrives.
    f.fake.plan(plan_for(&f.fake, &first, |_| {}));
    let (status, headers, _) = finish(&f.app, &first, Some(&second.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        headers.get(header::SET_COOKIE).is_none(),
        "the cookie of the second sign-in stays"
    );
    assert_eq!(count(&f.db, "entra_logins").await, 2);

    // A refusal of the sign-in that owns the cookie clears it.
    sqlx::query(
        "UPDATE entra_logins SET created_at = now() - interval '11 minutes' WHERE state = $1",
    )
    .bind(&second.state)
    .execute(&f.db)
    .await
    .unwrap();
    let (status, headers, _) = finish(&f.app, &second, Some(&second.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let cleared = headers[header::SET_COOKIE].to_str().unwrap();
    assert!(cleared.starts_with("__Host-op_entra_state=;") && cleared.contains("Max-Age=0"));
}

#[tokio::test]
#[ignore = "needs TEST_DATABASE_URL and LOG_ORIGIN"]
async fn a_callback_error_is_checked_against_the_cookie_and_shows_no_free_text() {
    let f = fixture(AutoApprove::Off).await;
    let started = start(&f.app).await;
    let text = "Call%20the%20helpdesk%20at%20555";

    // No cookie, or the cookie of another sign-in: the text is not shown, the cookie stays.
    for cookie in [None, Some(OTHER_COOKIE)] {
        let uri = format!("/v1/entra/callback?error={text}&state={}", started.state);
        let (status, headers, page) = get(&f.app, &uri, cookie).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!page.contains("helpdesk"), "{page}");
        assert!(page.contains("did not start in this browser"), "{page}");
        assert!(headers.get(header::SET_COOKIE).is_none());
    }
    // The cookie matches, but the value is free text: a fixed text.
    let uri = format!("/v1/entra/callback?error={text}&state={}", started.state);
    let (status, _, page) = get(&f.app, &uri, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!page.contains("helpdesk"), "{page}");
    assert!(page.contains("Microsoft did not sign you in."), "{page}");
    // An OAuth error value is shown.
    let uri = format!(
        "/v1/entra/callback?error=access_denied&state={}",
        started.state
    );
    let (_, _, page) = get(&f.app, &uri, Some(&started.cookie)).await;
    assert!(page.contains("access_denied"), "{page}");
}
