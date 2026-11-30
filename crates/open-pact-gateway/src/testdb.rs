//! A fresh, migrated database per test. The tests that use it are `#[ignore]`d; run them with
//! `TEST_DATABASE_URL=postgres://... cargo test -p open-pact-gateway -- --ignored`.

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

pub async fn fresh() -> PgPool {
    fresh_with_max_connections(10).await
}

pub async fn fresh_with_max_connections(max_connections: u32) -> PgPool {
    fresh_with(max_connections, &[]).await
}

/// A pool whose every connection starts with these session settings, such as
/// `("synchronous_commit", "off")`.
pub async fn fresh_with_session_settings(settings: &[(&str, &str)]) -> PgPool {
    fresh_with(10, settings).await
}

async fn fresh_with(max_connections: u32, settings: &[(&str, &str)]) -> PgPool {
    let db = empty_with(max_connections, settings).await;
    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .expect("migrate");
    db
}

/// A fresh database with no table: the test runs the migrations itself.
pub async fn empty() -> PgPool {
    empty_with(10, &[]).await
}

async fn empty_with(max_connections: u32, settings: &[(&str, &str)]) -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let admin = PgPool::connect(&url)
        .await
        .expect("connect TEST_DATABASE_URL");
    let name = format!("open_pact_test_{}", hex::encode(rand::random::<[u8; 8]>()));
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&admin)
        .await
        .expect("create test database");
    let options: PgConnectOptions = url.parse().expect("TEST_DATABASE_URL");
    PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(options.database(&name).options(settings.iter().copied()))
        .await
        .expect("connect test database")
}

/// A read pool for a test database: few connections, and idle ones close at once, so many tests
/// in parallel stay under the 100 connections of a default PostgreSQL.
pub fn read_pool(db: &PgPool, connections: u32) -> PgPool {
    PgPoolOptions::new()
        .max_connections(connections)
        .idle_timeout(std::time::Duration::from_millis(300))
        .connect_lazy_with(db.connect_options().as_ref().clone())
}

pub async fn enrolled_device(db: &PgPool, pseudonym: &str, manifest: &str) {
    device_in_state(db, pseudonym, manifest, "approved").await;
}

/// A device row in the given state: pending, approved or revoked.
pub async fn device_in_state(db: &PgPool, pseudonym: &str, manifest: &str, state: &str) {
    sqlx::query(
        "INSERT INTO devices (pseudonym, manifest_hash, owner_key, owner_signature, salt, state) \
         VALUES ($1, $2, '{}', '', '00', $3)",
    )
    .bind(pseudonym)
    .bind(manifest)
    .bind(state)
    .execute(db)
    .await
    .expect("insert device");
}
