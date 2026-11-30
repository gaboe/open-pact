use anyhow::bail;
use open_pact_core::{InvitationCode, InvitationHash, Pseudonym};
use sqlx::{PgConnection, PgPool};
use time::{Duration, OffsetDateTime};

pub const MAX_TTL: Duration = Duration::days(30);
const MAX_NOTE: usize = 200;

/// The Entra account that a sign-in at `/join` signed in. It stays with the invitation it received.
#[derive(Debug)]
pub struct EntraUser {
    pub oid: String,
    pub email: String,
    pub name: String,
}

/// What `consume` learned about a used invitation.
pub struct Consumed {
    /// The invitation came from an Entra sign-in, not from IT.
    pub entra: bool,
}

/// `30m`, `72h` or `7d`, at most 30 days. The number is bounded before it becomes a duration.
pub fn parse_ttl(text: &str) -> anyhow::Result<Duration> {
    let minutes_per_unit = match text.as_bytes().last() {
        Some(b'm') => 1,
        Some(b'h') => 60,
        Some(b'd') => 24 * 60,
        _ => bail!("TTL must end in m, h or d, as in 30m, 72h or 7d: {text:?}"),
    };
    let number = &text[..text.len() - 1];
    let max = MAX_TTL.whole_minutes() / minutes_per_unit;
    match number.parse::<i64>() {
        Ok(n) if (1..=max).contains(&n) => Ok(Duration::minutes(n * minutes_per_unit)),
        Ok(n) if n > max => bail!("TTL {text} is longer than 30 days"),
        _ => bail!("TTL must be a positive whole number before m, h or d: {text:?}"),
    }
}

pub async fn create(
    db: &PgPool,
    ttl: Duration,
    note: &str,
    entra: Option<&EntraUser>,
) -> anyhow::Result<(InvitationCode, OffsetDateTime)> {
    if note.chars().count() > MAX_NOTE {
        bail!("note is longer than {MAX_NOTE} characters");
    }
    let code = InvitationCode::from_bytes(rand::random());
    let expires: OffsetDateTime = sqlx::query_scalar(
        "INSERT INTO invitations (hash, note, expires_at, entra_oid, entra_email, entra_name) \
         VALUES ($1, $2, now() + $3, $4, $5, $6) RETURNING expires_at",
    )
    .bind(code.hash().as_str())
    .bind(note)
    .bind(ttl)
    .bind(entra.map(|user| user.oid.as_str()))
    .bind(entra.map(|user| user.email.as_str()))
    .bind(entra.map(|user| user.name.as_str()))
    .fetch_one(db)
    .await?;
    Ok((code, expires))
}

/// Marks the invitation used by `device` if it exists, is unused and has not expired. One UPDATE,
/// so two enrolments racing for the same code cannot both see it unused. `None` means the
/// invitation is unknown, used or expired.
pub async fn consume(
    conn: &mut PgConnection,
    hash: &InvitationHash,
    device: &Pseudonym,
) -> anyhow::Result<Option<Consumed>> {
    let entra: Option<bool> = sqlx::query_scalar(
        "UPDATE invitations SET used_at = now(), used_by = $2 \
         WHERE hash = $1 AND used_at IS NULL AND expires_at > now() \
         RETURNING entra_oid IS NOT NULL",
    )
    .bind(hash.as_str())
    .bind(device.as_str())
    .fetch_optional(conn)
    .await?;
    Ok(entra.map(|entra| Consumed { entra }))
}

/// True if `device` itself consumed this invitation, so its owner may run `join` again with it.
pub async fn used_by(
    conn: &mut PgConnection,
    hash: &InvitationHash,
    device: &Pseudonym,
) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM invitations WHERE hash = $1 AND used_by = $2)",
    )
    .bind(hash.as_str())
    .bind(device.as_str())
    .fetch_one(conn)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_accepts_minutes_hours_days_up_to_30_days() {
        assert_eq!(parse_ttl("30m").unwrap(), Duration::minutes(30));
        assert_eq!(parse_ttl("72h").unwrap(), Duration::hours(72));
        assert_eq!(parse_ttl("30d").unwrap(), MAX_TTL);
        for bad in ["31d", "0h", "-1h", "h", "", "12", "1w", "1.5h"] {
            assert!(parse_ttl(bad).is_err(), "{bad:?}");
        }
    }

    /// R4-L2: input that is not ASCII or does not fit a duration is a validation error, not a
    /// panic.
    #[test]
    fn ttl_refuses_unicode_and_huge_input() {
        for bad in [
            "é",
            "1é",
            "5ḿ",
            "9223372036854775807d",
            "9223372036854775807m",
            "99999999999999999999999h",
            "-9223372036854775808d",
            "FICTIONAL",
        ] {
            assert!(parse_ttl(bad).is_err(), "{bad:?}");
        }
    }

    /// Run with `cargo test -- --ignored` and TEST_DATABASE_URL set, for example to a throwaway
    /// `docker run -p 55432:5432 -e POSTGRES_PASSWORD=pact postgres:17`.
    #[tokio::test]
    #[ignore = "needs TEST_DATABASE_URL"]
    async fn concurrent_enrolments_consume_one_invitation_once() {
        let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
        let db = sqlx::postgres::PgPoolOptions::new()
            .max_connections(20)
            .connect(&url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let (code, _) = create(&db, Duration::hours(1), "race", None).await.unwrap();
        let stored: Vec<String> = sqlx::query_scalar(
            "SELECT concat_ws(' ', hash, note, used_by) FROM invitations WHERE note = 'race' AND hash = $1",
        )
        .bind(code.hash().as_str())
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(stored, [format!("{} race", code.hash())]);
        assert!(!stored[0].contains(&String::from(code.clone())));
        let attempts = (0..16u8).map(|i| {
            let (db, hash) = (db.clone(), code.hash());
            tokio::spawn(async move {
                let device =
                    Pseudonym::try_from(format!("pseudonym:{}", hex::encode([i; 32]))).unwrap();
                let mut tx = db.begin().await.unwrap();
                let won = consume(&mut tx, &hash, &device).await.unwrap().is_some();
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                tx.commit().await.unwrap();
                won
            })
        });
        let mut wins = 0;
        for a in attempts {
            wins += usize::from(a.await.unwrap());
        }
        assert_eq!(wins, 1);

        let (expired, _) = create(&db, Duration::minutes(1), "expired", None)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE invitations SET expires_at = now() - interval '1 second' WHERE hash = $1",
        )
        .bind(expired.hash().as_str())
        .execute(&db)
        .await
        .unwrap();
        let device = Pseudonym::try_from(format!("pseudonym:{}", "cd".repeat(32))).unwrap();
        let mut conn = db.acquire().await.unwrap();
        assert!(
            consume(&mut conn, &expired.hash(), &device)
                .await
                .unwrap()
                .is_none()
        );
        let unknown = InvitationCode::from_bytes([9; 32]).hash();
        assert!(
            consume(&mut conn, &unknown, &device)
                .await
                .unwrap()
                .is_none()
        );
    }
}
