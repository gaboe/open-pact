//! Adds the image digests to the notes of the release that client-release.yml created for a tag.
//! It never creates a release and never changes its draft or prerelease state.
//!
//! Needs GH_TOKEN, GH_REPO, TAG, GATEWAY_IMAGE, WITNESS_IMAGE, GATEWAY_DIGEST and WITNESS_DIGEST.
//! The wait makes WAIT_ATTEMPTS lookups (default 180). Each lookup takes up to WAIT_SECONDS
//! (default 20, 0 means no limit), and a WAIT_SECONDS pause follows each one.

use anyhow::{Context, Result, bail};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(clap::Args)]
pub struct Args {}

fn fail(message: &str) -> ! {
    eprintln!("::error::{message}");
    std::process::exit(1);
}

fn required(name: &str) -> Result<String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        _ => bail!("{name} is required"),
    }
}

fn number<T: std::str::FromStr>(name: &str, default: T) -> Result<T> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => value
            .parse()
            .map_err(|_| anyhow::anyhow!("{name} is not a number: {value}")),
        _ => Ok(default),
    }
}

/// Runs `gh` and returns its stdout without trailing newlines, or None when it fails or runs
/// longer than `limit`. Its stderr goes to this process unless `quiet`.
fn gh(args: &[&str], limit: Option<Duration>, quiet: bool) -> Option<String> {
    let mut child = Command::new("gh")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(if quiet {
            Stdio::null()
        } else {
            Stdio::inherit()
        })
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        bytes
    });
    let deadline = limit.map(|limit| Instant::now() + limit);
    let status = loop {
        if let Some(status) = child.try_wait().ok()? {
            break status;
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let bytes = reader.join().ok()?;
    status.success().then(|| {
        String::from_utf8_lossy(&bytes)
            .trim_end_matches('\n')
            .to_string()
    })
}

pub fn run(_args: Args) -> Result<()> {
    let tag = required("TAG")?;
    let gateway_image = required("GATEWAY_IMAGE")?;
    let witness_image = required("WITNESS_IMAGE")?;
    let gateway_digest = required("GATEWAY_DIGEST")?;
    let witness_digest = required("WITNESS_DIGEST")?;
    let attempts: u32 = number("WAIT_ATTEMPTS", 180)?;
    let pause: u64 = number("WAIT_SECONDS", 20)?;
    let limit = (pause > 0).then(|| Duration::from_secs(pause));

    // A draft reads as untagged-<hash> until client-release.yml publishes it, so the release
    // counts as found only when it is published under the tag. The jq filter reads TAG from the
    // environment.
    let mut found = false;
    for attempt in 1..=attempts {
        let published = gh(
            &[
                "release",
                "view",
                &tag,
                "--json",
                "isDraft,tagName",
                "--jq",
                "select(.isDraft == false and .tagName == env.TAG)",
            ],
            limit,
            true,
        );
        if published.is_some_and(|text| !text.is_empty()) {
            found = true;
            break;
        }
        if attempt < attempts {
            println!(
                "No published release for {tag} yet (attempt {attempt} of {attempts}). Waiting {pause} s."
            );
            std::thread::sleep(Duration::from_secs(pause));
        }
    }
    if !found {
        fail(&format!(
            "No published release for {tag} appeared after {attempts} attempts. client-release.yml publishes it; check that run."
        ));
    }

    // Edit by release id. The tag lookup must not reach a draft, and only the body is sent.
    let repo = std::env::var("GH_REPO").context("GH_REPO is not set")?;
    let id = gh(
        &[
            "api",
            &format!("repos/{repo}/releases/tags/{tag}"),
            "--jq",
            ".id",
        ],
        None,
        false,
    )
    .unwrap_or_else(|| {
        fail(&format!(
            "Could not read the id of the published release {tag}."
        ))
    });
    let release_path = format!("repos/{repo}/releases/{id}");

    // Read the release by id once. The tag and the draft state can move after the lookup, so they
    // are checked before the body is used or sent.
    let read = gh(
        &[
            "api",
            &release_path,
            "--jq",
            r#""\(.tag_name) \(.draft)\n\(.body // "")""#,
        ],
        None,
        false,
    )
    .unwrap_or_else(|| fail(&format!("Could not read release {id}.")));
    let (state, body) = read.split_once('\n').unwrap_or((&read, ""));
    if state != format!("{tag} false") {
        fail(&format!(
            "Release {id} reads '{state}' before the notes edit, not '{tag} false'. Check its tag in GitHub."
        ));
    }

    let gateway_ref = format!("{gateway_image}@{gateway_digest}");
    let witness_ref = format!("{witness_image}@{witness_digest}");
    if body.contains(&gateway_ref) && body.contains(&witness_ref) {
        println!("The notes of {tag} already name both image digests.");
        return Ok(());
    }

    let mut note = format!(
        "Image digests (each rebuilt independently, identical):\n- gateway: `{gateway_ref}`\n- witness: `{witness_ref}`\nVerify with `scripts/verify-release.sh {tag} {gateway_ref}` and `scripts/verify-release.sh --target witness {tag} {witness_ref}`."
    );
    if !body.is_empty() {
        note = format!("{body}\n\n{note}");
    }
    let field = format!("body={note}");
    if gh(
        &["api", "-X", "PATCH", &release_path, "-f", &field],
        None,
        false,
    )
    .is_none()
    {
        bail!("could not edit the notes of release {id}");
    }

    // The edit must leave the release on its tag and published.
    let after = gh(
        &["api", &release_path, "--jq", r#""\(.tag_name) \(.draft)""#],
        None,
        false,
    )
    .context("read the release after the notes edit")?;
    if after != format!("{tag} false") {
        fail(&format!(
            "Release {id} reads '{after}' after the notes edit, not '{tag} false'. Check its tag in GitHub."
        ));
    }
    Ok(())
}
