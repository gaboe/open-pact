//! The chart must refuse to render without the secrets a deployment has to choose itself, and
//! every optional part of it must render only when it is switched on. Needs helm.

use crate::repo;
use anyhow::{Result, bail};
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(clap::Args)]
pub struct Args {}

/// grep over a text: whether it matched, and what it printed.
pub(crate) fn grep_out(text: &str, args: &[&str]) -> (bool, String) {
    let mut child = Command::new("grep")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start grep");
    let mut stdin = child.stdin.take().expect("stdin");
    let out = std::thread::scope(|scope| {
        let text = text.to_string();
        scope.spawn(move || {
            let _ = stdin.write_all(text.as_bytes());
        });
        child.wait_with_output().expect("wait for grep")
    });
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

fn has(text: &str, args: &[&str]) -> bool {
    let mut all = vec!["-q"];
    all.extend(args);
    grep_out(text, &all).0
}

fn lines_of(text: &str, args: &[&str]) -> String {
    grep_out(text, args).1
}

fn squash(text: &str) -> String {
    text.replace([' ', '\n'], "")
}

fn fail<T>(message: impl std::fmt::Display) -> Result<T> {
    println!("FAIL: {message}");
    bail!("{message}")
}

fn need(ok: bool, message: impl std::fmt::Display) -> Result<()> {
    if ok { Ok(()) } else { fail(message) }
}

/// Like awk with RS="\n---\n" and a pattern: the records that contain all the needles, each
/// printed with a newline.
fn documents(text: &str, needles: &[&str]) -> String {
    text.split("\n---\n")
        .filter(|record| needles.iter().all(|n| record.contains(n)))
        .map(|record| format!("{record}\n"))
        .collect()
}

fn document(kind: &str, text: &str) -> String {
    documents(text, &[&format!("\nkind: {kind}\n")])
}

fn env_value(name: &str, text: &str) -> String {
    let after = lines_of(text, &["-A1", &format!("name: {name}$")]);
    let last = after.lines().last().unwrap_or("");
    last.trim_start_matches(' ')
        .strip_prefix("value: ")
        .unwrap_or(last)
        .to_string()
}

struct Chart(String);

impl Chart {
    /// Renders the chart; Err holds stdout and stderr of a failed render.
    fn try_render(&self, args: &[&str]) -> Result<Result<String, String>> {
        let out = Command::new("helm")
            .args(["template", "t", &self.0])
            .args(args)
            .output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok(if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(text)
        })
    }

    fn render(&self, args: &[&str]) -> Result<String> {
        let out = Command::new("helm")
            .args(["template", "t", &self.0])
            .args(args)
            .stderr(Stdio::inherit())
            .output()?;
        if !out.status.success() {
            bail!("helm template {} failed", args.join(" "));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn refuses(&self, why: &str, args: &[&str]) -> Result<()> {
        match self.try_render(args)? {
            Ok(_) => fail(format!("rendered without {why}")),
            Err(text) => {
                need(has(&text, &[why]), format!("unexpected error: {text}"))?;
                println!("refuses without {why}");
                Ok(())
            }
        }
    }
}

fn join<'a>(parts: &[&[&'a str]]) -> Vec<&'a str> {
    parts.concat()
}

pub fn run(_args: Args) -> Result<()> {
    let chart = match std::env::var("CHART") {
        Ok(chart) if !chart.is_empty() => chart,
        _ => repo::root()?
            .join("deploy/helm/open-pact")
            .to_string_lossy()
            .into_owned(),
    };
    let c = Chart(chart.clone());
    let kek: &[&str] = &["--set", "gateway.kekSecret.name=pact-gateway-kek"];
    let pw: &[&str] = &["--set", "postgres.password=example-only"];
    let log_key: &[&str] = &[
        "--set",
        "witness.logKeys[0]=pact.example.com/log+00000000+AA",
    ];

    c.refuses("gateway.kekSecret.name", pw)?;
    c.refuses("postgres.password or postgres.existingSecret", kek)?;

    let out = c.render(&join(&[kek, pw]))?;
    must(
        has(&out, &["name: pact-gateway-kek"]),
        "the KEK secret is not rendered",
    )?;
    need(
        !has(&out, &["change-me"]),
        "rendered a placeholder password",
    )?;
    c.render(&join(&[
        kek,
        &["--set", "postgres.existingSecret=pact-postgres"],
    ]))?;
    c.render(&join(&[
        kek,
        &[
            "--set",
            "database.externalUrl=postgres://db.example.com/pact",
        ],
    ]))?;
    let base = join(&[kek, pw, &["--set", "witness.enabled=true"]]);
    c.refuses("witness.keySecret.name", &join(&[&base, log_key]))?;
    c.refuses(
        "witness.logKeys",
        &join(&[&base, &["--set", "witness.keySecret.name=pact-witness-key"]]),
    )?;
    must(
        has(
            &c.render(&join(&[
                &base,
                &["--set", "witness.keySecret.name=pact-witness-key"],
                log_key,
            ]))?,
            &["name: WITNESS_LOG_KEYS"],
        ),
        "the witness log keys are not rendered",
    )?;

    let scratch = crate::smoke::Scratch::new()?;
    let a_file = scratch.path("a.toml");
    let b_file = scratch.path("b.toml");
    fs::write(&a_file, "name = \"Example Co\"\n")?;
    fs::write(&b_file, "name = \"Example Co 2\"\n")?;
    let manifest_arg = |file: &std::path::Path| format!("manifest={}", file.display());

    let witness_only = c.render(&join(&[
        &[
            "--set",
            "gateway.enabled=false",
            "--set",
            "witness.enabled=true",
            "--set",
            "witness.keySecret.name=pact-witness-key",
        ],
        log_key,
        &[
            "--set-file",
            &manifest_arg(&a_file),
            "--set",
            "ingress.enabled=true",
        ],
    ]))?;
    let mut kinds: Vec<&str> = witness_only
        .lines()
        .filter(|l| l.starts_with("kind:"))
        .collect();
    kinds.sort();
    let kinds: String = kinds.iter().map(|k| format!("{k} ")).collect();
    need(
        kinds == "kind: Deployment kind: PersistentVolumeClaim kind: Service ",
        format!("witness-only release renders {kinds}"),
    )?;
    need(
        !has(
            &witness_only,
            &["-E", "open-pact-gateway|postgres|kek|t-manifest"],
        ),
        "witness-only release references the gateway",
    )?;
    println!(
        "a witness-only release needs no gateway or database secret and renders only the witness"
    );

    let plain = c.render(&join(&[kek, pw]))?;
    need(
        !has(
            &plain,
            &["-E", "MANIFEST_PATH|kind: ConfigMap|checksum/manifest"],
        ),
        "rendered a custom manifest without one",
    )?;
    let with_a = c.render(&join(&[kek, pw, &["--set-file", &manifest_arg(&a_file)]]))?;
    let with_b = c.render(&join(&[kek, pw, &["--set-file", &manifest_arg(&b_file)]]))?;
    for pattern in [
        "kind: ConfigMap",
        "name = \"Example Co\"",
        "value: /etc/open-pact/custom/manifest.toml",
        "mountPath: /etc/open-pact/custom",
    ] {
        must(has(&with_a, &[pattern]), pattern)?;
    }
    must(
        lines_of(&with_a, &["checksum/manifest"]) != lines_of(&with_b, &["checksum/manifest"]),
        "the manifest checksum does not change with the text",
    )?;
    println!(
        "a custom manifest renders a ConfigMap, the mount, MANIFEST_PATH, and a checksum that changes with the text; without one, none of them"
    );

    // PostgreSQL reads the raw Secret, so the gateway must get it raw too: as PGPASSWORD, never
    // inside the URL, where @ : / ? # % change how the URL parses.
    let password = "fict@:/?#%pw";
    let database_env = |out: &str, secret: &str| -> Result<()> {
        need(
            has(
                out,
                &[
                    "-x",
                    "              value: postgres://pact@t-postgres:5432/pact",
                ],
            ),
            format!(
                "DATABASE_URL must name no password: {}",
                lines_of(out, &["-A1", "name: DATABASE_URL"]).trim_end()
            ),
        )?;
        need(
            !has(out, &["DB_PASSWORD"]),
            "the password still reaches the URL",
        )?;
        for container in ["PGPASSWORD", "POSTGRES_PASSWORD"] {
            let block = squash(&lines_of(out, &["-A4", &format!("name: {container}$")]));
            need(
                has(
                    &block,
                    &[&format!("valueFrom:secretKeyRef:name:{secret}key:password")],
                ),
                format!("{container} must come from Secret {secret}"),
            )?;
        }
        Ok(())
    };
    let created = c.render(&join(&[
        kek,
        &["--set-string", &format!("postgres.password={password}")],
    ]))?;
    need(
        has(&created, &["-F", &format!("  password: \"{password}\"")]),
        "the Secret must hold the raw password",
    )?;
    database_env(&created, "t-postgres")?;
    database_env(
        &c.render(&join(&[
            kek,
            &["--set", "postgres.existingSecret=pact-postgres"],
        ]))?,
        "pact-postgres",
    )?;
    // An unset database.maxConnections (a release upgraded with --reuse-values) renders no env entry, so the binary default applies.
    let unset_max = c.render(&join(&[
        kek,
        pw,
        &["--set", "database.maxConnections=null"],
    ]))?;
    need(
        !has(&unset_max, &["name: DATABASE_MAX_CONNECTIONS"]),
        "rendered DATABASE_MAX_CONNECTIONS without a value",
    )?;
    println!("omits DATABASE_MAX_CONNECTIONS when database.maxConnections is unset");
    let set_max = c.render(&join(&[kek, pw, &["--set", "database.maxConnections=25"]]))?;
    need(
        has(
            &lines_of(&set_max, &["-A1", "name: DATABASE_MAX_CONNECTIONS"]),
            &["value: \"25\""],
        ),
        "database.maxConnections=25 did not render as \"25\"",
    )?;
    println!("renders DATABASE_MAX_CONNECTIONS as \"25\" when database.maxConnections is 25");
    println!(
        "the gateway reads a database password with @:/?#% as PGPASSWORD from the Secret postgres uses"
    );

    // Metrics are off by default. On, they need a token and a certificate, get their own port and
    // Service, and never reach the Ingress.
    need(
        !has(&plain, &["-E", "METRICS_|9090|-metrics|metrics-rotation"]),
        "metrics rendered while off",
    )?;
    need(
        has(&plain, &["-A1", "name: SLOW_REQUEST_MS"]),
        "the slow request log has no value",
    )?;
    let metrics_on = join(&[kek, pw, &["--set", "metrics.enabled=true"]]);
    c.refuses(
        "metrics.tokenSecret.name",
        &join(&[
            &metrics_on,
            &["--set", "metrics.tlsSecret.name=pact-metrics-tls"],
        ]),
    )?;
    c.refuses(
        "metrics.tlsSecret.name",
        &join(&[
            &metrics_on,
            &["--set", "metrics.tokenSecret.name=pact-metrics-token"],
        ]),
    )?;
    let metrics_args = join(&[
        &metrics_on,
        &[
            "--set",
            "metrics.tokenSecret.name=pact-metrics-token",
            "--set",
            "metrics.tlsSecret.name=pact-metrics-tls",
            "--set",
            "ingress.enabled=true",
        ],
    ]);
    let with_metrics = c.render(&metrics_args)?;
    let metrics_service = lines_of(
        &document("Service", &with_metrics),
        &["-A12", "name: t-metrics"],
    );
    need(
        has(&metrics_service, &["port: 9090"])
            && has(&metrics_service, &["targetPort: metrics"])
            && has(&metrics_service, &["type: ClusterIP"]),
        format!(
            "no separate ClusterIP Service for the metrics port: {}",
            metrics_service.trim_end()
        ),
    )?;
    let public_service = documents(
        &with_metrics,
        &["\nkind: Service\n", "\n  name: t-gateway\n"],
    );
    need(
        has(&public_service, &["port: 80$"]),
        format!("found no public Service: {}", public_service.trim_end()),
    )?;
    need(
        !has(&public_service, &["-E", "9090|metrics"]),
        "the public Service exposes the metrics port",
    )?;
    let ingress = document("Ingress", &with_metrics);
    need(
        has(
            &squash(&ingress),
            &["backend:service:name:t-gatewayport:name:http"],
        ),
        format!("no Ingress to the public Service: {}", ingress.trim_end()),
    )?;
    need(
        !has(&ingress, &["-i", "-E", "metrics|9090"]),
        "the Ingress reaches the metrics port",
    )?;
    must(
        has(&with_metrics, &["containerPort: 9090"]),
        "no containerPort 9090",
    )?;
    let quoted = c.render(&join(&[
        &metrics_on,
        &[
            "--set-string",
            "metrics.tokenSecret.name=true",
            "--set-string",
            "metrics.tokenSecret.key=false",
            "--set-string",
            "metrics.tlsSecret.name=null",
        ],
    ]))?;
    need(
        has(&quoted, &["name: \"true\""])
            && has(&quoted, &["key: \"false\""])
            && has(&quoted, &["secretName: \"null\""]),
        "a Secret name or key renders as a YAML scalar of another type",
    )?;
    let long_release = "a".repeat(53);
    let long_render = Command::new("helm")
        .args(["template", &long_release, &chart])
        .args(&metrics_args)
        .stderr(Stdio::inherit())
        .output()?;
    need(
        has(
            &String::from_utf8_lossy(&long_render.stdout),
            &[&format!("name: {long_release}-metrics$")],
        ),
        "a 53-character release gets no metrics Service name of 61 characters",
    )?;
    need(
        has(&with_metrics, &["open-pact.io/metrics-rotation: \"1\""]),
        "no rotation annotation on the pod",
    )?;
    must(
        has(&with_metrics, &["-A1", "name: METRICS_ADDR"]),
        "no METRICS_ADDR",
    )?;
    need(
        has(
            &squash(&lines_of(&with_metrics, &["-A5", "name: METRICS_TOKEN"])),
            &["secretKeyRef:name:\"pact-metrics-token\"key:\"token\""],
        ),
        "METRICS_TOKEN must come from the token Secret",
    )?;
    must(
        has(
            &lines_of(&with_metrics, &["-A3", "name: metrics-tls"]),
            &["secretName: \"pact-metrics-tls\""],
        ),
        "no metrics-tls volume",
    )?;
    need(
        has(
            &lines_of(
                &with_metrics,
                &["-B1", "-A2", "mountPath: /etc/open-pact/metrics-tls"],
            ),
            &["readOnly: true"],
        ),
        "the TLS Secret is not mounted read-only",
    )?;
    // The listener reads exactly the two mounted files, and the volume projects exactly those two keys.
    need(
        env_value("METRICS_TLS_CERT", &with_metrics) == "/etc/open-pact/metrics-tls/tls.crt"
            && env_value("METRICS_TLS_KEY", &with_metrics) == "/etc/open-pact/metrics-tls/tls.key",
        "the listener does not read the mounted TLS files",
    )?;
    let deployment = document("Deployment", &with_metrics);
    let volumes: String = deployment
        .split_inclusive('\n')
        .skip_while(|l| *l != "      volumes:\n")
        .collect();
    need(
        squash(&volumes)
            == "volumes:-name:metrics-tlssecret:secretName:\"pact-metrics-tls\"items:-key:tls.crtpath:tls.crt-key:tls.keypath:tls.key",
        format!(
            "the TLS volume does not project exactly tls.crt and tls.key: {}",
            volumes.trim_end()
        ),
    )?;
    need(
        !has(&with_metrics, &["kind: NetworkPolicy"]),
        "a NetworkPolicy without sources",
    )?;
    let with_policy = c.render(&join(&[
        &metrics_args,
        &[
            "--set",
            "metrics.networkPolicy.from[0].podSelector.matchLabels.app=prometheus",
        ],
    ]))?;
    let policy = documents(&with_policy, &["kind: NetworkPolicy"]);
    need(
        lines_of(&policy, &["-c", "port: "]).trim() == "2" && has(&policy, &["app: prometheus"]),
        format!("unexpected NetworkPolicy: {}", policy.trim_end()),
    )?;
    let ports: String = policy
        .lines()
        .filter_map(|l| l.trim_start_matches(' ').strip_prefix("- port: "))
        .map(|p| format!("{p} "))
        .collect();
    need(
        ports == "8080 9090 " && has(&squash(&policy), &["from:.*ports:-port:9090"]),
        format!(
            "the metrics rule does not allow exactly port 9090 from the sources: {}",
            policy.trim_end()
        ),
    )?;
    // The public rule has no "from": every source reaches 8080. Only the metrics rule is limited.
    let first_context = lines_of(&policy, &["-B1", "-A3", "port: 8080"]);
    need(
        lines_of(&policy, &["-c", "from:"]).trim() == "1"
            && first_context
                .lines()
                .next()
                .is_some_and(|l| has(l, &["ports:"])),
        format!("the public port is limited: {}", policy.trim_end()),
    )?;
    println!(
        "metrics are off by default; on, they need a token and a TLS Secret, get their own Service, and stay out of the Ingress; a NetworkPolicy limits only the metrics port"
    );
    println!("the witness needs its own key secret and the log keys it witnesses");
    println!(
        "renders with the KEK secret and a chosen database password, existing secret or external database"
    );

    let fresh = c.render(&join(&[kek, pw]))?;
    need(
        has(&fresh, &["storage: 20Gi"]),
        "a fresh install does not get a 20Gi Postgres volume",
    )?;
    need(
        has(
            &squash(&fresh),
            &["limits:memory:512Mirequests:cpu:100mmemory:256Mi"],
        ),
        "Postgres resources are not the default",
    )?;
    println!("a fresh install gets a 20Gi Postgres volume and the default Postgres resources");
    need(
        has(
            &lines_of(&plain, &["-A1", "name: NONCE_MAX_PER_WINDOW"]),
            &["\"3000\""],
        ),
        "NONCE_MAX_PER_WINDOW is not 3000",
    )?;
    println!("a fresh render sets NONCE_MAX_PER_WINDOW to 3000");

    // The Entra sign-in is off by default. On, it needs the tenant, the client and a Secret with the secret.
    need(
        !has(&plain, &["ENTRA_"]),
        "Entra settings rendered while off",
    )?;
    let entra = join(&[
        kek,
        pw,
        &[
            "--set",
            "entra.enabled=true",
            "--set",
            "entra.tenantId=00000000-0000-4000-8000-000000000001",
            "--set",
            "entra.clientId=00000000-0000-4000-8000-000000000002",
        ],
    ]);
    let secret: &[&str] = &["--set", "entra.clientSecret.name=pact-entra"];
    c.refuses("entra.clientSecret.name", &entra)?;
    c.refuses(
        "entra.tenantId",
        &join(&[
            kek,
            pw,
            &["--set", "entra.enabled=true", "--set", "entra.clientId=x"],
            secret,
        ]),
    )?;
    c.refuses(
        "entra.clientSecret.key",
        &join(&[&entra, secret, &["--set", "entra.clientSecret.key="]]),
    )?;
    let with_entra = c.render(&join(&[
        &entra,
        secret,
        &["--set", "entra.autoApprove=true"],
    ]))?;
    need(
        has(
            &squash(&lines_of(
                &with_entra,
                &["-A4", "name: ENTRA_CLIENT_SECRET"],
            )),
            &["valueFrom:secretKeyRef:name:\"pact-entra\"key:\"client-secret\""],
        ),
        "ENTRA_CLIENT_SECRET must come from the Secret",
    )?;
    need(
        has(
            &lines_of(&with_entra, &["-A1", "name: ENTRA_AUTO_APPROVE"]),
            &["value: \"true\""],
        ),
        "ENTRA_AUTO_APPROVE is not true",
    )?;
    need(
        has(
            &lines_of(&with_entra, &["-A1", "name: ENTRA_JOIN_MAX_PER_WINDOW"]),
            &["value: \"1000\""],
        ) && has(
            &lines_of(&with_entra, &["-A1", "name: ENTRA_JOIN_WINDOW_SECS"]),
            &["value: \"60\""],
        ),
        "ENTRA_JOIN_MAX_PER_WINDOW and ENTRA_JOIN_WINDOW_SECS are not 1000 and 60",
    )?;
    let tuned = c.render(&join(&[
        &entra,
        secret,
        &[
            "--set",
            "entra.join.maxPerWindow=2500",
            "--set",
            "entra.join.windowSecs=30",
        ],
    ]))?;
    need(
        has(
            &lines_of(&tuned, &["-A1", "name: ENTRA_JOIN_MAX_PER_WINDOW"]),
            &["value: \"2500\""],
        ) && has(
            &lines_of(&tuned, &["-A1", "name: ENTRA_JOIN_WINDOW_SECS"]),
            &["value: \"30\""],
        ),
        "the Entra join limit values do not reach the pod",
    )?;
    // The download link is optional. It reaches the pod only when entra.downloadUrl is set.
    need(
        !has(
            &c.render(&join(&[&entra, secret]))?,
            &["GATEWAY_DOWNLOAD_URL"],
        ),
        "rendered GATEWAY_DOWNLOAD_URL without entra.downloadUrl",
    )?;
    let with_url = c.render(&join(&[
        &entra,
        secret,
        &[
            "--set-string",
            "entra.downloadUrl=https://example.com/releases",
        ],
    ]))?;
    need(
        has(
            &lines_of(&with_url, &["-A1", "name: GATEWAY_DOWNLOAD_URL"]),
            &["value: \"https://example.com/releases\""],
        ),
        "entra.downloadUrl does not reach the pod",
    )?;
    println!("renders GATEWAY_DOWNLOAD_URL only when entra.downloadUrl is set");
    println!(
        "the Entra sign-in is off by default; on, it needs the tenant, the client and a Secret, and the client secret never appears as a value"
    );
    Ok(())
}

fn must(ok: bool, what: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        bail!("check failed: {what}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_select_the_records_of_one_kind() {
        let text = "---\n# Source: a\nkind: A\nname: a\n\n---\n# Source: b\nkind: B\nname: b\n";
        assert_eq!(document("B", text), "# Source: b\nkind: B\nname: b\n\n");
        assert_eq!(
            document("A", text),
            "---\n# Source: a\nkind: A\nname: a\n\n"
        );
        assert_eq!(documents(text, &["kind: B"]), document("B", text));
    }

    #[test]
    fn env_value_reads_the_line_after_the_name() {
        let text = "- name: METRICS_ADDR\n  value: 0.0.0.0:9090\n- name: X\n";
        assert_eq!(env_value("METRICS_ADDR", text), "0.0.0.0:9090");
    }

    #[test]
    fn squash_drops_spaces_and_newlines() {
        assert_eq!(squash("a b\n c"), "abc");
    }
}
