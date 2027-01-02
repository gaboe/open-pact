# open-pact

Verifiable security checks on personally owned devices, without blanket monitoring. The owner signs the company's manifest once. Each time the device connects, the client sends one small signed claim to the company gateway, and a compliant device gets a short-lived VPN client certificate. Read [PAPER.md](PAPER.md) for the design.

Status: proof of concept, not for production. On macOS, `join` tries a Secure Enclave device key. On Windows, a new join needs an elevated administrator process and tries a TPM device key. These keys report trust level L1. A non-elevated Windows join stops before it sends anything, unless it has `--software-key` or the home already holds a key. If the Windows provider is unavailable, if macOS hardware key creation fails, on Linux, or with `join --software-key`, the device key is a software key with trust level L0. The gateway has no attestation, so it counts every claim as L0 whatever the client reports. The gateway enforces [examples/manifest.toml](examples/manifest.toml), or the file in `MANIFEST_PATH`.

## Layout

- `crates/open-pact-core` manifest, signatures, narrowing, claims (RFC 8785 + JWS), evaluation, the Merkle transparency log and signed checkpoints
- `crates/open-pact-client` CLI: `join <invitation>`, `check`, `status [--online] [--json]`, `accept`, `manifest show`, `schedule on|off|status`, `log head`, `log prove`, `log show`, `uninstall [--dry-run] [--yes] [--json]`
- `crates/open-pact-gateway` HTTP gateway, small CA and transparency log, backed by PostgreSQL; admin commands `invite` and `devices`
- `deploy/helm/open-pact` Helm chart (values use placeholders)

## Guides

See the [deployment and client guides](docs/README.md). The [privacy policy](docs/privacy.md) lists the data that the client sends and the gateway stores.

## Run

```sh
docker compose up -d --build
cargo xtask smoke http://localhost:8080
cargo xtask demo http://localhost:8080      # PAUSE=1 waits for Enter between steps
open http://localhost:8080
docker compose down -v
```

`GATEWAY_PORT=8091 docker compose up -d` publishes the gateway on another host port. The scripts take only the gateway URL; they run the admin commands with `docker compose exec`, or with the command in `OPEN_PACT_ADMIN`, for example `kubectl exec -i deploy/pact-gateway -- open-pact-gateway`.

Run the client by hand:

```sh
docker compose exec -T gateway open-pact-gateway invite --note "first laptop"   # prints opi1:...
cargo run -p open-pact-client -- join 'opi1:...'
docker compose exec -T gateway open-pact-gateway devices approve <device code from join>
cargo run -p open-pact-client -- check
cargo run -p open-pact-client -- log head
```

The client refuses a plain `http://` gateway unless it is `localhost` or a loopback address. `--insecure-dev` allows it for development.

The client keeps its files in `~/.config/open-pact/`, or in the directory given with `--home`:

| File | Content |
| --- | --- |
| `owner-dev.pem` | owner key; signs the manifest hash |
| `device-tpm.key` | Windows TPM device key name; private key stays in the machine key store with access for the joining user and SYSTEM |
| `device-se.key` | device key on a Mac: a Secure Enclave key wrapped for this Mac only; signs the enrolment statement and claims, its public key's hash is the pseudonym |
| `device-dev.pem` | device key as a software file, instead of `device-se.key` |
| `vpn-key.pem` | VPN certificate key; only its certificate request leaves the device |
| `manifest.toml`, `enrolment.json` | the signed manifest, gateway URL and the salt that opens the enrolment commitment |
| `vpn-cert.pem`, `ca.pem` | the last VPN client certificate and the gateway CA; Unix links into `vpn/current/`, Windows flat copies |
| `vpn/current` | Unix directory link to `vpn/<generation>/`; Windows text file containing the selected generation name |
| `company-key.txt`, `log-key.txt` | the company key fingerprint and the log key, pinned from the invitation at `join` |
| `log-checkpoint.txt` | the last verified, gateway-signed log checkpoint |
| `claims.jsonl` | claim requests and full responses that the client recorded, byte for byte |
| `xprotect-update.json` | Apple's last clear answer about pending XProtect updates; the macOS job reuses it for up to 6 hours |
| `device.json` | your automatic sending choices and join progress |
| `report-state.json` | scheduled job state and last check results, even when the job sent no claim |
| `schedule-applied.json` | settings applied to the scheduled job |
| `web-protection.json` | a browser protection result that the macOS job can reuse |
| `schedule.log` | scheduled job notices and output; the job keeps one old copy, `schedule.log.1`, when the log reaches 256 KiB |
| `claim.lock` | lock that keeps `check`, `accept`, and the gateway part of the scheduled job from running at the same time |
| `legacy-notice.json` | which surfaces already showed the notice about an ignored `open-pact.toml` |

On Unix, `vpn/current/` is a directory link. The two top-level links can straddle a replacement between two reads.

On Windows, `vpn/current` is a text pointer, not a directory. A pair reader reads its generation name, reads both files from `vpn/<generation>/`, then reads `vpn/current` again. If the name changed or a file is missing, the reader discards both files and retries. The client keeps the current and previous generations. A home-wide OS file lock serializes Windows installation and recovery.

Windows replaces the flat copies sequentially, so they can briefly differ. The selected pair stays complete because readers use `vpn/current` and `vpn/<generation>/`. If a program holds a flat copy open, replacement can fail. The client keeps the new generation selected, marks the flat copies stale, and reports the locked file. Close the program that holds it and run `check` again. Every later start retries the flat-copy refresh. Startup recovery tries the VPN lock without waiting. If another process holds it, recovery warns and continues. `schedule` and `log` never wait for the VPN lock. `install` and `check` take the lock. New Windows files and directories inherit the home ACL. The client does not preserve an explicit ACL from a replaced file.

No scheduled job runs until the signed manifest defines `[schedule]` and you approve the list that `join` prints (automatic sending is part of it, on by default) or run `open-pact-client schedule on`. To remove open-pact from a computer, run `open-pact-client uninstall`. It prints one list of everything it removes (the job, the device key, the client files), asks once, and does it. Add `--dry-run` to read the list only. See [Remove open-pact](docs/client.md#remove-open-pact). The company is not told: ask IT to revoke the device.

## Install the client

Install the client with your platform's package manager:

```sh
brew install gaboe/tap/open-pact
```

On Windows, add the Scoop bucket and install the client:

```powershell
scoop bucket add gaboe https://github.com/gaboe/scoop-bucket
scoop install gaboe/open-pact
```

For Debian or Ubuntu, download the `.deb` from the [client releases](https://github.com/gaboe/open-pact/releases) and install it:

```sh
sudo apt install ./open-pact-client_0.8.5_amd64.deb
```

For Fedora, download the `.rpm` from the [client releases](https://github.com/gaboe/open-pact/releases) and install it:

```sh
sudo dnf install ./open-pact-client-0.8.5-1.x86_64.rpm
```

Homebrew and Scoop check release SHA-256 hashes. The Linux commands install local files. Verify those packages with the release verification steps below before installation. These tools do not update the client automatically. Run `brew upgrade` or `scoop update open-pact` to update an installed client. For APT or DNF, download and install each new release when you choose to update.

## Install the desktop apps

The release also ships two desktop apps: `open-pact` for the employee whose device sends claims, and `open-pact-admin` for the person who writes the manifest and approves devices. Both apps come in one zip per platform. The client app runs the client itself and can install the command-line client for you.

On macOS (Apple Silicon Macs only), double-click the package of a release: `open-pact-desktop-<version>-macos.pkg` installs the client app and its command line tool, and `open-pact-desktop-admin-<version>-macos.pkg` installs the admin app. The packages of this repository are not signed, so macOS asks you to allow them in **System Settings**, **Privacy & Security**; a fork that sets the Apple values ships signed and notarized packages. See [Install the macOS packages](docs/client.md#install-the-macos-packages). Or run the installer of a release tag. It installs the latest release into `~/Applications`:

```sh
curl -fsSL https://raw.githubusercontent.com/gaboe/open-pact/v0.8.5/desktop/scripts/install-desktop.sh | sh
```

On Windows, install the MSI of the release (`open-pact-client-x86_64-pc-windows-msvc.msi`, one administrator prompt). It installs both the client app and the computer-wide client for the background task, and the app updates it with one prompt. Use Scoop, or the PowerShell installer when you do not use Scoop, on a computer where you cannot get administrator rights: both stay supported. The installer puts the apps in `%LOCALAPPDATA%\open-pact-desktop`:

```powershell
scoop bucket add gaboe https://github.com/gaboe/scoop-bucket
scoop install gaboe/open-pact-desktop
```

```powershell
irm https://raw.githubusercontent.com/gaboe/open-pact/v0.8.5/desktop/scripts/install-desktop.ps1 | iex
```

"Latest" skips prereleases. To install a prerelease or one fixed version, set `OPEN_PACT_DESKTOP_VERSION` first, for example `OPEN_PACT_DESKTOP_VERSION=0.8.5` on macOS or `$env:OPEN_PACT_DESKTOP_VERSION = '0.8.5'` on Windows. The Scoop manifest exists only for stable releases. Run the same command again to update.

Both installers check the zip or the macOS package against its line in `SHA256SUMS` before they replace anything. The macOS installer also checks each app's signature on the zip path. On the package path it checks the hash again in the shell that runs as root, and, when the installed app has a Developer ID signature, the team of the package signature. The apps of this repository are not notarized by Apple (a fork that sets the Apple values of [Sign and notarize the macOS packages](docs/client.md#sign-and-notarize-the-macos-packages) ships notarized ones), and the Windows files of this repository are not Authenticode-signed unless its owner sets up signing, so a browser download can be blocked: install with the commands above instead. On Windows, SmartScreen may warn the first time. For Smart App Control and App Control for Business, see [Run the Windows client under app control](docs/client.md#run-the-windows-client-under-app-control). To also check the Cosign signature of `SHA256SUMS`, run `scripts/verify-client-release.sh` first; it checks the desktop zips and both macOS packages too.

## Verify a release

Client releases include binaries for macOS on Apple Silicon, Linux, and Windows, plus `.deb` and `.rpm` packages. They also include `NOTICE`, `SHA256SUMS`, and Sigstore bundles for each binary, package, `NOTICE`, and `SHA256SUMS`. Verify a client release with `scripts/verify-client-release.sh v0.8.5`. The script downloads these files from the GitHub release, checks their hashes, and verifies their signatures against the tagged release workflow. It needs GitHub CLI, Cosign, and `sha256sum` or `shasum`. Set `GH_REPO` to check a release from a fork. See the [client release verification procedure](docs/client.md#verify-a-release) to save and install a verified binary or Linux package.

The gateway image is reproducible: a pinned toolchain and builder, a static musl binary, `FROM scratch`, and timestamps fixed to the commit time. CI builds each release twice on separate runners and fails when the digests differ. The witness image (`ghcr.io/<owner>/open-pact-witness`, the Dockerfile `witness` target) is built and checked the same way. To check a release yourself, run `scripts/verify-release.sh v0.0.1 ghcr.io/<owner>/open-pact-gateway@sha256:<digest>`, or add `--target witness` and the witness image reference. It rebuilds the tag from the public source, prints the digest, and exits nonzero on a mismatch. It needs Docker with buildx and takes several minutes. The image carries no system CA bundle. Optional SIEM TLS uses its explicitly mounted CA file. Do not use `sslmode=verify-full` for PostgreSQL without providing its CA.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE). Earlier releases were published under the Apache License, Version 2.0.

## Gateway API

| Request | Response |
| --- | --- |
| `GET /v1/manifest` | `{toml, company}`: the enforced manifest and the company's signature over its hash |
| `POST /v1/enroll {signed_manifest, device_key, invitation_code, owner_signature, device_signature}` | `{status: "enrolled", device, state, salt, log_index, manifest_log_index, log_checkpoint}`. See [Enrolment](#enrolment). `state` is `pending` until IT approves. |
| `POST /v1/nonce` | `{nonce}`, single use, valid 5 minutes; 429 after `NONCE_MAX_PER_WINDOW` (default 600) nonces in `NONCE_WINDOW_SECS` (default 60) from one address, IPv6 per /64; 503 while `NONCE_MAX_OUTSTANDING` (default 10000) unexpired nonces exist. Expired nonces are deleted every minute |
| `POST /v1/claim {jws, csr_pem?, manifest_toml?}` | `{status: "accepted", warnings, certificate_pem, ca_pem, log_checkpoint}`, or 403 `{status: "denied", reasons}`. `manifest_toml` is the manifest the device signed, sent while the gateway enforces another; the gateway accepts it only when its hash is the one the device signed |
| `POST /v1/device/status {pseudonym, nonce, device_key, signature}` | `{state}` of this device's enrolment in use, signed with the device key; 403 for any other device |
| `POST /v1/device/accept {pseudonym, device_key, nonce, previous, manifest, owner, owner_signature, device_signature}` | `{status: "accepted", state, manifest}`. Moves the device to the enforced manifest and keeps its state. The owner and device sign the statement. A repeat answers the same |
| `POST /v1/log/mine {pseudonym, nonce, signature}` | Approved device only; `{checkpoint, manifest, device}`, each entry with an inclusion proof |
| `GET /v1/log/key` | the log verifier key, `<origin>+<key id>+<base64 key>` |
| `GET /v1/log/checkpoint` | the signed checkpoint note, with stored witness cosignatures |
| `GET /v1/log/proof/consistency?from=&to=` | `{from, to, proof}` |
| `GET /v1/log` | 410: the v0.1.0 hash-chain endpoint is gone |
| `GET /` | public page: enforced manifest, company key, log checkpoint, witness key count, VPN CA; no device or claim data |

A claim is accepted only if the device is enrolled for the enforced manifest and approved, the `client` field is exactly `open-pact-client <major>.<minor>.<patch>`, optionally followed by `-alpha.<n>`, `-beta.<n>` or `-rc.<n>`, the nonce is unused, the claim time is within `claim_max_age` and not more than 5 minutes ahead, and the results meet the manifest. The client posts `{"jws": ..., "csr_pem": ...}`. The certificate request travels beside the JWS, and the signed claim carries only `csr_sha256`, the SHA-256 of the request's DER. The request must carry a P-256 public key and nothing else: canonical PEM with no text around it, an empty subject, and no attributes or extensions. If the request matches `csr_sha256`, the gateway issues a client certificate for its public key: CN = the pseudonym's 64 hex digits, extended key usage `clientAuth`, key usage `digitalSignature` and an authority key identifier, valid until the end that [VPN certificate lifetime](docs/gateway.md#vpn-certificate-lifetime) gives: the earliest of twice the VPN send interval, `claim_max_age`, 24 hours and the nearest grace deadline. The gateway stores the signed claim and the certificate's SHA-256, never the request. Each version component in `client` is a `u32` without leading zeros, so the field stays short.

**Grace.** The gateway stores, per device, manifest and control, the time it first saw a required control fail or report `unknown`. A passing value clears it; a missing result denies at once and keeps it. While the failure is younger than the control's `grace` (or `unknown_grace` for `unknown`), the claim is accepted with a warning such as `firewall = off, on required, access ends in 23h`. After that it is denied with `firewall = off, on required, grace 1d ended`. `grace = "0d"` denies the first failed claim. Changing between a failed value and `unknown` keeps the first time. Once a control showed a known failing value, an `unknown` of it keeps the control's own `grace`, counted from the first failure, until a passing value clears it; an `unknown` can neither lengthen that grace nor reopen access after it ended. Only a claim that passes the client, manifest, time, trust level and disclosure checks from an enrolled device changes the stored times.

**Minimum client version.** The optional top-level key `min_client = { version = "0.12.0", by = "2026-12-15" }` makes the gateway require `open-pact-client` 0.12.0 or newer. One fixed deadline `by` holds for every device (an RFC 3339 date and time, or a date, which stands for the end of that day in UTC); it is not counted from the first claim of an old client, so the gateway stores no failure for it. Until `by`, a claim from an older client is accepted with the warning `client_version = 0.10.2, 0.12.0 or newer required, access ends in 5d`, and the VPN certificate it gets never ends after `by`. From `by` on the claim is denied with `client_version = 0.10.2, 0.12.0 or newer required, by 2026-12-16T00:00:00Z ended`. Versions order as in semver, so a prerelease is older than its release: `0.12.0-rc.1` fails `version = "0.12.0"`. A test cluster that runs release candidates sets `version = "0.12.0-rc.1"`. The id `client_version` is reserved: no control can use it. The manifest without the key keeps today's behavior. Set `by` 7 days after the day you sign the manifest. The warning runs from the manifest change to `by`, so a device that reports late sees fewer days of it: `min_client = { version = "0.12.0", by = "2026-12-15" }` for a manifest signed on 2026-12-08. Use a version that already reads the key: 0.12.0 is the first release that has it. Released clients older than that cannot accept a manifest with `min_client` (`unknown field min_client`), but the gateway still evaluates their claims. The client does not remove the VPN certificate by itself for this rule: the lease ends at `by`.

## SIEM export

The gateway can send one JSON event for each committed claim evaluation from an enrolled device. This includes allow and deny verdicts for pending, approved, and revoked devices. It exports nothing for invalid signatures, invalid or used nonces, unenrolled devices, disclosure violations, or failed database commits. There is no collector-report endpoint. The counterparty needs no collector on the device.

Export is off by default. Configure one sink:

| Variable | Meaning |
| --- | --- |
| `GATEWAY_SIEM_SYSLOG_URL` | `tls://siem.example.com:6514`, with an explicit port. No credentials, path, query, or fragment. Plain TCP and UDP are refused. |
| `GATEWAY_SIEM_CA` | Path to PEM CA certificates for that receiver. Only these CAs are trusted. The receiver certificate must match the URL hostname or IP address. |
| `GATEWAY_SIEM_FILE` | Alternative sink. Append one JSON object per line to this path. Its parent directory must exist and be writable by the gateway. |
| `GATEWAY_SIEM_FILE_MODE` | Optional file mode for new event files. Use `0600` for owner access or `0640` to opt in to group read. The default is `0600`. |
| `GATEWAY_SIEM_RETENTION_DAYS` | Optional whole, nonnegative days. Startup warns when this exceeds the manifest's calendar `claim_retention`. |

An invalid sink configuration disables export and logs a warning. It does not prevent the gateway from serving claims. Configuring both sinks is invalid. The gateway is the only writer to a file sink. If a write fails after part of a line, the next attempt adds a newline before the retried event. The damaged prefix stays an invalid line.

New files use mode `0600`, including files created after rotation. Set `GATEWAY_SIEM_FILE_MODE=0640` only when a Wazuh reader needs group access. Add the gateway process to a group that can read the file. The mode accepts only `0600` or `0640`.

In Helm, set `siem.enabled=true`, `siem.syslogUrl`, `siem.caSecret.name`, and `siem.retentionDays`. The existing Secret's `siem.caSecret.key` defaults to `ca.pem`. The chart mounts it read-only. Restart the gateway after you change the CA Secret. The chart exposes `siem.fileMode`, but its built-in sink uses TLS, so this mode applies only when you configure a file sink.

Claim handling queues events without network or file writes. The delivery thread retries failures after 1, 2, 4, 8, 16, and 32 seconds, then every 60 seconds. Connect, socket read, and socket write timeouts are 5 seconds. DNS resolution runs only in the delivery thread.

The queue holds at most 1024 events, including the event being sent. Overflow drops the oldest event and increments `siem_dropped_total`. A separate reporter logs the drop count delta once per minute when it changes. It reports drops even if delivery is blocked. The optional metrics endpoint ([Observe the gateway](docs/gateway.md#observe-the-gateway)) does not expose the drop count.

An event already being sent can still arrive after the queue drops it. A retry cannot remove a newer event. The queue is in memory, so a restart or shutdown loses queued events. TLS write success does not prove manager ingestion. Retries can produce duplicates. This export does not guarantee audit delivery.

The SIEM keeps its own copy. Gateway retention does not delete that copy. The manifest's `claim_retention` must not be shorter than the retention of SIEM events, receiver files, indexes, archives, and backups. Declare the SIEM recipients in `claim_recipients` before the owner signs. `GATEWAY_SIEM_RETENTION_DAYS` checks a configuration statement. It cannot enforce the SIEM's retention.

### Event schema version 1

Each JSON event has exactly one top-level key, `open_pact`. Its fields are flat. Reasons and warnings are arrays of gateway-generated strings. All control results use `result_<control id>` so a control cannot replace event metadata. The value keeps its original JSON type, string or integer. Only declared control results that the claim actually supplied are included. Missing results remain absent, and so do their `status_` and `deadline_` fields. The status and deadline fields are additive, so the schema version stays `1`. No raw logs, public keys, nonce, JWS, certificate request, certificate, source address, or other device data are exported. The invitation note is IT's own text, not device data; IT should write in it only what the SIEM may hold.

| Field under `open_pact` | Type and meaning |
| --- | --- |
| `schema_version` | Integer, currently `1`. |
| `time` | RFC 3339 UTC time from the signed claim. |
| `device_pseudonym` | String, the enrolled device's pseudonym. |
| `device_note` | String, the note IT wrote on the invitation the device enrolled with, for example `Laptop, Example Person`. The field is absent when the invitation has no note, not null. |
| `manifest_hash` | String, the hash in the signed claim. |
| `client_version` | String, for example `open-pact-client 0.5.0`. |
| `os` | `macos`, `windows`, or `linux`. |
| `verified_trust_level` | `L0` until the gateway supports attestation. |
| `asserted_trust_level` | `L0`, `L1`, or `L2`, as asserted by the client. |
| `verdict` | `allow` or `deny`, including enrolment state and certificate-request checks. |
| `reasons` | Array, empty for allow. |
| `warnings` | Array, including failures still within grace on an allow verdict. |
| `access_until` | RFC 3339 UTC time, the end of the VPN certificate that the claim got, or `null` when it got none. |
| `access_ends` | RFC 3339 UTC time in whole seconds, the earliest end of grace among the controls whose status is `warn`, or `null` when none is. After this time the gateway denies the claim unless the control passes. It also counts a required control that the device has not yet accepted, which has no `status_` field in this event. It is not the end of the VPN certificate, which `access_until` gives. |
| `status_<control id>` | How the control stands, decided by the same evaluation as `verdict`. `pass`: the result meets the requirement. `warn`: the result fails the requirement and its grace has not ended. The claim can still be denied by another control or by a check of the claim itself. `fail`: the result fails the requirement and there is no grace or the grace has ended, so the claim is denied. `report`: the manifest has no requirement for this OS, so the result is only reported. `n/a`: the result is the value `n/a` and does not fail a requirement; `n/a` takes precedence over `report`. A result that fails a requirement is `warn` or `fail`, also when its value is `n/a` or `unknown`. The field exists for each control that has a `result_<control id>`. |
| `deadline_<control id>` | RFC 3339 UTC time in whole seconds, the end of grace of a control whose status is `warn`. It is `null` for every other status, and for a `warn` whose grace never ends. The field is always present next to `status_<control id>`. When a check of the claim itself denies it (for example a stale claim or a wrong manifest), a failure first seen in that claim has no stored start, so its deadline is `null`. |
| `status_client_version`, `deadline_client_version` | Present when the manifest sets `min_client`: `pass`, `warn` (with the fixed `by` as the deadline) or `fail`, as for a control. |
| `result_<control id>` | The result exactly as disclosed, with no derived values. For example `result_os_patch_age_days: 31`. |

TLS sends RFC 5424 messages with facility `local0`, severity `informational`, app name `open-pact`, and message ID `status`. The timestamp and hostname in the syslog header are NILVALUE. The JSON body contains the signed claim time. RFC 5425 octet counting prefixes the UTF-8 byte length of the complete syslog message and one space. File output contains only JSON and a newline, without a syslog header or length prefix.

### Device state events

When IT approves or revokes a device with `devices approve` or `devices revoke`, the gateway CLI sends one `device_state` event, so the SIEM sees the change at once instead of when the last claim ages out. The CLI runs as its own process, for example under `kubectl exec`. It reads the same `GATEWAY_SIEM_SYSLOG_URL`, `GATEWAY_SIEM_CA`, `GATEWAY_SIEM_FILE` and `GATEWAY_SIEM_FILE_MODE` variables as the server, so the pod or shell needs them too. With no sink configured it sends nothing.

The command sends the event only when the state really changes. A repeated `devices revoke` sends nothing. It sends the event after the database change is committed, waits at most 15 seconds, and does not retry or queue. When the event cannot be sent, the state change stands. The command prints `WARNING: ... the SIEM event was not sent` with the reason on stderr and exits 0. A second `devices revoke` does not resend it, because it changes nothing. Add the missing event at the SIEM by hand.

With `AUTO_APPROVE=true`, the server sends the `device_state` event `approved` itself when it approves an enrolment, through the same queued exporter as claim events.

The server also sends `inactive` and `active` events, through the same queued exporter. A background task checks once a minute. It sends one `inactive` event for each approved device that was heard (a claim; a device from before the upgrade also counts as heard by a signed acceptance, but only the migration reads that evidence, never the gateway afterwards) and sent no claim for longer than the inactive threshold, and one `active` event when that device sends its next stored claim decision, accepted or denied, because the device is then heard again. The gateway takes the time of a claim, and judges the silence, with the clock of its database, so the clocks of the gateway replicas do not matter. The threshold is `INACTIVE_AFTER`, else twice the `[schedule.always]` interval, else twice the VPN interval, of the manifest the device's last claim was evaluated under. The gateway stores it with that claim, so a changed manifest or `INACTIVE_AFTER` applies to a device with its next claim. The server reads `INACTIVE_AFTER` once, at start, and refuses to start with a threshold above 3650 days. Without a threshold nothing is sent, but when a manifest has none, the next claim of a device that is already marked still clears the mark and sends `active`. `state_seq` increases only when the mark changes. A device that was never heard, a pending device, and a revoked device get no `inactive` event; the gateway decides from the registrations of the device under the manifest it enforces (the active database manifest version, else its file manifest), so a device that claimed while it was pending is watched from that claim once IT approves it. A device that is marked inactive and then stops being approved keeps its mark, and its next stored claim decision, whatever the state of its enrolment, sends `active`. The `active` event follows only an `inactive` event of the same device. One check of the task handles at most 50 devices at a time, in one SQL statement that locks only those rows and one registration of each, and never waits for a row. During a rolling update between two file manifests each running pod sweeps by its own manifest, so both can report until the old pod is gone. The historic last claim time of a device that claimed before the upgrade comes from the clock of the old gateway, so the first `inactive` event after the upgrade can shift by the clock difference and, when the threshold changed, by the difference of the two thresholds. With several gateway replicas, a device is reported once. With no sink configured nothing is sent. These two events have no transparency-log entry, so they have no `log_index`: order the `inactive` and `active` events of one device by `state_seq`, not by `time`. Delivery is as for every other event and has no acknowledgment: an `inactive` or `active` event can be lost (a restart, a full queue) or, rarely, delivered twice (a TLS connection that closes after a full write makes the exporter send the item again). The SIEM uses `state_seq` to order the events of a device and to drop a repeat, and a gap in `state_seq` shows a lost event. `state_seq` never goes back: a device that stops being approved and is approved again continues from its last number.

The event has the same top-level key `open_pact` and `schema_version` as a claim event. A claim event has no `event` field.

| Field under `open_pact` | Type and meaning |
| --- | --- |
| `schema_version` | Integer, currently `1`. |
| `event` | String, `device_state`. |
| `time` | RFC 3339 UTC time of the change. For `approved` and `revoked` it is taken just before the gateway commits. For `inactive` and `active` it is the time the database stored: the mark, and the new claim. |
| `device_pseudonym` | String, the pseudonym of the device. |
| `device_note` | String, the note of the invitation the device enrolled with, or `null` when it had none. |
| `state` | `approved`, `revoked`, `inactive` or `active`. |
| `log_index` | Integer, the index of the transparency-log entry that recorded the change: a `device_approved` or `device_revoked` entry. Order one device's `approved` and `revoked` events by it, not by arrival. Absent for `inactive` and `active`, which no log entry records. |
| `state_seq` | Integer, only in `inactive` and `active` events: the number of `inactive` and `active` changes of this device so far, counting this one. The gateway increments it in the transaction that changes the state, so the order of two events of one device is the order of `state_seq`, whatever the clocks of the replicas say. |
| `last_claim_at` | RFC 3339 UTC time, only in `inactive` and `active` events: the claim decision the event follows, as the database stored it. It is the last claim before the silence for `inactive`, and the new claim for `active`. After the upgrade, until the device claims again, it can hold an enrolment time: the migration stores the later of the claim time and the enrolment time of the registrations, so a device whose kept registrations have no claim time gets the enrolment time as `last_claim_at`. |

The event carries no verdict, reasons or control results. Rule 100507 in the sample rules raises level 8 for `state` `revoked`. Rule 100500 also matches the event at level 3, because it matches `schema_version`.

### Wazuh receiver

Sample files are in [deploy/wazuh](deploy/wazuh). Terminate TLS with the sample [rsyslog configuration](deploy/wazuh/rsyslog.conf) beside the Wazuh manager. Install the rsyslog GnuTLS module and a receiver certificate. Restrict its TLS port to the gateway at the firewall. This sample authenticates the receiver to the gateway. It does not authenticate the gateway with a client certificate. The receiver writes only JSON message bodies to `/var/log/open-pact/events.jsonl`. Give that file to a Wazuh agent with [agent-localfile.xml](deploy/wazuh/agent-localfile.xml). A gateway on the receiver host can instead write that file directly with `GATEWAY_SIEM_FILE`. Set file permissions, rotation, and retention for the gateway writer and Wazuh reader.

Install [rules.xml](deploy/wazuh/rules.xml) in the manager's local rules directory. Reserve IDs 100500 through 100507 or change them to avoid local conflicts. Wazuh's [JSON decoder](https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html) reads these events and exposes dynamic fields. An optional [decoder.xml](deploy/wazuh/decoder.xml) shows the same JSON plugin for a receiver with a custom decoder chain. Rules match fields, so either JSON decoder can supply them. See the official [decoder syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/decoders.html).

The rules alert on deny, numeric `os_patch_age_days > 30`, numeric `antimalware_signature_age_days` over 3 on Windows and Linux and over 10 on macOS, numeric `antimalware_active_threats > 0`, and a present `log_cleared` other than null or `n/a`. These are control IDs, not check names. The manifest must declare these exact IDs and numeric outputs for the numeric rules. The export does not turn bucketed results such as `gt_30d` into numbers. Wazuh can select one matching child rule for an event with several failures; inspect the event's complete fields and reasons.

A missing event cannot trigger these event-driven rules. On the SIEM side, maintain an expected-device list and a last-ingestion time per `open_pact.device_pseudonym`, counting only claim events (events without `open_pact.event`), so a `device_state` event does not reset the timer. Run a scheduled check every few minutes and emit a separate alert when an expected device has no event for more than two hours. Use receiver ingestion time, not the signed claim time. Include devices that never sent a first report, and remove devices that no longer need reports. A two-hour silence policy also requires an agreed claim schedule. The optional collector schedule sends device status to a collector endpoint separate from this gateway.

The XML is checked for well-formedness. The samples are unverified against a real Wazuh manager. Before use, run `/var/ossec/bin/wazuh-logtest` with allow, deny, threshold-boundary, `none`, `n/a`, and absent-field fixtures on the target manager. Validate the rsyslog configuration there with `rsyslogd -N1`.

## Enrolment

IT creates a one-time invitation on the gateway. In Kubernetes, run it with `kubectl exec`:

```sh
open-pact-gateway invite --ttl 72h --note "laptop for the new contractor"
```

It prints the `opi1:` string on stdout and a readable form on stderr. The string is base64url JSON with the gateway URL (`--url`, default `PUBLIC_URL`), the company key fingerprint, the log key, and a code of 256 random bits. The gateway stores only the SHA-256 of the code, its expiry (at most 30 days) and the note. The note stays in the gateway database and is sent in SIEM events when a SIEM sink is configured. It is never in the transparency log.

The owner runs `open-pact-client join 'opi1:...'`. Before it shows the manifest or sends anything, the client checks that the gateway serves the company key and the log key that the invitation names, and verifies the signed checkpoint. Then it pins both keys. The owner key and the device key both sign one statement over the manifest hash, the invitation hash and both public keys. The gateway checks both signatures, its own company key and the enforced manifest. Then it consumes the invitation and stores the device as `pending`, in one transaction. Running `join` again with the same invitation from the same device changes nothing. A device enrolled before invitations existed stays approved, but the client has no pinned keys; the owner joins again with a new invitation, which binds to the device and keeps its state.

After `join` prints the device code, it checks for IT approval every 10 seconds. It reports approval only after it verifies this device's `device_approved` entry in the signed log. Press Ctrl+C to stop waiting. The enrolment stays on disk, so run `join` again or run `check` later. Pass `--no-wait` to print the code and exit without polling. The later `join` does the rest of the list you approved and asks nothing again.

IT approves the device by the code that `join` prints, which is the first 12 hex digits of the pseudonym. The owner reads it out:

```sh
open-pact-gateway devices list                 # state, pseudonym, manifest, enrolment time, invitation note
open-pact-gateway devices approve 0a1b2c3d4e5f # at least 8 hex digits; must match exactly one pending device
open-pact-gateway devices revoke pseudonym:0a1b2c3d4e5f...   # the full pseudonym; final
```

`approve` and `revoke` append `device_approved` or `device_revoked` with the same commitment as the enrolment, never the pseudonym. Repeating either changes nothing and appends nothing. A revoked device key stays revoked for every manifest; the owner joins again with a new device key. `/v1/claim` denies a pending device with "device awaiting IT approval" and a revoked one with "device revoked". `AUTO_APPROVE=true` approves at enrolment and logs it; the default is `false`. With the Microsoft Entra ID sign-in (`/join`, see [docs/entra.md](docs/entra.md)), `ENTRA_AUTO_APPROVE=true` approves only the devices whose invitation came from that sign-in.

| Attack | Defence |
| --- | --- |
| Enrolling a device with only the public manifest | a valid invitation is required, and IT approves each device |
| Guessing or enumerating codes | 256-bit codes; unknown, expired, used and someone else's codes get the same 403 "invalid or used invitation"; after `ENROL_MAX_FAILURES` (default 10) refused enrolments of any kind (malformed body, bad signature, wrong manifest, invalid invitation) in `ENROL_FAILURE_WINDOW_SECS` (default 600) from one address, IPv6 per /64, the gateway answers 429 |
| Using one invitation twice, also concurrently | one `UPDATE ... WHERE used_at IS NULL AND expires_at > now()` inside the enrolment transaction; smoke races three devices for one code |
| Reading codes from a database dump | only SHA-256 hashes are stored |
| A fake gateway at first contact | the client compares the company key fingerprint and the log key with the invitation before it shows or sends anything |
| A gateway that changes keys later | `check` and `log prove` compare both keys with the pins; a change is an alarm with exit status 2 |
| Enrolling or squatting someone else's device key | the device key signs the enrolment statement (proof of possession) |
| Binding a device to an owner who did not consent | the owner key signs the device key in the same statement |
| Downgrade to plain HTTP, or a redirect to it | the client refuses `http://` except loopback and follows no redirects; the Helm chart turns ingress TLS on |
| Free text in a claim | `client` must be a bare version; other values are denied and not stored |
| A stolen or lost device | `devices revoke`; its next claim is denied and it gets no new certificate |

## Transparency log

The log is a Merkle tree with RFC 9162 (Certificate Transparency 2.0) hashing. A leaf is the RFC 8785 canonical JSON of `{kind, data}`. The leaf hash is `sha256(0x00 || leaf)` and an inner node is `sha256(0x01 || left || right)`. The index is not part of the leaf, because the position in the tree fixes it.

- `manifest_published` `{manifest}` is appended once per new manifest hash at gateway start.
- `device_enrolled` `{commitment}` holds `sha256(salt || pseudonym)`, not the pseudonym. The owner keeps the 256-bit salt and can prove the entry is theirs.
- `device_approved` and `device_revoked` `{commitment}` carry the same commitment when IT approves or revokes the device.
- `retention_purge` `{claims, period_keys}` counts the claims and month keys that the retention job deleted. It holds no device data. A client older than this entry kind cannot read a log that contains one.

Log entries are private. The public `/v1/log/entries` and `/v1/log/proof/inclusion` routes return 404. An approved device uses `POST /v1/log/mine` to get its signed manifest and its own device entries with inclusion proofs. The log key, signed checkpoint and consistency proofs remain public. Witnesses receive checkpoints and consistency proofs by push; they do not download entries.

Public consistency proofs expose leaf hashes for log changes. An outsider who polls checkpoints can count and time changes. The outsider can recognize manifest and retention-purge entries, then identify the remaining changes as device events. Salted commitments stop the outsider from linking a device event to a device. Entry contents remain private. Witnesses verify checkpoint consistency, and each approved device verifies its own entries.

**Checkpoints.** The gateway signs a checkpoint, the C2SP [tlog-checkpoint](https://c2sp.org/tlog-checkpoint) body `<origin>\n<size>\n<base64 root>\n`, in C2SP [signed-note](https://c2sp.org/signed-note) format. Set `LOG_ORIGIN` to the gateway's stable log identity before startup. The key name is this origin. The log key is ECDSA P-256, signed-note type `0x02` as transparency-dev/formats implements it: a DER signature over SHA-256, and a key ID from the DER public key. Most C2SP tools use Ed25519. P-256 keeps the log key in the same hardware as the other keys.

**Witnesses.** A witness is a separate service, `open-pact-witness`, with its own Ed25519 key and its own state file. It implements the C2SP [tlog-witness](https://c2sp.org/tlog-witness) `add-checkpoint` call. It keeps the latest checkpoint it cosigned for each log. It cosigns a new checkpoint only with a valid consistency proof from that size, and it refuses forks and rollbacks (422 and 400) and a stale old size (409 with the size it holds). Run one process per witness key, with one state file. At start the witness takes an exclusive lock on the directory `<state>.lockdir` and holds it until it exits, so a second process on the same state refuses to start. A state path that ends in `.lockdir`, or a file where the lock directory belongs, also refuses to start. Before and after each save the witness checks that the lock path still names the directory it locked. If not, it cosigns nothing more. Older versions locked the file `<state>.lock`, and the two locks do not exclude each other: stop the old witness before you start an upgraded one. A leftover `<state>.lock` file is stale and harmless. The lock does not reach other hosts or network file systems: never run one witness key on two hosts. The cosignature is Ed25519 `cosignature/v1` with a timestamp (C2SP [tlog-cosignature](https://c2sp.org/tlog-cosignature)).

The manifest names the witnesses, so the owner signs the witness set and no one can change it without them:

```toml
[log]
witnesses = [{ name = "witness.example.org/w1", key = "witness.example.org/w1+<id>+<key>" }]
witness_quorum = 1          # cosignatures a client requires
checkpoint_max_age = "1h"   # oldest cosignature a client accepts
```

The optional `[schedule]` table tells devices when to check themselves and when to send claims automatically. It is part of the signed manifest and of its hash:

```toml
[schedule.vpn]                    # while the company VPN answers
probes = [                        # addresses that answer only on the company VPN; one answer is enough
  { address = "10.0.0.1:443", name = "vpn.example.org" },  # name: optional TLS name that this address must present
  { address = "10.0.0.1:53" },
]
interval = "1h"                   # the longest time between claims on the VPN: 5m to 24h
check = "5m"                      # optional: how often the device checks itself on the VPN, 1m to 24h; default 5m

[schedule.always]                 # optional: on any network
interval = "24h"
```

The manifest needs at least one of the two tables. The older flat table (`mode = "vpn"` or `"always"`, `vpn_probe`, `vpn_probe_name`, `interval`) still parses and keeps its old meaning. Without `[schedule]`, devices send claims only by hand with `check`. The owner turns automatic sending on or off on the device. The client shows the table in plain words, such as `Automatic claims: on the company VPN (vpn.example.org at 10.0.0.1:443) checks every 5 minutes, sends at once on connect or when a result gets worse or a failing control passes again, and at least every hour; on any network every 24 hours, and at once when a result gets worse or a failing control passes again.` On the VPN a device checks itself every `check`, sends at once when it connects (at most once every five minutes) and when a required result gets worse or a failing control passes again, and at least every `interval`. Off the VPN it only probes, unless `[schedule.always]` asks it to check every five minutes and send every `interval` of that table. `check` is local work, not more sending, but a shorter `check` is new work on the device, so the owner must agree to it again with `schedule on` after `accept`. Every change of the manifest, the schedule included, needs the owner's `accept`; until then the job keeps the policy the owner signed. Anyone who can reach `GET /v1/manifest` can read the probe addresses, so choose addresses that are no secret.

A device whose check finds a required control non-compliant, with its grace ended on the device, deletes its own VPN certificate and sends a claim at once. A claim that the gateway denies installs no new certificate.

Clients up to 0.4.9 reject a manifest that has a `[schedule]` table, so `join` and `accept` fail on them. Upgrade every client before the company adds `[schedule]`.

`witness_quorum` must be more than half of the listed witnesses: 1 of 1, 2 of 2 or 3, 3 of 4. Any two sets that large share a witness, and that witness cosigns only one history, so two clients cannot accept checkpoints from different histories. A manifest with 1 of 2 or 2 of 4 does not parse. Every manifest needs a `[log]` section. To run without witnesses, set `allow_split_views = true` with `witnesses = []` and `witness_quorum = 0`; the client then prints a loud warning on every `join` and `check`.

The gateway sends every new checkpoint to the witnesses in `WITNESS_URLS` before it serves it, keeps the cosignatures that a manifest witness key verifies, and serves them with the checkpoint. It sends the current checkpoint again every `WITNESS_REFRESH_SECS` (default a quarter of `checkpoint_max_age`, at most 600), so the cosignatures stay fresh while the log does not grow.

A witness detects a forking gateway only if someone other than the gateway operator runs it, for example the contractor or an auditor. To run one:

```sh
WITNESS_NAME=witness.example.org/w1 WITNESS_KEY_FILE=witness.key open-pact-witness keygen   # prints the verifier key for the manifest
WITNESS_NAME=witness.example.org/w1 WITNESS_KEY_FILE=witness.key WITNESS_STATE=state.json \
  WITNESS_LOG_KEYS="$(curl -s https://pact.example.com/v1/log/key)" open-pact-witness
```

Confirm the log key out of band, as with the invitation. `WITNESS_LOG_KEY_URL` pins the first key a URL serves; it exists for `compose.yaml` only. Losing the state file lets the gateway roll the log back, so back it up. Run one witness process per state file and give that file one name: the witness refuses a symlink or a hard-linked `WITNESS_STATE` and stops cosigning if the file gains another name. Never copy one witness key to a second state file or host. The `compose.yaml` witness uses a key from a public seed (`deploy/compose/demo-witness.key`), and `examples/manifest.toml` lists it: anyone can forge its cosignatures.

**Client.** The client pins the log key from the invitation at `join`. On first contact, it verifies the checkpoint's gateway signature and the witness cosignatures required by the signed manifest. A manifest that explicitly permits split views with no witnesses accepts a gateway-signed checkpoint alone and prints a warning. The client fetches its manifest and device entries from `POST /v1/log/mine` and verifies each inclusion proof. `enrolment.json` keeps their indexes; the gateway returns them at enrolment. Later `join` and `check` commands verify a consistency proof from the checkpoint stored on the device. If the proof fails or an entry is missing, the client prints an alarm and exits with status 2. `check` verifies the `log_checkpoint` of an accepted claim response against the checkpoint it verified before the claim. If that fails, it raises the alarm, exits with status 2 and installs neither the CA nor the certificate. `log prove [index]` verifies the inclusion proof of one entry. Without an index, it proves the entry of this device's enrolment. Each claim carries `log_checkpoint`, the size and root that the client verified last. The gateway denies a claim whose checkpoint is not a state of its log.

The gateway reads each log row from the database once and signs the checkpoint once per tree size. The checkpoint, the cosignatures and the proofs also verify with the Go packages `golang.org/x/mod/sumdb/note`, `github.com/transparency-dev/formats/note` and `github.com/transparency-dev/merkle/proof`. `log_entries` rejects `UPDATE`, `DELETE` and `TRUNCATE` with a trigger.

**Mandatory disclosures.** `disclosed_metadata` must list every field a claim always carries: `manifest_hash`, `device_pseudonym`, `device_key`, `nonce`, `time`, `client_version`, `os`, `trust_level` and `vpn_certificate_request`. `virtualized` and `log_checkpoint` are optional: the client sends them only if the manifest lists them, and the gateway denies and does not store a claim that carries an unlisted one. Other names do not parse. The example manifest replaces `client_hash` with `client_version` and adds `device_key`, `nonce` and `vpn_certificate_request`, so its hash changes and owners sign it again with `join`.

**Upgrade from v0.1.0.** Migration 0004 drops the hash-chain columns. The entries keep their order and become the leaves, and the log key stays. A client that holds a v0.1.0 `log-head.json` tells the owner to run `join` again, exits with status 1 and raises no alarm. `join` removes the old file and pins the checkpoint. `GET /v1/log` answers 410. The example manifest now lists `log_checkpoint` in `disclosed_metadata`, so its hash changes and owners sign it again at that `join`.

## Keys

On first start the gateway generates its company manifest-signing key, its log-signing key and a P-256 CA ("open-pact demo CA"), and stores them in the `gateway_secrets` table. This is for the demo only. In production these keys stay in an HSM or a cloud key vault and never reach the database.

Each row of `gateway_secrets` is encrypted with AES-256-GCM under the key-encryption key in `GATEWAY_KEK`, with the row name as associated data. `GATEWAY_KEK` is 32 random bytes in base64. The gateway refuses to start without it. Only `DEV_INSECURE_KEK=1`, which `compose.yaml` sets, replaces it with a public development key. A gateway upgraded from a version without the KEK encrypts the plaintext rows in place on its first start and logs each one. A wrong key stops the gateway; it never generates new keys over rows it cannot read. Keep a copy of the key outside the database and its backups: without it, the keys and claims cannot be read. Rotating the KEK is not supported yet.

**Claims at rest.** Each stored claim gets a deletion deadline: its receipt time plus the `claim_retention` of the manifest it was accepted under (calendar months for `mo`). A later manifest cannot extend that deadline. A shorter later `claim_retention` still deletes the claim earlier. The gateway seals each claim, with its device pseudonym and JWS, under the key of its deadline's calendar month (UTC), so claims kept for different spans never share a key. Each month key is sealed under the KEK in `claim_keys`. Only `received_at`, `delete_after` and the allow or deny flag stay readable. Every hour the gateway deletes the claims past their deadline. It then deletes the key of every ended month that no remaining claim uses. A logical dump made after that cannot decrypt those claims. A physical backup can still hold the deleted key until PostgreSQL vacuums it, and a WAL archive replays its insert until that archive expires. Backups made before the deletion hold the sealed month key too, so anyone with such a backup and the KEK can still read the claims. A deleted claim is therefore gone from backups only when every database backup made before its key was deleted has expired. Keep database backups only as long as you tell device owners, and the gateway logs this limit on every start. Each purge that deletes something appends a `retention_purge` log entry with the counts. Claims stored by earlier versions have no recorded deadline, and the gateway keeps only the current manifest's body. On the first start after the upgrade, a claim made under the current manifest gets the deadline of the current `claim_retention`. A claim made under any other manifest had a `claim_retention` the gateway cannot recover. The shortest value a manifest allows is zero, so that claim is due at once and the next purge deletes it. The upgrade never keeps a claim longer than the manifest it was accepted under allowed. On that start the gateway also seals claims that earlier versions stored in plaintext. Their old plaintext can remain in PostgreSQL dead tuples, the WAL and earlier backups until those are vacuumed or expire.

In Kubernetes, create the Secret once and name it in the chart values:

```sh
kubectl create secret generic pact-gateway-kek --from-literal=kek="$(openssl rand -base64 32)"
helm upgrade --install pact deploy/helm/open-pact \
  --set gateway.kekSecret.name=pact-gateway-kek \
  --set postgres.existingSecret=pact-postgres   # or --set postgres.password=...
```

The chart fails to render without `gateway.kekSecret.name`, and, for the bundled PostgreSQL, without `postgres.password` or `postgres.existingSecret`.

The manifest lives in the company's deployment config, not in the image. The image carries only the example manifest. To enforce your own signed manifest, pass its TOML text with `--set-file manifest=company-manifest.toml`. The chart renders it into a ConfigMap, mounts it at `/etc/open-pact/custom/manifest.toml`, sets `MANIFEST_PATH`, and restarts the gateway when the text changes. Run the witness as a separate release (`witness.enabled=true`, with its own key Secret and `witness.logKeys`) and list its URL in the gateway's `log.witnessUrls`. Both images are published from this repository; you rebuild neither. The chart sets non-root users, a read-only root filesystem and default `resources` for both; override `gateway.resources`, `gateway.securityContext` and the `witness.*` equivalents as needed. The bundled Postgres also gets default `postgres.resources`; its pod restarts once on upgrade because those resources change.

### Grow the database volume

The chart keeps the volume size of an existing release, because a StatefulSet cannot change its volume claim template. To grow the volume:

1. Check that the storage class allows expansion (`allowVolumeExpansion: true`).
2. Resize the claim: `kubectl patch pvc data-<release>-postgres-0 -p '{"spec":{"resources":{"requests":{"storage":"<size>"}}}}'`.
3. Delete the StatefulSet and keep its pod and claim: `kubectl delete statefulset <release>-postgres --cascade=orphan`.
4. Upgrade the release with `--set postgres.size=<size>`. The expansion ends with `postgres.size` set to the new size, so later upgrades keep it.

A claim never shrinks. `helm template` and GitOps renderers (Argo CD, Flux) run without cluster access, so they see no existing StatefulSet and use `postgres.size`. Such installs set `postgres.size` to the current size, which they read from the StatefulSet template, not the PVC, because an expanded PVC can differ from the immutable template: `kubectl get statefulset <release>-postgres -o jsonpath='{.spec.volumeClaimTemplates[0].spec.resources.requests.storage}'`.

## Tests

`cargo xtask smoke` runs the full flow against a running gateway: an invitation with a wrong company key fingerprint (refused, nothing pinned), a remote `http://` gateway (refused), `join --yes --software-key` with the right invitation (it signs crafted claims with `device-dev.pem`), `check` denied while pending, a repeated `join`, reuse of the invitation by another device, three devices racing for one invitation, `devices approve` and `devices list`, `check`, `openssl verify` of the certificate, a replay of the client's own claim, a claim from an unenrolled device, chosen-result claims (failed check, a grace period that starts, ends after a day with the stored start moved back, and clears on a pass, undisclosed result, wrong manifest, tampered signature), `log show`, `log prove`, a claim with a foreign log checkpoint, the witness cosignature, a fork the witness refuses, the log alarm for a checkpoint without a cosignature and for one cosigned two hours ago, and the log alarm for a different root (split view), for a rollback, and the upgrade message for a v0.1.0 log head, a changed company key, and `devices revoke`. On a device that fails a 0-day-grace check, such as disk encryption off, `check` is denied and the smoke script stops there.

`cargo xtask check-helm` checks that the chart refuses to render without `gateway.kekSecret.name` and without a database password or secret, that `manifest` renders its ConfigMap, mount and checksum, and that a database password with `@:/?#%` reaches the gateway raw as `PGPASSWORD`, never inside `DATABASE_URL`. `cargo xtask check-helm-upgrade` needs Docker, helm and kind: it installs the chart from `origin/main` in a throwaway kind cluster, upgrades to this chart and checks that the Postgres volume keeps its size and rows. The gateway tests that need PostgreSQL are `#[ignore]`d in a plain `cargo test`. Run them against a throwaway database:

```sh
docker run -d --rm --name pact-testdb -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:17
TEST_DATABASE_URL=postgres://postgres:test@localhost:55432/postgres cargo test --workspace -- --include-ignored
```

## Known gaps

- The invitation is a bearer secret, and its fingerprints are only as authentic as the channel that carried it. A relay that forwards the public endpoints passes the fingerprint check and can use a code it intercepts. TLS and IT approval of the device code are the defences; confirm the company key fingerprint over a second channel.
- Behind an ingress the gateway sees the ingress address, so the enrolment failure limit applies to all enrolments together and the nonce limit to all devices together. Size the chart's `nonces.maxPerWindow` (default 3000) for the whole fleet in that case: at least 2 x devices that run in one window (`nonces.windowSecs`, default 60 s) x 1.5. Count the peak runs per gateway process and per source address; native IPv6 addresses in one /64 share one count. The binary default `NONCE_MAX_PER_WINDOW` stays 600. Size `nonces.maxOutstanding` (default 10000) for at least the unused nonces of 5 minutes. A run uses its nonces within seconds, but a burst of failing clients can fill it. At 3000 a minute, 15,000 requests fit in the 5-minute nonce life, so `maxOutstanding` can answer 503 first. The gateway does not read `X-Forwarded-For`. The per-window limit is in memory, per gateway process and per source address. `maxOutstanding` counts unexpired nonce rows in PostgreSQL and is shared by every replica on the same database.
- When the gateway enforces a new manifest, an approved device stays approved. Until the owner runs `open-pact-client accept`, a required control that the signed manifest does not collect fails with its own grace, and claims keep the consent terms of the signed manifest.
- The witness has no monitoring endpoint yet, so a client cannot fetch cosignatures from it directly; it gets them through the gateway.
- Replays, bad signatures, unenrolled devices and oversharing claims are refused without being stored.
- The Secure Enclave device key proves that claims come from this Mac, but it is not bound to the client's code signature as PAPER.md section 5 describes. The client keeps the wrapped key in `device-se.key`, not in the keychain, so it needs no keychain entitlement, and any program on the same Mac that can read the file can sign with it. A Developer ID signed client with a keychain access group closes this. The Secure Enclave key protects against key theft: its private key cannot be copied off the Mac. It does not prove anything to the gateway, because the trust level in a claim is what the client asserts. Without attestation the gateway records that assertion as `asserted_trust_level`, counts every claim as `verified_trust_level` L0, and denies every claim when `min_trust_level` is L1 or L2, with the reason that the level needs attestation, which is not available.
- The VPN certificate key and the owner key are still software keys.
- The CN is the pseudonym's hex digest without the `pseudonym:` prefix, because X.509 limits a CN to 64 characters.

## Bounded integer controls

`os_patch_age_days` replaces the bucket-based patch-age control. This is a breaking manifest and claim change. Owners sign the new manifest again. Clients report whole days as a JSON integer, or `"unknown"` when they cannot establish an age within 0 to 3650 days. Windows reads the latest successfully installed OS `Package_for_RollupFix` servicing package through the DISM API (`DismGetPackages`, online image). This requires administrator or SYSTEM access. Unrelated updates and pending packages do not count. Missing evidence and future timestamps return `"unknown"`.

```toml
[[control]]
id = "os_patch_age_days"
source = "company_policy"
rationale = "Limit the age of the last whole-system OS update."
check = "builtin:os_patch_age_days@1"
output = { integer = { min = 0, max = 3650 } }
required = { macos = { max = 30 }, windows = { max = 30 }, linux = { max = 30 } }
grace = "1d"
```

Integer outputs always allow `"unknown"`. Both bounds are inclusive signed 32-bit integers. A requirement uses `{ max = 30 }` for at most 30, or `{ min = 90 }` for at least 90. A minimum may also accept listed values, such as `{ min = 90, values = ["since_install"] }`: a number at or above the minimum passes, and so does a listed value. The output must list every such value. Dropping a listed value is stricter and needs owner consent. The limit must be within the output range. Numeric strings, fractions, other strings and out-of-range values are refused. Unknown values use `unknown_grace`. A smaller output range is narrowing. Lowering a maximum or raising a minimum is stricter and needs owner consent. Switching comparison direction or output kind also needs consent. Manifest hashes remain SHA-256 of the exact TOML bytes. Claims retain JCS encoding.

The screen-lock output `"none"` means no screen lock. It replaces `"off"` in this breaking change. An enumerated control may declare `"n/a"` and accept it for an OS where the control does not apply. The gateway treats `"n/a"` as a declared string value, with no special bypass. When a check returns `"n/a"`, the client sends `"unknown"` only when the manifest allows `"unknown"` and does not allow `"n/a"`.

## Additional security checks

All checks are read-only. macOS and Linux checks run as the device owner. Windows checks support a SYSTEM scheduled task or an elevated administrator. Each external command has a three-second timeout. The Windows checks start no command: they run as one batch of native reads, which has a 60-second timeout. Command output uses the C locale. Unsupported sources return `unknown`.

| Control | macOS | Linux |
| --- | --- | --- |
| `os_auto_updates` | `AutomaticCheckEnabled`, `ConfigDataInstall` and `CriticalUpdateInstall` all enabled | Enabled and active apt or dnf timer with automatic installation configured |
| `antimalware_realtime` | XProtect present, registered and enabled | `unknown`; Linux cannot prove on-access scanning |
| `antimalware_active_threats` | `@1`: `n/a`. `@2`: `unknown`, because XProtect keeps no inventory of the threats that are active now | `unknown` |
| `work_account` | Current account membership in `admin` | Current account membership in `sudo` or `wheel` |
| `uptime_days` | Whole days since `kern.boottime` | Whole days from `/proc/uptime` |
| `password_min_length` | Largest length rule in `pwpolicy getaccountpolicies`; `none` without a rule | `minlen` from `pwquality.conf` and its drop-in files; `none` without one |
| `preboot_auth` | FileVault on means `user_secret`, off means `none` | No encryption means `none`; an unverified LUKS unlock method means `unknown` |
| `antimalware_active` | XProtect bundle and Remediator executable present, scan service registered and enabled | Existing ClamAV service check |
| `antimalware_signature_age_days` | Whole days since the receipt for the installed XProtect definitions version | Age of the daily ClamAV CVD or CLD embedded timestamp in standard database directories |
| `antimalware_full_scan_age_days` | `@1`: `n/a`. `@2`: whole days since the last XProtect Remediator scan that was not canceled, not a full-device scan | `unknown`, no reliable clamscan full-scan record |
| `web_protection` | Chrome, Edge, Brave and Firefox profiles and readable managed policies. The scheduled job reads only the managed policies and reuses the value of your last run in the app or `check`, while it is younger than `claim_max_age` (see [docs/client.md](docs/client.md#what-one-wake-does)). Safari is not checked because its settings need Full Disk Access. | `unknown` |
| `log_oldest_record_days` | `@1`: `n/a`. `@2`: whole days since the oldest unified log record, read with `log show` and confirmed by a complete second read; `unknown` when it cannot be read | Age of the oldest readable system journal entry; permission warnings mean `unknown` |
| `process_audit`, `powershell_logging` | `n/a` | `n/a` |
| `remote_wipe` | Activation Lock state; remote erase requires the Mac to be online | `n/a` |
| `log_cleared` | `n/a` | `n/a` |

Windows collects the controls in one cached batch of native reads. A missing source, command failure, timeout or unrecognized output returns `unknown`.

| Windows control | Source | Privilege |
| --- | --- | --- |
| `os_auto_updates` | Windows Update automatic updates enabled and no unexpired pause | Update settings and registry read access |
| `antimalware_realtime` | Defender `RealTimeProtectionEnabled` in Normal mode | Defender status read access |
| `antimalware_active_threats` | Count of Defender threats (WMI class `MSFT_MpThreat`) with `IsActive` | Defender threat read access |
| `work_account` | Administrators SID in token groups, including UAC deny-only groups. SYSTEM uses the active console user token | Own token, or SYSTEM for the console token |
| `uptime_days` | Whole days since `Win32_OperatingSystem.LastBootUpTime` | CIM read access |
| `password_min_length` | Minimum password length of the local account policy (`NetUserModalsGet`); 0 means `none` | Device user |
| `preboot_auth` | OS-volume BitLocker protection and numeric key-protector types; recovery passwords do not establish the startup method. For the card of a TPM-only drive it also reads the startup authentication policy (`HKLM\SOFTWARE\Policies\Microsoft\FVE`), which never changes the value | SYSTEM or elevated administrator |
| `antimalware_signature_age_days` | Defender `AntivirusSignatureLastUpdated` | Defender status read access |
| `antimalware_full_scan_age_days` | Defender `FullScanEndTime`; absent date means `unknown` | Defender status read access |
| `web_protection` | Explorer SmartScreen plus Chrome, Edge, Brave, and Firefox preferences and HKLM/HKCU policies | Registry and browser-profile read access |
| `log_oldest_record_days` | Shorter age of the oldest Security and System records; `@3` reports `since_install` when both logs reach back to the Windows install (within 1 day) and neither was cleared | SYSTEM or elevated administrator |
| `process_audit` | Native Process Creation audit-policy success flag and command-line policy | SYSTEM or elevated administrator |
| `remote_wipe` | `n/a`; Windows Find my device cannot erase without an MDM | n/a |
| `powershell_logging` | Windows PowerShell ScriptBlockLogging policy, machine before interactive users, weakest user policy wins | Registry read access |
| `log_cleared` | Latest Security event 1102 or System event 104; JSON null after both readable logs have no matching event | SYSTEM or elevated administrator |

Defender metrics require Defender in Normal mode with its antivirus and service enabled. Other antivirus providers return `unknown` for these metrics. Active threat counts describe Defender threats that are still active. Standard users get `unknown` for the controls that enforce elevation. Access failures also return `unknown`.

On Windows, `preboot_auth`, `log_oldest_record_days`, `process_audit`, and `log_cleared` need SYSTEM or an elevated administrator. The `web_protection` check also needs SYSTEM to read browser settings for other user profiles. Answer yes to the SYSTEM question in the join wizard, or start the SYSTEM job with the full-path commands in [Use Windows SYSTEM checks](docs/client.md#use-windows-system-checks), to run these checks as SYSTEM. The task reads Windows settings and reports their values. It does not change those settings.

`screen_lock@1` reports buckets and `screen_lock@2` whole minutes, rounded up, of the same setting; on macOS `@2` adds the screen saver idle time and the display sleep time to the password delay, while `@1` reads the password delay only (see [docs/controls.md](docs/controls.md)). Windows `screen_lock` reads the effective screen-saver policy before local desktop settings. The shortest of three decides: the machine inactivity limit, the secure screen saver, and the power settings. The power settings lock the computer when the screen turns off or the computer sleeps and Windows then asks for a password. On a Modern Standby computer that is the time until the screen turns off (the shorter of the display-off time and the sleep time, because the sleep timer turns the screen off too) plus the "If you've been away, when should Windows require you to sign in again?" delay of the user; with a machine inactivity limit, the lock comes at once when the screen turns off, and a running screen saver locks too, whether or not it asks for a password. A power setting that the lock needs and the client cannot read leaves the result `unknown`. On a classic sleep (S3) computer it is the sleep time, when "Require a password on wakeup" is on. On a computer with a battery, the longer of the mains and battery times counts. A delay of Never or a password setting that is off leaves no power lock. It requires a positive timer, secure mode, and an existing `.scr` file. An absent enabled flag or an empty saver program means no saver runs, so the result is `none`. As SYSTEM, it reads the HKU hives of interactive users. The weakest readable user setting decides. Missing users, unloaded hives, and unreadable evidence return `unknown`.

Windows `os_supported` uses an edition-aware lifecycle table for client, IoT Enterprise, LTSC/LTSB, and Server releases. Older systems use `ReleaseId` when `DisplayVersion` is absent. Missing lifecycle entries and unverified Windows 10 ESU status return `unknown`.

Windows browser discovery checks standard Program Files and per-user Local AppData installations. Chromium profiles use Local AppData user-data directories or a mandatory `UserDataDir` policy. Hidden profiles are included. Missing or unreadable policy directories return `unknown`. Known mandatory protection policy still decides when a profile read fails. Firefox uses Roaming AppData profiles and installation-directory `distribution/policies.json`. Machine registry policy takes precedence over user policy. Recommended Chromium policy stays below explicit user preferences. Firefox supports JSON Preferences policy and legacy per-preference DWORD policy. Firefox registry policy takes precedence over the distribution file.

As SYSTEM, the reader checks every non-special Windows user profile and its loaded HKEY_USERS policy hive. It returns `unknown` for an installed browser with an unloaded hive or unreadable settings. It does not load hives or change permissions. Custom installation locations and command-line `--user-data-dir` overrides are outside discovery. Unsupported `UserDataDir` variables return `unknown`. SmartScreen must be readable and on for Windows `web_protection=on`; an absent `SmartScreenEnabled` value is the Windows default, which is on; Windows never reports `n/a`.

`antimalware_active` now checks XProtect instead of Gatekeeper. This is a breaking mechanism change. [Apple describes XProtect as macOS antivirus technology](https://support.apple.com/guide/security/protecting-against-malware-sec469d47bd8/web). The signature-age reader matches `CFBundleShortVersionString` with an `XProtectPlistConfigData` receipt in `InstallHistory.plist`. It uses the matching receipt date because a bundle build date or file modification date does not establish when definitions were installed.

Web protection is `on` only when every installed supported browser is on. Any known disabled browser gives `off`. Otherwise an unreadable browser gives `unknown`, and a local diagnostic names that browser. Missing preference keys use browser defaults. Safari is not checked because its settings need Full Disk Access. If no supported browser is installed, the value is `n/a`. Browser installations outside standard system and user Applications directories and profiles stored outside standard browser data directories are not discovered.

Integer outputs can declare `values = ["n/a"]`, `values = ["none"]`, or both beside `integer`. Only these two additional text values are allowed. They must be unique. An OS can require a declared text value. Numeric requirements do not accept text values. Adding a text value expands disclosure and requires consent. For example:

```toml
output = { integer = { min = 0, max = 3650 }, values = ["n/a"] }
required = { macos = "n/a", linux = { max = 7 } }
```

The fictional example sets an illustrative V3.1 baseline. `antimalware_full_scan_age_days`, `web_protection`, `work_account`, and `uptime_days` use `required = {}` to report values only. The client runs and discloses every listed control. The gateway checks disclosure bounds but applies no access requirement when the OS has no entry in `required`. A policy can require signature freshness with `required = { macos = { max = 10 } }`. XProtect does not update every day, so the example allows 10 days on macOS and 3 days on Windows and Linux. Windows requires zero active threats. It requires at least 90 days of Security and System history and no retained clearing event.

The ClamAV parser uses the [documented database header](https://docs.clamav.net/manual/Signatures.html). The journal reader uses [journalctl oldest-entry selection](https://freedesktop.org/software/systemd/man/latest/journalctl.html).

## Configure the device

You edit no settings file. The company's rules are in the signed manifest. `join` prints the absolute path of a file with the whole manifest, and `accept` and `manifest show` do the same, so you can read all of it before you sign. Before it signs, `join` prints one list of everything it will do and asks one question. The list holds your own choices too:

- whether to send claims automatically (on by default; `--auto-send off` leaves it out), only when the manifest has `[schedule]`;
- on Windows, whether the job runs as you or as SYSTEM;

The client keeps the answers in `device.json` in the client home. It writes the file atomically and does not expect you to edit it. Change the answers later with commands:

```sh
open-pact-client schedule on
open-pact-client schedule off
open-pact-client schedule status
```

These commands suit a job that runs as you. Start and stop a Windows SYSTEM job only from an elevated prompt, with the full-path commands in [Use Windows SYSTEM checks](docs/client.md#use-windows-system-checks).

An `open-pact.toml` from an earlier client is ignored. The first time the client reads a home that has no `device.json`, it carries over an installed SYSTEM job: on Windows it keeps `run_as` SYSTEM. `check` and the job print once that the file is ignored and where each value went. For a SYSTEM job the notice prints the exact command to run from an elevated PowerShell prompt, `schedule on --system` with the full path of the client. The client never deletes the file. The commands `apply`, `finish` and `config example` no longer exist. `~` expands to your user home.

`check` prints each manifest control, its requirement for this OS, the device setting that feeds it, and the result.

### See what a claim sends

Run `check --dry-run` to see what `check` would send now:

```sh
open-pact-client check --dry-run
```

The command runs the same local checks and prints the claim as JSON. It adds `manifest_toml` when the gateway enforces a different manifest. It makes GET requests for the manifest, log key, checkpoint, and any needed consistency proof. It sends no nonce request or signed POST. It writes no file. The dry run never suppresses the claim. When the saved device status is pending or revoked, it prints one `Last known status` line after the claim, because `check` asks the gateway again. It cannot verify private log entries or current device status because those checks need a signed request. When the dry run prints a claim, it also prints this line: `check also asks the gateway whether this device may send; the dry run skips that signed request.` The nonce, time, and VPN certificate request appear as placeholders. The scheduled job sends the same claim. Add `--timings` to print, on the error stream, the wall time of the whole run and the CPU time (user and system) of the client process and its child processes. Unix reads them from `getrusage`. On Windows the checks start no command, so the child time is 0. Run it about twenty times on each kind of device before you set a short `check` period. It needs `--dry-run`.

## Send claims automatically

The scheduled job runs the claim pipeline of `check` on its own. The company chooses the policy in `[schedule]` of the signed manifest: `[schedule.vpn]` works only while the device is on the company VPN, and `[schedule.always]` works on any network. You choose whether the job runs. These commands are examples for a job that runs as your user. A Windows SYSTEM job needs the full-path commands in [Use Windows SYSTEM checks](docs/client.md#use-windows-system-checks):

```sh
open-pact-client schedule on --user --dry-run
open-pact-client schedule on --user
open-pact-client schedule on --user
```

`schedule on` refuses when the manifest has no `[schedule]`. It prints the policy line. The first run prints `schedule: install`. The second prints `no changes`. A changed executable path prints `schedule: update`, and so does a job that client 0.7 installed: it wakes every five minutes, and `schedule on` rewrites it to wake every minute. `schedule status` prints the consent line, your choice, the state of the job, the last answered claim, the last check, and when the next check and claim fall due. Dry run prints the planned change and writes nothing. Keep the binary at its installed path. macOS uses a launchd LaunchAgent. Linux uses a systemd user timer and needs a running user manager. Windows uses Task Scheduler. No separate client daemon is needed.

Use the same absolute `--home` for each command. The scheduled run reads the policy from the manifest you signed every time. When the company changes the manifest and you have not yet run `accept`, the job keeps the policy you signed and writes the accept notice to `schedule.log`. To stop a job that runs as your user, run `open-pact-client schedule off`. The command removes the job and its state. It saves automatic sending as off. To stop a Windows SYSTEM job, follow [Stop the scheduled claims](docs/client.md#stop-the-scheduled-claims-and-remove-the-client). If the entire client home is already missing, it removes the remaining job without recreating that home.

On Windows, the list that `join` prints says whether the job runs as SYSTEM. You can also start the SYSTEM job by hand. Install the package first. See [Install the machine client](docs/client.md#install-the-machine-client-for-the-system-job). Then run the commands in [Use Windows SYSTEM checks](docs/client.md#use-windows-system-checks) from an elevated Windows PowerShell 5.1 prompt. They call the machine client by its full path, so an older client on PATH never runs.

Without elevation, `schedule on --system` prints the exact elevated command and changes nothing. When the package is missing, a client that can run prints the install block before it checks for elevation. The start commands in the guide stop with a short message in that case. Other operating systems reject `--system`.

The package installs the machine client at `%ProgramFiles%\open-pact-client\open-pact-client.exe`, in a folder that non-administrators cannot write. The SYSTEM job runs only that file. The same folder holds the desktop app `open-pact.exe`, and the package adds a Start menu shortcut for it.

The SYSTEM job runs with `--system --user-home <profile>`. It reads the selected user's absolute `--home`. It refuses reparse-point files. It keeps its state under `%ProgramData%\open-pact\system\<home hash>`, with access limited to SYSTEM and Administrators. Choose a home path without `%`.

Each `address` of `probes` (flat form: `vpn_probe`) must be a `host:port` that connects only on the company VPN. The job sends nothing from the VPN table while no address of `probes` answers, so an address that also answers off the VPN makes the job send off the VPN. A probe can succeed just before the VPN disconnects.

A private address such as `10.0.0.1:443` can also exist on other networks, such as hotel or home routers, so a TCP connection alone can match the wrong network. With `name` (flat form: `vpn_probe_name`) in an entry, the probe connects to its `address` without a DNS lookup of the name. It needs a TLS certificate that is valid for the name and chains to a root that the client trusts for its HTTPS requests. Any HTTP status counts as an answer. The probe has five seconds in total and does not use a proxy. An empty value or an IP address for `name` does not parse.

The OS wakes the job every minute (launchd `StartInterval` 60, a systemd timer of one minute, Task Scheduler every minute). A wake costs one process start and one probe for each entry of `probes`, all at once; the device counts as on the VPN when any one of them answers. It first decides, from the saved state and the clock, whether anything is due, and when nothing is due it exits at once: no check, no gateway request.

On the VPN the job checks every `check` period (at least five minutes on Windows) and on the first wake after the VPN connects. It sends at once on a connect, at once when a required control changes from compliant to non-compliant or passes again after it failed in the last claim, and at least every `interval`. A connect claim goes at most once every five minutes: when the gateway answered a claim less than five minutes ago, a VPN that flaps does not send again. Off the VPN the job runs no check and sends nothing, except under `[schedule.always]`, which checks every five minutes and sends every its `interval`. A claim that is due runs the checks first. On macOS the job can reuse Apple's answer about XProtect updates for up to 6 hours. The flat 0.7 form keeps its interval gating (it sends when the last answered attempt is older than `interval`, also at a connect), and checks every five minutes while it may send.

The probe is a TCP connection with a two-second timeout that includes name resolution. With `name`, it tries the TLS probe instead. Use brackets around IPv6 addresses. A successful connection records connectivity for this check. The job probes again at the start of the send, before any gateway request (the manifest, the log, a nonce), and once more before the POST of the claim. It sends nothing more when no probe answers, so a device that left the VPN sends nothing, not even a log request. DNS runs in a child process that the parent kills at the deadline: two seconds for TCP, five seconds with `vpn_probe_name`. A disconnect and reconnect entirely between two probes is not observed. A send that gets no answer from the gateway (a network error) retries on the next run. If the clock moves behind the last answer time, the next connected run retries and resets that time. Without a VPN table the job does not probe and sends when `interval` has passed since the last answered attempt.

It holds the claim lock, the lock of `check` and `accept`, only for the gateway part. When one of them runs, the job skips that run. A command you start waits up to 60 seconds for the lock and prints one line that it waits for the scheduled job. A claim that the gateway accepts or denies counts as sent. So does an answer without a verdict on the claim: the device waits for approval, IT revoked it, the manifest awaits `accept`, or the log did not verify. After any of these the job asks again only when `interval` has passed, and writes each piece of news to `schedule.log` once, when it changes.

Every check evaluates the collected results against this OS's requirements in the signed manifest. A required control that changes from compliant to non-compliant triggers an extra claim, and so does a required control that passes again after the last claim showed it failing. Missing results and `unknown` count as non-compliant, regardless of grace. Controls with no requirement for this OS never trigger. The first claim that the gateway answers sets the compliance baseline. Later answers replace that baseline with the results sent.

On Windows, Security event 1102 and any new Defender detection also trigger an extra claim, even if the threat is already resolved. The task user needs `Event Log Readers` access or SYSTEM access to read the Security log. The first successful read of each event source sets its baseline. Later marker advances are saved only after the gateway answers.

The job sends at most one claim per wake and, with only a VPN table, sends nothing off VPN. A change of a check result is the one reason to send inside the interval. The job holds detected events and compliance failures while the VPN is down, even if the control recovers before reconnecting. The next detected connection sends a claim with current results. Only an answer from the gateway clears the pending event. Events before the first successful baseline read are part of that baseline.

The job cannot ask you anything. When only you can fix a problem, it writes one dated line to `schedule.log` in the client home: a changed manifest (run `accept`), a gateway denial with its reasons, a device that waits for approval or was revoked, a transparency log alarm, or an error. The log keeps one old copy: the job moves `schedule.log` to `schedule.log.1` at the start of a run when the file has reached 256 KiB. A log alarm installs no VPN certificate. Read the file after a missed VPN login. Run `check` to see the full result. `claims.jsonl` keeps every claim and response, as for `check`.

The client home holds `device.json` with your choices, an applied-settings receipt in `schedule-applied.json`, `report-schedule.lock`, `claim.lock`, and `schedule.log`. `manifest-to-sign.toml` exists only while `join` or `accept` waits for your answer. Limited jobs keep `report-state.json` there. Windows SYSTEM jobs keep their state and their `schedule.log` in the protected SYSTEM directory and use a sibling `<home hash>.lock` file. For a SYSTEM job, `status` reads that log, never a `schedule.log` in the home, and prints one line with the log path and the words "needs an elevated prompt" when your prompt cannot read it (`last_job_log_note` in `--json`). A SYSTEM job refuses a home file or folder that is a link (a junction, a symbolic link, or a second hard link): it neither reads nor changes it, and the run stops with an error in that log. State records connectivity, answered claims, compliance, and pending events. A lock prevents overlapping commands. Each client home has its own job name. An update of a SYSTEM job keeps the job state that it can read. An update of a job that runs as your user writes default state. An upgrade from 0.8.5 or earlier starts with fresh state.

To upgrade a Windows SYSTEM job from 0.8.5 or earlier, follow the [0.9.0 release notes](docs/release-notes/v0.9.0.md). To remove each SYSTEM task before you uninstall the package, follow [Stop the scheduled claims](docs/client.md#stop-the-scheduled-claims-and-remove-the-client) from an elevated prompt. For a task of the machine client, the guide gives one command that calls the client by its full path. Removal uses the existing SYSTEM cleanup path when a SYSTEM task or protected state remains. It requires elevation.

A held state lock stops removal before the task changes and asks you to retry. Incomplete cleanup returns an error and lists the remaining files. Lock files remain. Retry with the same full-path command after the client stops or Windows restarts.

`uninstall --dry-run` prints the removal list (`stop` is an older name for it). A SYSTEM job on Windows needs an elevated PowerShell prompt of IT, and `uninstall` does not remove it.

On Unix, new scheduler homes use mode `0700`. State files use mode `0600` or keep stricter owner permissions.

### Windows device keys

On Windows, a new join needs an elevated administrator process, so that the device key goes into the TPM and the scheduled job can run as SYSTEM. A non-elevated join of a home with no device key stops before any request, with an error that says to run the same command in PowerShell as administrator. An elevated join enrols the account that runs it, so use Run as administrator with the account you sign in with every day. A new elevated join defaults the scheduled job to SYSTEM; an owner who already chose keeps the choice. `--software-key` skips the check, for testing: it creates a software key and reports `key_protection = os_permissions`. Existing keys stay in use, so a home that already has a key joins and resumes without elevation.

An elevated administrator Windows join tries a non-exportable ECDSA P-256 key in the TPM through the
Microsoft Platform Crypto Provider. The private key does not leave the TPM.
The machine-scope key ACL is configured for the joining user and SYSTEM. Other users do
not receive explicit access. Hosted Windows CI did not verify signing under a standard-user
or SYSTEM task token, so scheduler use under those tokens remains unverified.
Creation requires an elevated administrator prompt. If the provider is unavailable,
the client warns and uses a software key. `--software-key` forces software on a new home.
Existing software keys stay in use. Before rotation, remove the old schedule. For a Windows SYSTEM job, remove the task of that home only, as [Stop the scheduled claims](docs/client.md#stop-the-scheduled-claims-and-remove-the-client) describes. Do not uninstall the package. Then run
`open-pact-client --home <old-home> delete-device-key`. To rotate to TPM, use a new `--home`, join again,
and replace the old enrolment and scheduler registration.
The home stores only the TPM key name in `device-tpm.key`. Keep this marker with the home.
TPM claims request `L1`, like Secure Enclave claims. The gateway verifies them as `L0`
until hardware attestation is supported. Real TPM signing is unverified on hosted CI.
See [platform support](docs/platform-support.md#key-protection) for the test limits.
For full uninstall, run `open-pact-client --home <home> uninstall` for each home. It lists the job that runs as you, the device key and the client files, and removes them in the right order after one approval. It never elevates and does not touch a SYSTEM job: IT removes that before the package is uninstalled, because the package uninstall does not remove it. It prints the package-manager command that removes the package and does not run it; run that command after `uninstall`. To do the steps by hand, remove the schedule first (for a Windows SYSTEM job, the task of each home only, as [Stop the scheduled claims](docs/client.md#stop-the-scheduled-claims-and-remove-the-client) describes, skipping its last step), then run `open-pact-client --home <home> delete-device-key` for each home, then uninstall the package and delete the home.
Schedule removal keeps the device key. Key deletion removes the persisted CNG key, its marker, and any software device key file.
On Windows, run key deletion as the user who created the key or as SYSTEM. A different administrator has no explicit key access.
Windows CI checks creator deletion after removal of administrator membership, SYSTEM deletion, and refusal for a different administrator through the software CNG provider.
TPM hardware deletion remains unverified on hosted runners. Marker write and ACL failures stop join without software fallback.

## Log-clearing output

`log_cleared` uses `output = { timestamp = true, nullable = true, values = ["n/a"] }`.
A successful read returns the last clearing time as an RFC 3339 UTC string ending in `Z`.
JSON null means both Windows logs were readable and contain no retained clearing event.
The string `"unknown"` means the read failed. The string `"n/a"` means the check does not apply.
A TOML requirement uses `windows = "null"` to accept JSON null. It does not accept the string `"null"`.
Any timestamp fails that requirement. Claims retain actual JSON null through serialization.
These results describe retained log history. They cannot prove that a log was never cleared.
