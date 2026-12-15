# Deploy and operate the gateway

This guide covers the gateway, PostgreSQL, manifest rollout, witness, and SIEM export. The repository is a proof of concept. Do not use the demo Compose secrets or the public demo witness key for a real service.

## Prepare the gateway

Use a PostgreSQL database, a stable HTTPS URL, and persistent storage. Keep PostgreSQL credentials and the key-encryption key outside the database. The gateway needs one 32-byte base64 key in `GATEWAY_KEK`. It encrypts the company signing key, log signing key, CA key, and stored claims in PostgreSQL. Keep a protected backup of the KEK outside the database backups. A wrong KEK prevents startup. KEK rotation is not supported.

Create a key with OpenSSL:

Store the output in a secret manager:

```sh
openssl rand -base64 32
```

The default Helm chart includes PostgreSQL. You can use an external database with `database.externalUrl`. Use a TLS ingress for the public URL. The chart enables ingress TLS by default.

## Deploy with Helm

Create a Kubernetes Secret for the KEK and one for the PostgreSQL password. The chart also accepts an existing PostgreSQL Secret.

```sh
kubectl create secret generic pact-gateway-kek --from-literal=kek="$(openssl rand -base64 32)"
helm upgrade --install pact deploy/helm/open-pact \
  --set image.repository=registry.example.org/open-pact/gateway \
  --set image.tag=0.2.0 \
  --set witness.image.repository=registry.example.org/open-pact/witness \
  --set witness.image.tag=0.2.0 \
  --set gateway.kekSecret.name=pact-gateway-kek \
  --set postgres.existingSecret=pact-postgres
```

Set `image.repository` and `image.tag` to the gateway image that you built or approved. Set `witness.image.repository` and `witness.image.tag` to the witness image. The chart defaults point to placeholder addresses. Set `postgres.password` instead of `postgres.existingSecret` only when your deployment system protects the value. Set `publicUrl` to the HTTPS address that clients will use. The chart writes that URL into invitations. Set `log.origin` to the public log name that you want clients to pin.

The chart refuses to render without a KEK Secret name and a password for its bundled PostgreSQL. To enforce your own manifest, provide the TOML file with `--set-file manifest=manifest.toml`. Helm puts it in a ConfigMap, mounts it at `/etc/open-pact/custom/manifest.toml`, sets `MANIFEST_PATH`, and restarts the gateway when the file changes.

Size the nonce limits for the fleet. `nonces.maxPerWindow` (chart default 3000; binary default 600) sets `NONCE_MAX_PER_WINDOW`. It counts per gateway process and per source address, so behind an ingress all devices share it: at least 2 x devices that run in one window (`nonces.windowSecs` sets `NONCE_WINDOW_SECS`, chart default 60 s) x 1.5. Count the peak runs in one window. Native IPv6 addresses in one /64 share one count. `nonces.maxOutstanding` (default 10000) sets `NONCE_MAX_OUTSTANDING`. It counts unexpired nonce rows in PostgreSQL, shared by every replica on the same database, and needs at least the unused nonces of 5 minutes. A run uses its nonces within seconds, but a burst of failing clients can fill it. At 3000 a minute, 15,000 requests fit in the 5-minute nonce life, so `maxOutstanding` can answer 503 first. A direct deployment sets these three variables itself. Docker Compose sets none of them, so it uses the binary defaults 600, 60 and 10000.

Size the Entra join limit the same way, when the Entra sign-in is on. `entra.join.maxPerWindow` (chart and binary default 1000) and `entra.join.windowSecs` (default 60 s) set `ENTRA_JOIN_MAX_PER_WINDOW` and `ENTRA_JOIN_WINDOW_SECS`. They count `GET /join` per gateway process and per source address, as the nonce limits do, so behind an ingress all people share one count per replica. Each replica keeps its own count. The 10-minute capacity, `maxPerWindow` x (600 / `windowSecs`), is a planning value: keep it at least the 10,000 unfinished sign-ins that the gateway holds (1000 per 60 s gives 10,000); a lower value lets one script that sends a few requests a second block every join. A gateway that sees each client's own address, because it is exposed directly with no proxy in front, can use a lower `maxPerWindow`, such as 120 per 60 seconds with one replica, so that one address cannot fill the 10,000 unfinished sign-ins. Native IPv6 addresses in one /64 share one count.

To run the local demo, use Docker Compose:

```sh
docker compose up -d --build
```

Compose uses `DEV_INSECURE_KEK=1`, a local HTTP URL, and a public demo witness seed. Use it only for a local demo. Do not expose that gateway or reuse its keys. `GATEWAY_PORT=8091 docker compose up -d` changes the host port.

## Sign and roll out a manifest

Write the manifest as TOML. Include the check IDs and output types that the client supports. Declare the required values, grace periods, `claim_retention`, `claim_recipients`, `data_controller`, and `disclosed_metadata`. The gateway signs and publishes the manifest. During `join`, the owner reviews it and signs its hash.

The gateway publishes the enforced manifest and appends its hash to the transparency log. A changed manifest has a new hash. To roll it out, set the new manifest and restart the gateway. Do not send new invitations. Do not approve devices again.

A device enrolled under an earlier manifest keeps its approval and keeps working. Updating the client is enough for it to send the manifest that its owner signed beside each claim. Accepting the new manifest is what moves the device to it. The device can hold one enrolment per manifest that its owner signed. The gateway judges a claim only under the enrolment in use: the one under the enforced manifest, or else the newest. A claim under another enrolment is denied. An accepted device keeps one enrolment. The gateway accepts that text only when its hash equals the hash stored for the device, so the operator does not keep earlier manifests in the configuration. The signed manifest decides what the claim may disclose and how long the gateway keeps it: `disclosed_metadata`, `claim_retention`, and `claim_recipients` stay those of the signed manifest. The new manifest decides the verdict. Every required control of the new manifest counts:

- A control that the signed manifest does not collect fails with its own `grace`. The grace starts at the first claim that needs the acceptance. A start from another cause does not count: a control that failed or reported `unknown` before, under the signed manifest, starts this grace again at that claim. Inside the grace, the claim is accepted with a warning that names the control, the time left, and `open-pact-client accept`. After the grace, the claim is denied and gets no VPN certificate. Every `accept`, a repeat of an earlier one too, ends this wait and drops its stored start, so the first failing value after it starts its own grace. The upgrade that adds migration 0018 restarts every running grace once: it deletes the stored starts, so the next claim that needs the acceptance starts each again. A claim that the gateway refuses before it judges the controls, for example a claim time more than 5 minutes in the future, saves and clears no start.
- A control that both manifests collect is judged by the new requirement. A tightened requirement fails with that control's own `grace`, like any other failing control.

The owner runs `open-pact-client accept`. The client shows the new manifest and its changes, and the owner and the device sign a statement that names both hashes and a gateway nonce. The gateway checks the signatures, the device key, and the owner key from enrolment. It then moves the device to the new hash and appends a `manifest_accepted` entry to the log. The device keeps its state: approved, pending, and revoked devices stay so. Its grace clocks move with it. An older client's claims are denied until the owner updates the client. The updated client sends its signed manifest and gets the warning. `accept` moves the device to the new manifest. A claim without a valid signed manifest text is denied without being stored, because the gateway cannot know its retention terms. If an acceptance stops after the gateway records it, `check` names `accept` again. Running `accept` again finishes the move, and the gateway answers the same.

To let devices send claims automatically, add a `[schedule.vpn]` table, a `[schedule.always]` table, or both to the manifest. `[schedule.vpn]` needs one or more addresses that connect only on the company VPN, such as the VPN gateway, as `probes` (each entry an `address` and an optional `name`), and an `interval`; devices check every `check` period (default `5m`) while one of them answers, send at once on connect or when a result gets worse or a failing control passes again, and at least every `interval`. `[schedule.always]` needs only an `interval`; devices send on any network. The client job wakes every minute and decides from the manifest what is due, so a manifest change sets the period without a new job. [docs/client.md](client.md#what-one-wake-does) lists every rule. The older flat form (`mode`, `vpn_probe`, `interval`) still works with its 0.7 meaning. The keys `probe` and `probe_name` of `[schedule.vpn]` still read, as one entry of `probes`. Clients and gateways from before `probes` reject a manifest that uses it, so upgrade the gateway and every client first. The table is part of the signed manifest, so the owner reads it before signing, and a change to it appears in the `accept` list of changes. When a new manifest changes the schedule, the owner reviews it in the `accept` list of changes and signs it; the job follows the new manifest at once and automatic sending stays on, with no `schedule on`. A device whose signed manifest had no `[schedule]` turns automatic sending on when the owner signs the manifest that adds it, as `join` does. A device whose owner or IT ran `schedule off` gets sending turned on again by the next `accept` of a manifest that has a `[schedule]`: signing the rules is the consent, and the review shows the schedule first. Anyone who can reach `GET /v1/manifest` can read the probe addresses, so choose addresses that are no secret. A manifest without `[schedule]` means devices send claims only by hand. Clients up to 0.4.9 reject a manifest that has a `[schedule]` table: `join` and `accept` fail on them with an unknown field error. Upgrade every client before you add `[schedule]` to the manifest. The gateway is the only server that receives claims; devices send no separate report.

The core library can validate whether a manifest change is a narrowing under the old owner signature. The client applies only the schedule rule, which marks a widened schedule in the `accept` list of changes so the owner sees it before signing. The owner signs every changed manifest with `accept`, without a new invitation or operator approval.

Review retention before each rollout. PostgreSQL stores encrypted claims until the manifest deadline. A backup can keep a deleted claim readable while it still contains the month key and the KEK. Expire database backups and WAL archives in line with the retention that owners accepted.

## Create invitations and approve devices

Create a one-time invitation on the gateway. Use a short lifetime and a fictional note that identifies the device without personal data. The note stays in the gateway database and is sent in SIEM events when a SIEM sink is configured. It is never in the transparency log.

```sh
kubectl exec deploy/pact-gateway -- open-pact-gateway invite \
  --url https://pact.example.com --ttl 72h --note "Example laptop"
```

The command prints an `opi1:` invitation. Give it to the device owner over a trusted channel. The invitation pins the gateway URL, company key fingerprint, and log key. Confirm the company fingerprint out of band.

The owner runs `open-pact-client join 'opi1:replace-with-invitation'`. The client displays the manifest and asks the owner to sign its hash. The gateway stores the device as pending. Approve the short device code that `join` prints:

```sh
kubectl exec deploy/pact-gateway -- open-pact-gateway devices list
kubectl exec deploy/pact-gateway -- open-pact-gateway devices approve 0123456789ab
```

Use `kubectl exec deploy/pact-gateway -- open-pact-gateway devices revoke 'pseudonym:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'` to revoke an enrolled device. `AUTO_APPROVE=true` approves each new device without IT review. Keep it false unless that behavior is intended.

### Read the gateway as JSON

An app can run these commands through `kubectl exec`. Each prints one JSON document on stdout. On a database or other error it prints `{"error": "<text>"}` and exits non-zero. A command line that does not parse, such as `--ttl invalid`, prints the same error document and exits 2.

```sh
kubectl exec deploy/pact-gateway -- open-pact-gateway devices list --json
kubectl exec deploy/pact-gateway -- open-pact-gateway invite --url https://pact.example.com --ttl 72h --note "Example laptop" --json
kubectl exec deploy/pact-gateway -- open-pact-gateway status --json
```

`devices list --json` prints an array with one object per enrolment, oldest first:

```json
[{"pseudonym": "pseudonym:0123…", "code": "0123456789ab", "state": "approved", "note": "Example laptop",
  "enrolled_at": "2026-11-02T10:00:00Z", "manifest_hash": "sha256:…",
  "last_claim_at": "2026-11-03T08:15:00Z", "last_result": "accepted_with_warnings",
  "last_reasons": ["os_patch_age_days = 40, <= 30 required, access ends in 24h"],
  "access_until": "2026-11-03T10:05:00Z", "standing": "in_grace",
  "failing": [{"control": "os_patch_age_days", "first_failed_at": "2026-11-03T08:15:00Z", "deadline": "2026-11-04T08:15:00Z"}]}]
```

`code` is the first 12 hex digits of the pseudonym, which `devices approve` takes. `note` is the invitation note, empty when there is none. `last_claim_at`, `last_result` and `last_reasons` are the gateway's decision on the last claim of this enrolment. `last_result` is `accepted`, `accepted_with_warnings` or `denied`. `last_reasons` holds the warnings of an accepted claim or the reasons of a denied one, and is empty for a clean accepted claim. A device that never sent a claim has `null` in `last_claim_at` and `last_result` and `[]` in `last_reasons`. The gateway writes them in the transaction that decides the claim, as plain columns of the `devices` table. `access_until` is the `last_access_until` column of this enrolment, in RFC 3339, and `null` when that column is null. `standing` is the standing of the device, with the values listed under `claims list`, derived when the command runs. A device with several enrolments has one `standing`, from its newest decision. A claim that carries data the manifest does not allow is not stored, and its reasons can quote that data, so its `last_reasons` is the one line "the claim disclosed more than the manifest allows". The gateway also writes `last_access_until`, the end of the certificate that the last claim got, in the same transaction. An accepted claim that got no certificate stores its own decision time, because its access ended at once. The column is null after a denial, and for an enrolment whose last claim the gateway decided before it kept this column; the next claim replaces that null. The standing does not read it. `claims list` and `claims show` do not read this column. They print the `certificate_not_after` of the stored claim as `access_until`.

`failing` lists the controls that fail on the manifest of this enrolment, oldest start first, and is `[]` when none fails. An old client under `min_client` is not listed: its deadline is the fixed `by` of the manifest, so the gateway stores no start for it. A control that the enforced manifest no longer has is left out. Each item has `control`, `first_failed_at` (RFC 3339, when the control began to fail, as the gateway holds it) and `deadline`. The `deadline` is the stored result of the last evaluation that updated the grace for this start: the time of that evaluation plus the grace that remained, where the grace is `unknown_grace` for an `unknown` value of a failure that never showed a known failing value, and the control's own `grace` otherwise (the gateway keeps that mark as a `known_failures` row of the device and control; a passing value clears it). It is `null` when the grace never ends. It is also `null` for a failure row that a gateway pod of an earlier version inserted during a rolling update, because that pod knows no grace end. A row that already existed keeps its end when such a pod writes it again, whatever the claim decided. The next claim that a new pod stores sets the end in both cases. It is also `null` for every control of a device whose last claim was denied, for any reason: access is already denied, so no grace is left. A control whose result the last claim did not report denies at once. It is listed even on its first miss, with the decision time of the claim that first missed it as `first_failed_at`, which is kept apart from the grace start. The decision time is the gateway's own clock when it decides the claim. The gateway stores that same value as `last_claim_at` and as the start of the miss, so the first miss and `last_claim_at` of that claim are equal. A control that was missing before the upgrade to the version that adds `failing` shows its start from the first claim after the upgrade. During the rolling update a list row can lag one claim behind the gateway's own decision: the next claim that a new pod stores corrects it. A miss that spans a claim an old pod handled restarts: an old pod does not record misses, so the list stops showing that miss as soon as the old pod stores the claim, and the next claim that a new pod stores starts the miss again at its own decision time. A claim that the gateway denies before evaluation, such as one from a device clock more than five minutes ahead, leaves the list as the last evaluated claim left it, because the gateway does not trust the content of a denied claim; the device's access is denied anyway. `first_failed_at` always holds a time.

The gateway keeps, per device, the enforced manifest hash and the consent deadline of the last evaluation, like `control_failures`; a newer claim, an accept or a manifest change replaces or hides it.

The text form of `devices list` prints one line per device. A device whose standing is `in_grace` or `non_compliant` gets one more line for each failing control, indented, with the time it began to fail and, when `deadline` has a value, the end of its grace: `    os_patch_age_days since 2026-11-03 08:15 UTC, grace ends 2026-11-04 08:15 UTC`.

`invite --json` prints `{"invitation": "opi1:…", "expires_at": "2026-11-05T10:00:00Z", "company_key_fingerprint": "sha256:…", "note": "Example laptop"}` and nothing on stderr.

`status --json` reads the manifest the same way `serve` does. The active database version takes precedence. Without one, the gateway reads `MANIFEST_PATH`, or the example manifest when that variable is unset. Status also reports `AUTO_APPROVE`:

```json
{"version": "<version>", "manifest_hash": "sha256:…", "manifest_source": "database", "manifest_version": 3, "auto_approve": false,
 "devices": {"pending": 1, "approved": 12, "revoked": 0}, "company_key_fingerprint": "sha256:…", "entra": null}
```

`manifest_source` is `database`, `file` for `MANIFEST_PATH`, or `builtin` for the image's example manifest. `manifest_version` is the active database version, or `null` for either file source. `devices` counts distinct pseudonyms per state. `entra` is `null` when the Microsoft Entra ID sign-in is off. When it is on, it holds `join_url` (the gateway address with `/join`), `tenant_id`, `client_id`, `auto_approve` (the `ENTRA_AUTO_APPROVE` setting alone), `approves_devices` (`true` when `AUTO_APPROVE` or `ENTRA_AUTO_APPROVE` is `true`, so the gateway approves a device that joins through Entra) and `client_secret`, which is always `"set"`: the secret itself is never printed. A `PUBLIC_URL` with a user name or a password is refused, so `join_url` never holds one. Without `--json`, `status` prints one more line: `entra off`, or `entra on: tenant <tenant_id>, auto approve <auto_approve>, join <join_url>`.

## Let people join with Microsoft Entra ID

With Microsoft Entra ID, people join through one company link, `https://<gateway>/join`, and IT needs no per-device invitation. The gateway signs the person in with the tenant (authorization code flow with PKCE, one tenant), creates a one-time invitation that lives 15 minutes, with the e-mail address of the person as its note, and shows a page whose button opens the desktop client through `open-pact://join?invitation=…`. The client then runs the usual join: manifest, owner signature, device key. The `opi1:` invitation from `invite` still works for people without a tenant account.

Both routes (`GET /join` and `GET /v1/entra/callback`) answer 404 unless `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID` and `ENTRA_CLIENT_SECRET` are set. `PUBLIC_URL` is then required, because the redirect URI is `PUBLIC_URL` plus `/v1/entra/callback`. `ENTRA_AUTHORITY` defaults to `https://login.microsoftonline.com`; set it for a sovereign cloud such as `https://login.microsoftonline.us`. `ENTRA_AUTO_APPROVE=true` approves each device whose invitation came from an Entra sign-in, without IT; manual invitations stay pending while `AUTO_APPROVE=false`, and the default is `false`.

`GATEWAY_DOWNLOAD_URL` is optional. Set it to an `https://` address of the page with the open-pact installers, for example a GitHub release page, such as `https://example.com/open-pact/releases`. When it is set, the page after sign-in first shows a "Download open-pact" button, then the "Open in open-pact" button for the invitation. Unset means no download section. A value that is not an `https://` address stops the gateway at start.

```yaml
entra:
  enabled: true
  tenantId: 00000000-0000-4000-8000-000000000001
  clientId: 00000000-0000-4000-8000-000000000002
  clientSecret: { name: pact-entra, key: client-secret }
  autoApprove: false
  downloadUrl: https://example.com/releases
```

With Helm, set the same address on the command line:

```sh
helm upgrade --install pact deploy/helm/open-pact -f gateway-values.yaml \
  --set-string entra.downloadUrl=https://example.com/releases
```

The Entra portal steps, secret rotation, access limits, offboarding and troubleshooting are in [docs/entra.md](entra.md).

## VPN certificate lifetime

An accepted claim gets a VPN client certificate. Its end is the earliest of these limits:

- Twice the send interval on the VPN. With both `[schedule.vpn]` and `[schedule.always]`, the shorter interval counts. The gateway uses the schedule of the manifest it enforces, never the one the device signed, so a shorter interval takes effect before the owner accepts the new manifest.
- `claim_max_age` of the enforced manifest.
- 24 hours.
- The nearest grace deadline of a failing control. A claim accepted with a warning gets a certificate that ends when the warned grace runs out.

A manifest without a schedule has no interval limit. A claim with no time left under these limits gets no certificate. The gateway fixes the end as one time from one clock reading, in whole seconds, so a certificate never ends after the grace deadline. It writes the end into the certificate, and it keeps the same end with the claim as `certificate_not_after`.

The gateway does not revoke a certificate before its end. A device that stops being compliant keeps VPN access until the certificate ends, and it gets no new certificate. A shorter `claim_max_age` shortens every certificate. How long a live tunnel stays up after its certificate ends depends on the VPN product, so check its re-authentication setting.

## Read results

IT can read what devices reported without a database client. Both commands only read. They open the stored claims with the KEK, so they need `GATEWAY_KEK` in the gateway container, and they add no HTTP route. With `--json` each prints one JSON document. On an error it prints `{"error": "<text>"}`. Usage errors, such as `--limit 0`, print the same error document and exit 2. Other errors exit 1. These commands never migrate the database. On a database older than this gateway they print an error that says to start the gateway once, and they write nothing.

```sh
kubectl exec deploy/pact-gateway -- open-pact-gateway claims list --json --device 0123456789ab --result warnings --limit 20
kubectl exec deploy/pact-gateway -- open-pact-gateway claims show 4812 --json
```

`claims list` prints the newest claims first. Every filter is optional and the filters combine:

- `--device` takes at least 8 hex digits of a device pseudonym, as `devices approve` does.
- `--result` is `accepted`, `warnings` or `denied`.
- `--since` is an RFC 3339 time. A claim received at that time is included.
- `--limit` is the number of claims to print: 100 by default, 1000 at most. The command stops reading after that many matches.

```json
{"claims": [{"id": 4812, "received_at": "2026-11-03T08:15:00Z", "device": "pseudonym:0123…",
             "device_note": "Example laptop", "manifest_hash": "sha256:…", "result": "warnings",
             "failed_controls": ["os_patch_age_days"], "access_until": "2026-11-03T10:05:00Z", "standing": "in_grace"}],
 "unreadable": 0}
```

`device_note` is the invitation note of the device, empty when it has none.

`access_until` is the end of the VPN certificate that this claim got, in RFC 3339. It is `null` for a denied claim, for a claim without a certificate, and for a claim stored before this version. It stays the claim's own end even after the device has a newer claim, and the standing does not depend on it.

`standing` describes the device when the command runs, so every claim of one device shows the same value. It is one of these values:

- `compliant`: the last claim was accepted with no failing control.
- `in_grace`: the last claim was accepted, and at least one control failed inside its grace at that decision.
- `non_compliant`: the last claim was denied.
- `inactive`: the last claim is older than the inactive threshold, or the device never claimed. An old verdict does not count, whatever it was. Without a schedule in the manifest, and without `INACTIVE_AFTER`, a device with a claim is never inactive. The inactive threshold is `INACTIVE_AFTER` when it is set. Otherwise it is twice the `[schedule.always]` interval, which covers every network. Without one, it is twice the VPN interval: a manifest with only a 55-minute VPN interval makes a device inactive after 110 minutes.

In requirement words, the values are compliant (vyhovujúce), in_grace (nesplnené, beží lehota), non_compliant (nevyhovujúce) and inactive (neaktívne). The certificate end does not change the standing. The values `current`, `lapsed`, `unknown`, `denied` and `silent` of earlier versions were replaced, and no alias keeps them.

`INACTIVE_AFTER` is an environment variable of the gateway. It sets the inactive threshold for `claims list`, `claims show`, `devices list`, `devices list --json` and the server's `inactive` events. It takes whole minutes or hours, such as `25h` or `90m`. `7d` is not accepted, so write `168h`. Unset keeps the rule above. An empty value, a value that does not parse, or a value that is not UTF-8 makes the command, and the server at start, fail with an error that names `INACTIVE_AFTER`.

The command derives the standing from the device's last decision and the clock. No job stores it, and no certificate is revoked for it. `failed_controls` lists the required controls that do not pass, inside their grace or not. `unreadable` counts the claims the command met that it cannot open, because retention deleted the key of their month. No filter applies to them.

`claims show <id>` prints one claim with every control of the manifest it was made under:

```json
{"id": 4812, "received_at": "2026-11-03T08:15:00Z", "device": "pseudonym:0123…", "device_note": "Example laptop",
 "manifest_hash": "sha256:…", "os": "linux", "client_version": "0.6.0", "trust_level": "L0", "result": "warnings",
 "access_until": "2026-11-03T10:05:00Z", "standing": "in_grace",
 "controls": [{"id": "os_patch_age_days", "value": 40, "required": "<= 30", "status": "fail", "grace": "1d",
               "first_failed_at": "2026-11-03T08:15:00Z", "deadline": "2026-11-04T08:15:00Z"}]}
```

`status` is `pass`, `fail`, `unknown` (the device reported `unknown`) or `not_required` (the manifest requires nothing for this OS). `grace` is the grace of a control that fails: its own, or `unknown_grace` for an `unknown` value of a failure that never showed a known failing value. `first_failed_at` is the start the gateway holds now for that control, and `deadline` is that start plus `grace`. Both are `null` when the control passes or the gateway holds no start. `value` is `null` when the claim has no value for the control.

The command finds the manifest by its hash in the stored versions, or in the manifest the process started with. When it finds neither, it cannot evaluate: `result` comes from the stored decision, every control has `"required": null` and `"status": "unknown"`, and `failed_controls` of `claims list` is empty. `result` is `null` for a claim that an early version stored with no decision. The result is derived from the stored decision and the claim's own manifest, so a claim that was accepted only because of a manifest the device had not accepted yet can show `accepted`. A claim shown for an id that does not exist, or whose month key retention deleted, prints an error and exits 1.

Without `--json`, both commands print a short table.

## Run a witness

A witness keeps its own Ed25519 key and latest checkpoint. Run it under a different operator and in a separate environment from the gateway. A witness run by the gateway operator cannot show that operator a conflicting log history.

Create the key with `open-pact-witness keygen`. Store the seed in a secret and the witness state on persistent storage. Add the witness name and verifier key to the manifest's `[log]` section. Set `witness_quorum` above half the witness count. Configure the gateway's `log.witnessUrls` to send checkpoints to the witness. Deploy the witness as a separate Helm release with `gateway.enabled=false`, `witness.enabled=true`, its key Secret, persistent storage, and confirmed `witness.logKeys`.

Set `witness.image.repository` and `witness.image.tag` to the witness image that you built or approved before you install this release. The chart defaults point to a placeholder address.

Generate the witness key on a trusted host. The command writes the private seed to `witness.key` and prints the verifier key for the manifest:

```sh
WITNESS_NAME=witness.example.org/w1 WITNESS_KEY_FILE=witness.key open-pact-witness keygen
kubectl create secret generic pact-witness-key --from-file=witness.key
helm upgrade --install pact-witness deploy/helm/open-pact \
  --set gateway.enabled=false \
  --set witness.enabled=true \
  --set witness.image.repository=registry.example.org/open-pact/witness \
  --set witness.image.tag=0.2.0 \
  --set witness.name=witness.example.org/w1 \
  --set witness.keySecret.name=pact-witness-key \
  --set 'witness.logKeys[0]=pact.example.com/log+<id>+<base64-key>'
```

Replace the verifier-key placeholder with the gateway key that you confirmed out of band. Add the witness verifier key and name to the owner's manifest before the owner signs it. Set `log.witnessUrls` in the gateway release to the witness service URL.

### What a reader gets

`GET /v1/log/checkpoint`, `POST /v1/log/mine` and `POST /v1/manifest/history` never answer 200 with a note that the client's policy would reject. When the gateway cannot get enough cosignatures in time, it answers 503 with `Retry-After: 5` and the client asks once more. The `reason` of that 503 (the JSON `reason` of `POST /v1/log/mine` and `POST /v1/manifest/history`, the text body of `GET /v1/log/checkpoint`) names one of three causes:

- `witness cosignatures are not available yet; retry`: the read finished but fewer than the quorum of fresh cosignatures were found before the deadline.
- `not enough fresh witness cosignatures for this checkpoint; retry`: every witness has stopped trying for this checkpoint, and the fresh cosignatures stored do not reach the quorum.
- `the log could not be read in time; retry`: reading the log did not finish before the deadline, or failed. This covers a database step and building the tree from its rows, including waiting for another reader that is building it.

The status and `Retry-After` are the same for all three. The client sends the policy it verifies with in `?policy=` (base64url JSON, at most 4 KiB). Without it the gateway uses the policy of the manifest it enforces. A policy that does not parse or validate gets 400.

A witness cosignature counts only when its time is inside the client's window: not older than `checkpoint_max_age` and not more than the client's skew allowance in the future. The gateway applies the same test with a 300 s margin on the age. The promise holds while the client's clock, at the moment it verifies, is 0 to 300 s ahead of the gateway's clock at the moment the gateway chose the note. A client clock behind the gateway's can reject a note the gateway chose; a client clock more than 300 s ahead can find it too old. A gateway clock that is more than a few minutes off also causes 503. Keep the gateway, witness and client clocks within a minute of true time.

`CHECKPOINT_WAIT_MS` sets how long a reader waits for witnesses (default 3000, allowed 500 to 3000). A reader's answer comes within that time plus the work of one candidate checkpoint. The 100 ms for a log of 1,000,000 entries is a measurement of the `one_candidate_cost` test on one machine, not a limit the gateway enforces. On `POST /v1/log/mine` and `POST /v1/manifest/history` the wait covers the choice of the checkpoint only: the nonce check, the enrolment lookup and the proof building come before or after it and are not in it. Each entry of `WITNESS_URLS` gets one owner task that sends every push in order. The gateway compares the URLs after it removes trailing slashes, so `https://w.example.org` and `https://w.example.org/` get one owner. Other spellings of one address, such as a different case or a default port, get two owners; write each URL one way. List only witnesses that your manifest names and whose operators agreed to receive checkpoints; the gateway never contacts an address from a client's policy.

Rollout: update the gateway before the clients. An older client sends no policy and gets the enforced manifest's policy. While devices still claim under an older manifest, keep the `WITNESS_URLS` of that manifest's witnesses: without an owner for them, a claim under the old policy can get a short note that the client rejects. A pod that still runs the old version keeps the old behavior until it is replaced.

Run one process per witness key and state file. Do not run the same key on two hosts. Back up the witness state. If it is lost, the witness can no longer prevent a gateway rollback from its last saved checkpoint.

## Export events to a SIEM

SIEM export is off by default. Choose one sink. The TLS syslog sink accepts `GATEWAY_SIEM_SYSLOG_URL=tls://siem.example.com:6514` and `GATEWAY_SIEM_CA=/path/to/ca.pem`. It requires an explicit port and a CA file. The receiver certificate must match the URL host. The file sink uses `GATEWAY_SIEM_FILE=/var/log/open-pact/events.jsonl` and requires an existing writable parent directory. Do not configure both sinks.

New Unix files use mode `0600` by default. The `GATEWAY_SIEM_FILE_MODE` setting accepts only `0600` or `0640`. Set it to `0640` before the gateway creates the file when a Wazuh reader needs group access. The process umask can remove group-read access. Add the gateway process to the Wazuh group. Grant that group read and execute access to the parent directory. For an existing file, change its group and mode yourself. For example, run `chgrp wazuh /var/log/open-pact/events.jsonl`. Then run `chmod g+r /var/log/open-pact/events.jsonl`. Keep the gateway as the only writer to this file.

For Helm, set `siem.enabled=true`, `siem.syslogUrl`, `siem.caSecret.name`, and `siem.retentionDays`. The Secret key defaults to `ca.pem`. The chart mounts the CA read-only. Restart the gateway after you change the CA Secret. The chart exposes `siem.fileMode`, but its built-in sink uses TLS. `fileMode` applies only to a separately configured file sink.

The gateway exports one event after each committed claim evaluation from an enrolled device. Events include allow and deny verdicts, including pending, approved, and revoked devices. Invalid claims and failed database commits produce no event. Events contain the pseudonym, manifest hash, OS, verdict, reasons, warnings, trust levels, and declared results. Each event also carries `access_until`, the end of the VPN certificate that the claim got, or `null` when the claim got none, and for each control with a declared result `status_<id>` and `deadline_<id>`, plus `access_ends`, the earliest end of grace. See the event schema in the README. They do not contain raw logs, keys, nonces, JWS values, certificate requests, certificates, or source addresses.

`devices approve` and `devices revoke` send one `device_state` event when they change a device, as the README describes. The CLI process needs the same `GATEWAY_SIEM_*` variables as the server. It waits at most 15 seconds and does not retry. When the send fails, the database change stands: the command prints a warning on stderr and exits 0. A command that changes nothing sends nothing. With `AUTO_APPROVE=true`, the server sends the `approved` event itself for each enrolment it approves, through its queued exporter. Each `approved` and `revoked` event carries `log_index`, the index of the log entry that recorded the change. Order one device's `device_state` events by it.

The server also sends `device_state` events `inactive` and `active`, through the same queued exporter. The table `device_activity` holds one row for each device that has an enrolment and has claimed, and no transaction deletes it. A row holds the time of the last claim decision, the inactive threshold of the manifest that claim was evaluated under (`INACTIVE_AFTER`, else the schedule), a flag when that manifest has no inactivity rule, the invitation that the note of the event comes from, the mark `inactive_reported_at`, and the counter `state_seq`. The row keeps no copy of the approval of the device. Every stored claim decision, accepted or denied, for any enrolment state, writes the row in its own transaction, with the clock of the database and the threshold of the manifest the claim was evaluated under. The first claim creates the row. When the device was marked inactive, the same transaction clears the mark and increments `state_seq`, and the server sends one `active` event after the commit. The state of the enrolment does not matter: a claim that a pending or revoked enrolment gets, or that the gateway refuses because of its manifest, also ends the silence, because the gateway stored it.

No writer of an approval keeps `device_activity` in step: `devices approve`, `devices revoke`, an enrolment, a manifest acceptance and a manifest activation do not write it, and a gateway start writes no approval state: it only fills the thresholds of the rows that migration 0015 wrote. The sweep reads the registrations (the table `devices`) themselves. Every gateway decides by the manifest it enforces for itself: the active database manifest version when there is one, else the file manifest it runs. No table keeps a copy of that hash, so no start or activation has to write one. During a rolling update between two file manifests each running pod sweeps by its own manifest, so for that window both can report: a device with an approved registration under each manifest gets its `inactive` event from the first pod to see it, and a device that has a registration under only one manifest is reported by the pod of that manifest. The `state_seq` of the device keeps the events in order and the SIEM drops a repeat. It ends when the last pod of the old manifest is gone. When the database activates a manifest version, every pod follows it within one run. Migration 0015 writes a row for every device that has a registration, with no threshold: its time is the newest of the times its registrations hold (for each registration the later of the claim time and the enrolment time), its note comes from the invitation of that registration, and it stores the manifest hash of that registration. It marks the device as not heard (`first_claim_seen` false) when none of its registrations has a claim time or an acceptance signature of the device, and the sweep leaves such a device alone until its first stored claim, so a device that never ran past its enrolment gets no `inactive` event. A gateway at start gives every row without a threshold one, in statements of at most 500 rows: the value of `INACTIVE_AFTER` when it is set; else the inactivity rule of the stored manifest version whose hash is the hash that the migration stored in the row, never the current hash of a registration (an acceptance changes that) and never the manifest file of the gateway, so a device that last claimed under a manifest with a 48 hour rule keeps that rule after the gateway enforces a manifest with a 2 hour rule, while the older version stays stored. A row whose manifest is not stored, or has no inactivity rule, keeps no threshold, and the sweep never marks it until a claim gives it one. A row that another transaction holds during the start is left for a later look: the start looks again at once, then waits one second between further looks, at most 10 waits for the whole start (all manifest hashes together), and then logs a warning and goes on, so the port opens after about 10 seconds at most. A later start gives such a row its threshold only when that replica gets the row lock and knows the threshold (`INACTIVE_AFTER`, or a stored manifest with an inactivity rule); the next claim of the device sets it in any case. The start writes no approval state and reads no stored claim. A claim time that only a sealed stored claim holds, because a manifest acceptance deleted the registration that had it, is not read: a device whose newest claim before the upgrade was made under a registration that an acceptance removed, and that has sent no claim since, has the time of its remaining registration, so it can be reported inactive earlier than its last claim says, by at most the time between that registration's time and that claim, until its next claim. That bound holds for the same threshold and the same clock, as the upgrade section states. These times come from the clock of the old gateway, so the first `inactive` event after the upgrade can also shift by the difference between that clock and the clock of the database. The enrolment time of a registration also comes from the clock of the database that stored it.

A task runs every 60 seconds, and every replica runs it. A run is a loop of statements, and each statement handles at most 50 devices. It selects up to 50 candidates without a lock, oldest claim first: a device that is approved and not revoked, registered under the manifest the gateway enforces, not marked yet, whose last claim, by the clock of the database, is older than its stored threshold. Then it runs one SQL statement in its own transaction. The statement locks exactly those rows of `device_activity` with `FOR UPDATE SKIP LOCKED` and, of each of those devices, the one registration under the enforced manifest with `FOR SHARE SKIP LOCKED`, so it locks at most 50 rows of each table and none of the older registrations of a device. In the same statement it tests the condition again on the rows it locked and marks the devices that still pass: it sets `inactive_reported_at` and increments `state_seq`. It then commits. The sweep reads no manifest document, and it takes no advisory lock. It never waits for a row, so a device that a claim holds is left for the next run. A claim, a revocation, an approval change or an acceptance that wants one of those at most 50 devices waits for that one statement, and then sees the rows as the statement left them. A change that committed before the lock is seen by the test again, so a device that claimed, or was revoked, after the selection is not marked. The next statement of the run goes on after the last candidate of the one before, even when it skipped some, and the run ends with a statement that selected fewer than 50 candidates, so a large backlog is marked in one run. After each statement the server sends one `inactive` event for each marked device. It reads the notes of the batch in one query with one time limit of 3 seconds: when the read fails or times out, the events go without the note and the marks stand. With several replicas, each device is reported once. A failure of a run is logged and the next run goes on. A marked row whose pseudonym is not in the format of a pseudonym has no event; one short warning per statement counts them. Without a threshold nothing is marked, and with no sink configured the mark still changes.

These two events have no `log_index`, because no log entry records them. Each carries `state_seq` and `last_claim_at`, and `time` is the time the database stored: the SIEM orders the `inactive` and `active` events of one device by `state_seq`, not by `time`. Delivery is as for every other event and has no acknowledgment. The queue is in memory, so a restart or a full queue can lose an `inactive` or `active` event. When a TLS connection closes after a full write, the exporter sends the item again, so an event can arrive twice, rarely. The SIEM uses `state_seq` to order the events and to drop a repeat, and a gap in `state_seq` shows a loss. The server reads `INACTIVE_AFTER` once, at start, like the commands, so a changed value needs a restart, and refuses to start when it is invalid or above 3650 days. The same limit holds for the threshold from the schedule of the manifest at start and at a manifest switch. A changed value of `INACTIVE_AFTER` or a changed `[schedule]` applies to a device with its next claim, because the row keeps the threshold of the claim. A device that sends a claim within one run after it passed the threshold can avoid the `inactive` event. When a manifest has no threshold, the next claim of a device that is already marked still clears the mark and sends `active`. A device that is not approved, is revoked, or has no registration under the enforced manifest gets no `inactive` event.

TLS output uses RFC 5424 syslog with RFC 5425 octet counting. File output is one JSON object per line. The queue holds at most 1024 events. It drops the oldest event on overflow and logs a change in the drop count once per minute. Check gateway logs for drop warnings. The metrics endpoint does not expose the drop count. The queue is in memory, so a restart loses queued events. Retries can create duplicate events. A successful TLS write does not confirm SIEM ingestion.

The sample Wazuh files are in [`deploy/wazuh`](../deploy/wazuh/README.md). For TLS syslog, install the rsyslog GnuTLS module. Place the receiver CA, certificate, and private key at the paths in [`rsyslog.conf`](../deploy/wazuh/rsyslog.conf). The sample authenticates the receiver to the gateway. It does not require a client certificate from the gateway. Restrict port 6514 to the gateway. Validate the receiver config with `rsyslogd -N1`. Give the JSON output file to a Wazuh agent with [`agent-localfile.xml`](../deploy/wazuh/agent-localfile.xml). For a direct file sink, set `GATEWAY_SIEM_FILE` on the gateway host. Grant the Wazuh agent group read access to the file. Do not send both sinks to the same file.

Install [`rules.xml`](../deploy/wazuh/rules.xml) in the Wazuh manager's local rules directory. Reserve rule IDs 100500 through 100507 or change them to avoid conflicts. The optional [`decoder.xml`](../deploy/wazuh/decoder.xml) shows a JSON decoder for a custom decoder chain. The rules use numeric control values. They do not match bucketed strings such as `gt_30d`. Test the rules with `/var/ossec/bin/wazuh-logtest` on the target manager. Test the receiver with `rsyslogd -N1`. The samples have not been tested against a live manager.

Set SIEM retention at least as short as `claim_retention`. `GATEWAY_SIEM_RETENTION_DAYS` logs a warning when the configured SIEM retention exceeds the manifest value. The gateway cannot enforce retention at the SIEM.

## Observe the gateway

Two switches show what the gateway does. Both are off in the binary. The Helm chart turns the slow-request log on at 1000 ms and leaves metrics off.

**Slow-request log.** Set `SLOW_REQUEST_MS` (Helm `gateway.slowRequestMs`) to a number of milliseconds. A request that takes longer queues one line for the diagnostic writer, which writes it to stderr, for example `slow_request route=/v1/claim method=POST status=2xx ms=1234`. At most one line goes out a second. A stalled stderr never delays a response: the queue holds 256 lines, and a line that finds it full is dropped and counted. The next line ends with `suppressed=N`, the count of slow requests left out. `0` or unset turns the log off. It needs no metrics listener.

**Metrics.** Set `METRICS_ADDR` to start a listener. Without it there is no listener and no registry. The timing layer runs when `METRICS_ADDR` or the slow-request log is set, and with neither no request is timed. The listener serves only `GET /metrics` in the Prometheus text format, on its own port. The public router has no `/metrics` route. These settings are required with `METRICS_ADDR`, and the gateway refuses to start without them:

| Setting | Meaning |
| --- | --- |
| `METRICS_TOKEN` | Bearer token, at least 32 visible ASCII characters, no spaces. Make one with `openssl rand -hex 32`. A blank, short or padded token refuses startup. |
| `METRICS_TLS_CERT`, `METRICS_TLS_KEY` | PEM files of the listener certificate and its key. A missing or unreadable file, or a key that does not fit the certificate, refuses startup. |

An address on a loopback IP (`127.0.0.1`, `::1`) may run without TLS. The token is still required. Any other address without a certificate refuses startup. A scrape without the token, or with a wrong one, gets 401. The gateway reads the token and the certificate at start, so a rotated one takes effect after a restart. Helm restarts the gateway when you change `metrics.rotation`.

The listener takes at most 16 connections at a time, and each one closes after its answer. A client must send its request headers within 5 seconds, and finish its TLS handshake within 5 seconds. A new connection waits up to 10 seconds for a free slot, then the listener drops it. Each connection gets 10 seconds in all, from accept to close, so a response that the client never reads frees its slot. `HEAD` and every other method except `GET` get 405 with `Allow: GET`.

For Helm, set `metrics.enabled=true`, `metrics.tokenSecret.name` (key `token`) and `metrics.tlsSecret.name` (a `kubernetes.io/tls` Secret, for example from cert-manager). The chart opens container port 9090, adds a separate ClusterIP Service `<release>-metrics` and keeps the port out of the Ingress. The certificate must be valid for `<release>-metrics.<namespace>.svc`. Set `metrics.networkPolicy.from` to limit the port to your Prometheus. Without it, every pod in the cluster can reach the metrics port. After each renewal of the certificate or the token, run `helm upgrade --set metrics.rotation=<new value>`. cert-manager renews the Secret without a restart, so the gateway keeps the old certificate until you change the value. Prometheus scrapes with `scheme: https`, `tls_config.ca_file`, `tls_config.server_name` and `authorization.credentials_file`.

What a scraper learns: request counts and latency per route, the pool size, and the log size, which the consistency route already shows. Nothing else leaves the pod. Labels come from fixed sets: `route` is the router's route template or `unmatched`, `method` is `GET`, `POST`, `HEAD` or `other`, `status` is `1xx` to `5xx`. No path, address, pseudonym, nonce or hash is in a label or in the slow-request log.

| Metric | Shows |
| --- | --- |
| `openpact_http_request_duration_seconds{route,method,status}` | Time inside the gateway until the handler answered |
| `openpact_http_requests_aborted_total{route,method}` | Requests whose handler stopped before it answered, for example when the client left |
| `openpact_nonce_lock_wait_seconds`, `openpact_nonce_issue_total{result}` | Wait for the nonce advisory lock; nonce requests as `issued`, `rate_limited` or `cap_reached` |
| `openpact_db_pool_connections{state}`, `openpact_db_pool_max` | Main pool use at scrape time |
| `openpact_db_read_pool_connections{state}`, `openpact_db_read_pool_max` | Read pool use at scrape time |
| `openpact_db_acquire_seconds{site}` | Wait for a pool connection at `conn`, `claim_tx`, `nonce_tx` and `other_tx`. A transaction site also covers its `BEGIN`. Queries on the pool itself acquire without a timer |
| `openpact_claim_stage_seconds{stage}` | Where a claim spends its time: `verify`, `nonce`, `tree`, `begin`, `lock`, `evaluate`, `certificate`, `store`, `commit`, `siem` (the SIEM submission), `checkpoint` (the checkpoint call alone) |
| `openpact_witness_push_seconds{result}` | One add-checkpoint call: `cosigned` (its signature verifies), `conflict`, `refused`, `invalid` (a 200 without a cosignature from a manifest witness key), `error` or `timeout` |
| `openpact_checkpoint_served_total{caller,result}` | Answers that held a checkpoint, by `checkpoint`, `mine`, `history`, `enroll` and `claim`; `not_yet` means fewer witness cosignatures than the manifest's quorum, `log_signed` means the manifest asks for none. A failed request is not counted |
| `openpact_log_size` | Entries in the log at the last read; `NaN` until the first read |
| `openpact_log_lines_dropped_total` | Diagnostic lines (slow requests, internal errors, the read routes and the witness owners) that were dropped because 256 lines already waited for the log writer. A request never waits for stderr. A graceful shutdown writes the queued lines first, for at most two seconds |

To compare gateway counts with another source, such as a proxy in front of the gateway, count the same thing. A handler completion is not a delivered response: a client that left, a timeout or a reset can lose the answer after the handler finished. Use `openpact_http_request_duration_seconds_count` by status class for the answers the gateway produced, `openpact_http_requests_aborted_total` for the handlers that never answered, and the proxy's upstream responses, read after traffic has drained, for what arrived. Accepted claims (`2xx` on `/v1/claim`) can exceed the claims a client verified and installed, because the client checks the answer after the gateway sent it.

## Back up and upgrade

Back up PostgreSQL, the KEK, the gateway deployment configuration, the manifest, and each witness state file. Restrict backup access as you restrict access to the live data. A PostgreSQL backup without the KEK cannot decrypt gateway secrets or claims. A backup with the KEK can expose claims until the backup expires.

Read the release notes before an upgrade. Back up the database, KEK, and witness state. Keep the KEK unchanged. The gateway migrates existing key rows to encrypted form when it first starts with a KEK. A wrong KEK stops startup. Do not start two witness processes with the same key and state. When upgrading an old witness that used a `.lock` file, stop it before starting the new version.

Upgrade the Helm release with the same release name and values file. Keep the KEK and database Secret names in that file:

```sh
helm upgrade --install pact deploy/helm/open-pact -f gateway-values.yaml
```

The upgrade that adds migration 0018 restarts every running grace once. A control that was missing before the upgrade to the version that lists `failing` shows its start from the first claim after the upgrade, and during the rollout a list row can lag one claim behind the gateway's decision (see `failing` under `devices list --json`). During the rollout, a `devices list` that starts in an old pod fails with `VersionMissing(15)`, the first migration version that the old pod does not know, because the database already holds migrations 0015 to 0017. Run it again after the rollout ends. The admin app calls the same command.

The chart restarts the gateway when the manifest changes. Confirm that the gateway is ready. Check the transparency checkpoint and SIEM delivery logs.

### Migration 0015 (device activity)

Migration 0015 adds the table `device_activity` for the SIEM events `inactive` and `active`, and writes a row of it for every device that has a registration. A rolling update is not supported for this step. An old gateway that still runs after the migration stores claims without writing the table, so the new gateway can read a claim time that is too old and send a wrong `inactive` event. Stop the old gateway first: scale it to zero and wait until its pods are gone, then upgrade, so the migration runs with no old gateway and the new one starts after it:

```sh
kubectl scale deployment/<release>-gateway --replicas=0
kubectl wait --for=delete pod -l app=<release>-gateway --timeout=10m
helm upgrade --install <release> deploy/helm/open-pact -f gateway-values.yaml
```

The migration writes one row for each device, from the newest time its registrations hold (for each registration the later of the claim time and the enrolment time), with no threshold. A device with no claim time and no acceptance signature in any registration is not reported until its first claim after the upgrade. The same holds for a device that enrolled under manifest A, first claimed under manifest B, and then accepted A again before the upgrade: that acceptance removed its registration under B, so the migration finds no claim time and no acceptance signature in the registration that is left, and the device is treated as never heard until its next claim. The first start of the new gateway gives those rows a threshold: `INACTIVE_AFTER` when it is set, else the inactivity rule of the stored manifest whose hash the migration stored in the row (see the sweep above); a row whose manifest is not stored keeps none and is not reported until its device claims. The gateway does not read the stored claims. A device whose newest claim before the upgrade was made under a registration that a manifest acceptance removed, and that has sent no claim since, has the time of its remaining registration, so it can be reported inactive earlier than its last claim says, by at most the time between that registration's time and that claim. This bound holds for the same threshold and the same clock: a claim time that comes from the clock of the old gateway can shift the first `inactive` event by the difference between that clock and the clock of the database, and a changed threshold (`INACTIVE_AFTER`, or the rule of the stored manifest) moves the moment by the difference of the two thresholds. The enrolment time comes from the PostgreSQL clock. Migration 0015 needs no long lock. A rolling update between two file manifests is the other case that changes the reports for a while: see the sweep above.

### Migration 0013 and its rollback

Migration 0013 adds two partial indexes on `log_entries`. The gateway runs it when it starts, before it opens its HTTP listener. The index build holds a lock that blocks log appends (enrolment, approval, purge, manifest publish) until the build ends. The migration waits at most 5 seconds for that lock. If a writer holds it longer, the migration fails and the gateway does not start.

A plain Helm upgrade is supported when the log has about 200,000 entries or fewer and no long transaction holds a lock on `log_entries`. The gate in `cargo xtask log-lookup-gate` ([source](../crates/xtask/src/log_lookup_gate.rs)) tests that size with appends running. It fails when the migration transaction takes 2 seconds or more, or when startup takes more than 5 seconds. The chart's liveness probe starts 10 seconds after the container starts. With the Kubernetes default period and failure threshold, the kubelet restarts a container that still does not answer about 30 seconds after it starts. A restart stops the build and rolls it back, so the next start builds again from the beginning.

For a larger log, or a database that writers keep busy, run the migration before the probes apply. A one-off Job runs the new image with the `status` command. Its environment and Secret references match the gateway container in the chart, so it reaches the same database. Save this manifest as `migrate-job.yaml`. Replace each `<...>` value with the value from the Deployment (`kubectl get deployment <release>-gateway -o yaml`):

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: <release>-migrate
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      # Copy imagePullSecrets from the Deployment when the chart sets them.
      imagePullSecrets: []
      containers:
        - name: migrate
          image: registry.example.com/open-pact-gateway:<new-tag>
          args: ["status", "--json"]
          env:
            - name: GATEWAY_KEK
              valueFrom:
                secretKeyRef:
                  name: <kek-secret>
                  key: <kek-key>
            - name: LISTEN_ADDR
              value: "0.0.0.0:8080"
            - name: LOG_ORIGIN
              value: "<log.origin>"
            - name: PUBLIC_URL
              value: "<public URL>"
            - name: AUTO_APPROVE
              value: "<autoApprove>"
            - name: WITNESS_URLS
              value: "<witness URLs, comma separated>"
            - name: NONCE_MAX_PER_WINDOW
              value: "<nonces.maxPerWindow>"
            - name: NONCE_WINDOW_SECS
              value: "<nonces.windowSecs>"
            - name: NONCE_MAX_OUTSTANDING
              value: "<nonces.maxOutstanding>"
            # Only with the chart PostgreSQL. Omit this entry and use the external URL when database.externalUrl is set.
            - name: PGPASSWORD
              valueFrom:
                secretKeyRef:
                  name: <database-secret>
                  key: <postgres-secret-key>
            - name: DATABASE_URL
              value: "<database URL, as the Deployment sets it>"
            # Add the SIEM entries and MANIFEST_PATH, with their volumes, when the release sets them.
```

Then run these commands. The Job reaches `Complete` only when its container exits 0:

```sh
kubectl scale deployment/<release>-gateway --replicas=0
kubectl wait --for=delete pod -l app=<release>-gateway --timeout=10m
kubectl apply -f migrate-job.yaml
kubectl wait --for=condition=complete job/<release>-migrate --timeout=10m
kubectl logs job/<release>-migrate
helm upgrade --install <release> deploy/helm/open-pact -f gateway-values.yaml --set image.tag=<new-tag>
```

With `backoffLimit: 0`, a failed Job does not retry, and it never reaches `Complete`, so the wait times out. Read the logs, and do not run `helm upgrade`. Run `kubectl delete job/<release>-migrate` before you run this block again, because `kubectl apply` cannot replace a Job that exists.

To go back to the gateway from before 0013, run these steps in order. They hold while 0013 is the newest applied migration. When the database also has migration 0014 (the Entra sign-in), the earlier gateway refuses version 14 as well, so the block of step 4 first undoes 0014; it checks `_sqlx_migrations` itself and skips that part on a database that has only 0013. Undoing 0014 drops the table `entra_logins` and the three `entra_*` columns of `invitations`, so the Entra account data of unused invitations is lost. Invitations and devices stay. Each new-image CLI command, such as `status`, `devices list` or `log entries`, and the migration Job migrate the database when they run. A step out of order lets one of them apply 0013 again after the rollback.

1. Pause the GitOps sync, each CI deploy, and each CronJob that can recreate a gateway pod or run a new-image gateway command. Keep them paused until step 6.
2. Scale the gateway to zero and wait for its pod to stop:

   ```sh
   kubectl scale deployment/<release>-gateway --replicas=0
   kubectl wait --for=delete pod -l app=<release>-gateway --timeout=10m
   ```

3. Check that no gateway pod and no active migration Job remain:

   ```sh
   kubectl get pods -l app=<release>-gateway
   kubectl get jobs
   ```

   The first command prints no pod. The second prints no `<release>-migrate` Job that is still active.

   Also stop or drain every run that can still start a new-image gateway command, such as a CI job already in progress or a standalone pod, and check that none of them runs. Step 4 must start only after the last of them has stopped.

4. Run this block against the gateway database with `psql`. It runs in one transaction, so a failure changes nothing. The `DO` part acts only when migration 0014 is recorded, so the same block fits a database that has 0014 and one that has only 0013:

   ```sql
   BEGIN;
   DO $$
   BEGIN
     IF EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = 14) THEN
       DROP TABLE entra_logins;
       ALTER TABLE invitations DROP COLUMN entra_oid, DROP COLUMN entra_email, DROP COLUMN entra_name;
       DELETE FROM _sqlx_migrations WHERE version = 14;
     END IF;
   END
   $$;
   DROP INDEX log_entries_commitment;
   DROP INDEX log_entries_manifest;
   DELETE FROM _sqlx_migrations WHERE version = 13;
   COMMIT;
   ```

5. Deploy the earlier image and keep it selected. The chart default tag is `latest`, so set the tag in the values file:

   ```sh
   helm upgrade --install <release> deploy/helm/open-pact -f gateway-values.yaml --set image.tag=<earlier-tag>
   ```

   The earlier gateway refuses a database that has version 13 or 14 applied, so run step 5 only after step 4. Keep `<earlier-tag>` in the values file until a planned upgrade. An upgrade that picks up the new image applies 0013 (and 0014) again.

6. Keep the GitOps sync paused until its desired state selects `<earlier-tag>`. Then resume it.

## Nonce durability and database connections

The gateway issues a nonce with `synchronous_commit = off`, so issuers do not wait for a disk flush while they hold the issue lock. A database crash can lose an issued nonce that the client has not used yet, from about the last 0.6 s of commits (three times the default `wal_writer_delay` of 200 ms). The lost nonce makes that claim run report a denial and end. The next run gets a fresh nonce; the client does not retry on its own.

The gateway consumes a nonce with `synchronous_commit` raised from `off` to `local`, so the primary flushes the consume to durable storage before the commit returns. A session that already sets `local`, `on` or `remote_apply` keeps that setting. This holds on a primary with `fsync` on and durable storage: a consumed nonce does not come back after a crash, and the flush also covers every earlier issue. The limit on outstanding nonces (`nonces.maxOutstanding`) stays exact, and a nonce works once.

Replication changes this. A crash of such a primary is covered as written. When you fail over to an asynchronous replica, the replica can be behind and can lose consumed nonces too. Replication durability depends on your synchronous standby configuration (`synchronous_standby_names`): use a synchronous standby for a highly available PostgreSQL when a replayed nonce matters to you.

Each gateway pod keeps up to `database.maxConnections` connections to PostgreSQL (`DATABASE_MAX_CONNECTIONS`, default 10). Keep the sum over all pods below the server's `max_connections`. A request that needs a connection waits while all of them are busy.

A second pool keeps reads alive when a write path stalls PostgreSQL and fills the main pool. It serves the tree reads and the cosignature reads of `GET /v1/log/checkpoint`, `POST /v1/log/mine` and `POST /v1/manifest/history`, and the tree read of the other routes: the claim, the consistency proof, the device checkpoint write and the home page. Everything else stays on the main pool: storing a new witness cosignature, and the nonce, approval and proof work of `POST /v1/log/mine` and `POST /v1/manifest/history`. So `mine` and `history` can still answer 503 when the main pool is full. The pool is opened on demand and keeps up to `database.readPoolConnections` connections (`READ_POOL_CONNECTIONS`, default 4; the gateway refuses to start with 0). Each gateway pod opens up to `DATABASE_MAX_CONNECTIONS` plus `READ_POOL_CONNECTIONS` connections, 14 with the defaults. Keep the sum over all pods below the server's `max_connections`.

## Read log entries

Log entries are private. The public `/v1/log/entries` and `/v1/log/proof/inclusion` routes return 404. An approved device uses `POST /v1/log/mine` to get its signed manifest and its own device entries with inclusion proofs. The log key, signed checkpoint and consistency proofs remain public. Witnesses receive checkpoints and consistency proofs by push; they do not download entries.

`POST /v1/manifest/history` gives an approved device the newest 100 stored manifest versions, without the admin note, with the `manifest_published` entry of each listed hash and the device's own entries, each with an inclusion proof against one checkpoint. A pending or revoked device gets the 403 of `POST /v1/log/mine`. A gateway without the route answers 404. A busy gateway answers 503 with `Retry-After: 5`, as `POST /v1/log/mine` does. The `created_at` of a version is the gateway's own time: the log entries carry no time, so the log proves the text only. The answer also carries `enforced`, the hash of the manifest this gateway instance holds in memory and enforces now, and `enforced_version`, the version number of the row it loaded for that manifest (left out when it has none, as after a start from the file manifest). It can differ from the `active` flag of the newest stored version for the seconds before the reload loads a new version. The log does not prove `enforced`: the client shows it as the gateway's statement.

Public consistency proofs expose leaf hashes for log changes. An outsider who polls checkpoints can count and time changes. The outsider can recognize manifest and retention-purge entries, then identify the remaining changes as device events. Salted commitments stop the outsider from linking a device event to a device. Entry contents remain private. Witnesses verify checkpoint consistency, and each approved device verifies its own entries.

Operators can read JSON lines directly from the database through `kubectl exec <gateway-pod> -- open-pact-gateway log entries --from 0 --limit 256`. Both flags are optional. Their defaults are 0 and 256. This command requires database access; it does not expose an HTTP route.

## Troubleshoot common failures

| Symptom | Check |
| --- | --- |
| Gateway will not start without a KEK | Set `GATEWAY_KEK` from the protected Secret. Do not enable `DEV_INSECURE_KEK` outside the local demo. |
| Gateway rejects the KEK | Restore the exact KEK that encrypted the database rows. The gateway does not replace unreadable keys. |
| Helm render fails | Set `gateway.kekSecret.name` and either `postgres.password` or `postgres.existingSecret`. |
| Client invitation uses the wrong URL | Set Helm `publicUrl` to the public HTTPS URL. Create a new invitation. |
| Device claim is denied while pending | Approve its device code with `open-pact-gateway devices approve`. |
| Device approval no longer applies | Enrol the device against the current manifest hash. Approve the device. |
| Witness rejects a checkpoint | Check the manifest witness key, quorum, witness state, and gateway `log.witnessUrls`. Keep one process per witness state. |
| SIEM export is disabled | Check gateway logs for invalid sink configuration. Configure one sink. Verify the CA or file path. |
| SIEM drop count increases | Restore receiver access. Inspect queue overflow. The in-memory queue cannot recover dropped events after restart. |
| Wazuh cannot read file events | Set `GATEWAY_SIEM_FILE_MODE=0640` before the gateway creates the file. Grant the Wazuh group access to the parent directory. Add the gateway process to that group. Add the Wazuh agent to that group. |

## Change the manifest without a redeploy

The gateway keeps manifest versions in PostgreSQL. An active database version takes precedence over the Helm manifest or MANIFEST_PATH. Running gateways load the active version within 10 seconds. Devices that signed an earlier manifest use the existing accept flow.

Use these four commands through kubectl. Replace the deployment name and version with your values. The set command reads the exact TOML text from stdin. It validates the manifest before it stores a version. The activate command restores a stored version.

```sh
kubectl exec -i deployment/open-pact-gateway -- open-pact-gateway manifest set --note "Policy update" --json < manifest.toml
kubectl exec deployment/open-pact-gateway -- open-pact-gateway manifest history --json
kubectl exec deployment/open-pact-gateway -- open-pact-gateway manifest get --version 1 > manifest-backup.toml
kubectl exec deployment/open-pact-gateway -- open-pact-gateway manifest activate 1 --json
```

Omit --version to get the active manifest. Save a local backup with manifest get before each change. The history includes the version, hash, creation time, note and active state. The set and activate replies include the version, manifest_hash and previous_hash. Use status --json to read manifest_source and manifest_version. The source is database, file or builtin. The version is null for a file or the example manifest.
