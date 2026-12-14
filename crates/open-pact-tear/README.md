# open-pact-tear

A [Tear](https://github.com/anomalyco/tear) model test of the claim, gateway and certificate flow.
Test only: `publish = false`, its own Cargo workspace (the root workspace lists it in `exclude`), not in any release artifact, package or PR check.

## What it runs

One host, `sys`, with two real programs:

- the real gateway binary (`open-pact-gateway serve`, its own PostgreSQL database per trial), and
- the real client binary (`open-pact-client join`, `check`, `accept`), with a software device key in a temporary home.

A TCP proxy sits between every client and the gateway (it is the public URL of the gateway). It cuts the HTTP traffic into requests and answers and writes each request down before its last byte reaches the gateway, and each answer before its last byte reaches the client. When an action ends, the host knows exactly which requests the gateway received (the body of every claim, so its values and manifest) and what it answered.

Every judgment rests on the gateway's own stored record of the claim that the proxy forwarded, read with the gateway's commands after the action: `claims list` and `claims show <id> --json` for the records newer than the newest one before the action, and `devices list --json` for the device. A claim and its record are tied by the claims table (the host reads the newest id before the action, so the records it reads are the ones this request stored) and by content (the manifest hash and every control value that the record holds must be those of the forwarded claim). The client's output and its copy of the answer are never a source: they only decide what the client printed.

Tear owns the action sequence. The actions:

| Action | Who does it | How |
| --- | --- | --- |
| `claim` (firewall, os_supported: pass, fail or unknown; or a claim time 10 minutes ahead) | the device | The host builds the claim with `open-pact-core` and signs it with the device key of the real join. The real client reads the values from the machine, which cannot fail on demand. |
| `check` | the device | The real client, with the values of this machine. |
| `advance` (1 h, 6 h, 25 h, 8.1 d) | the clock | Tear's clock advances. The host moves the gateway's clock by subtracting the same time from every stored start of a grace and the consent deadline, as the gateway's own tests do. |
| `change_manifest` | the operator | `open-pact-gateway manifest set` (adds the control `uptime_days`), then a gateway restart. |
| `accept` | the owner | The real client, `accept --yes`. A repeat first puts back `manifest.toml` and `enrolment.json` of the client from before its first accept, as an acceptance that stopped after the gateway recorded it leaves them (docs/gateway.md). Without that the client ends a repeat before it asks the gateway. |

## Invariants (docs/gateway.md)

| Id | Assertion names | Where it is judged |
| --- | --- | --- |
| all | `claim-answer-is-not-a-decision`, `claim-not-evaluated`, `claim-forwarded-once`, `claim-record-is-another-claim`, `claim-record-lists-the-manifest-controls`, `claim-answer-is-the-recorded-decision`, `claim-answer-is-readable-by-the-client`, `claims-list-row-is-the-record`, `claim-record-value-type` | Only HTTP 200 with `accepted` (also with warnings), or HTTP 403 with `denied`, is an answer to a claim: these are the two words the real client reads, so `accepted_with_warnings` as an answer status is a finding. The answer also has the fields the client needs (`accepted`: `warnings` and `ca_pem`; `denied`: `reasons`). The row of the claim in `claims list --json` (`received_at`, `manifest_hash`, `result`, `access_until`, `standing`) equals its `claims show` detail, and the detail has the id that was asked for. A control value keeps its type (number or text) in the detail. The gateway must also hold exactly one record of that claim (an enrolled device's claim is stored whatever the decision). A claim answered with no record was refused before the evaluation, whatever the answer says (a 403 `device not enrolled` too), and so is a refused nonce. The record must list exactly the controls of the manifest the claim names (a missing row fails). The decision of the model is the decision in the record, and the answer must say the same. |
| I1 | `I1-certificate-ends-after-decision`, `I1-certificate-ends-before-nearest-grace`, `I1-accepted-claim-has-certificate`, `I1-answer-certificate-is-the-recorded-one`, `I1-certificate-ends-at-earliest-limit`, `I1-certificate-ends-exactly-at-claim-max-age`, `I1-certificate-ends-at-the-stored-grace-end` | The end of the certificate (the record's `access_until`, and the certificate in the answer must end at the same time) is after the decision time of the record and is the earliest of the nearest grace deadline of a failing control (the model's, and the deadlines in the record), the consent deadline and `claim_max_age`: it never passes it and, within 2 s, never ends before it (the 2 s is the model's virtual clock against the stored starts). When `claim_max_age` alone is the limit, the end is exactly the decision time plus it, with no tolerance: the gateway cuts one clock reading to whole seconds. An accepted claim with time left under these limits has a certificate. The end is also exactly the earlier of `claim_max_age` and the nearest stored grace end of the device row. |
| I2 | `I2-claim-after-grace-denied`, `I2-denied-inside-grace`, `I2-denied-claim-has-no-certificate`, `I2-record-status-of-control`, `I2-record-deadline-of-control`, `I2-record-evaluates-control`, `I2-stored-deadline-of-control`, `I2-consent-grace-warns-with-the-control-and-time-left`, `I2-denied-claim-lists-no-grace-end`, `I2-record-requirement-of-control`, `I3-record-without-manifest-has-no-times` | A claim sent after the grace of a control that it still fails is recorded as denied and gets no certificate. A claim inside every running grace is not denied. The record holds each control as pass, fail or unknown as its value says, and the grace end of a failing control where the model puts it, in the record and in the stored `deadline` of `devices list --json`, which is never null for a failing control after an accepted claim and is null for every control after a denied one. Every row of the record is evaluated and holds the value that the claim sent. A passing row has no start and no deadline; a row with no manifest to evaluate against (the signed manifest is not stored) has the status `unknown`, no requirement, no start and no deadline. A row that is evaluated holds the requirement of the manifest (`firewall` on, `os_supported` yes, `uptime_days` <= 3650). A future claim still holds the status of every control. After a manifest change, an accepted claim inside the consent grace answers with a warning that names `uptime_days` as a whole word (`uptime_days is required by a new manifest that waits for your acceptance;`), the time left (the gateway's `Remaining` text) and `open-pact-client accept`. After a denial no control lists a grace end. |
| I3 | `I3-failing-list-has-one-row-per-manifest-control`, `I3-failure-kept-until-passing-value`, `I3-failure-start-kept`, `I3-passing-value-clears`, `I3-record-holds-start`, `I3-accept-drops-consent-start`, `I3-accept-keeps-value-failure` | The failing list of `devices list --json` lists each control once and only a control of the manifests; it and the record keep a failure, with its start, until a passing value, and a passing value clears it. The control that waits for the owner (`uptime_days`) is in the list from the first claim after the manifest change. An accept drops that wait and nothing else: a failing value of the same control keeps its start. |
| I4 | `I4-clean-claim-under-accepted-manifest-accepted`, `I4-accept-succeeds`, `I4-accept-reaches-gateway`, `I4-accept-answer`, `I4-accept-moves-device`, `I4-accept-answer-state`, `I4-accept-keeps-state-and-last-decision`, `I4-accept-keeps-other-failures`, `I4-accept-keeps-stored-deadlines`, `I4-accept-keeps-access-end`, `I4-accept-is-logged`, `I4-accept-log-entry-names-device-and-manifest`, `I4-repeated-accept-same-answer`, `I4-repeated-accept-same-state` | A clean claim under the accepted manifest is accepted. Every `accept`, a repeat too, sends one `POST /v1/device/accept` (counted by the proxy), gets `accepted` with the enforced manifest hash in the body (the proxy's copy of the body), and leaves the device stored on the enforced manifest (`devices list --json`, read before and after). The state in the answer is the stored state. Every accept, the first too, leaves the state, the last decision (result, time, `last_reasons` and `standing`), the end of the last certificate (`access_until`) and every failure but the wait for the owner as they were, with its start and its stored deadline, and the log (`log entries`) gets one `manifest_accepted` entry when the device moved and none for a repeat. The new entry holds the enforced manifest hash and the commitment of this device (the one of its `device_enrolled` entry). A repeat leaves the whole stored device as it was and gets the same body. |
| I5 | `I5-future-claim-refused`, `I5-future-claim-leaves-starts` | A claim 10 minutes ahead is evaluated (it has a record), recorded as denied with no certificate, and the failing list is the same before and after. |
| I6 | `I6-client-shows-accepted-only-if-gateway-accepted`, `I6-device-row-is-the-last-decision`, `I6-no-certificate-without-acceptance`, `I6-device-row-access-until-is-the-certificate-end`, `I6-device-row-reasons-are-the-answer`, `I6-standing-follows-the-last-decision` | After the real `check`, the word ACCEPTED on a line of its own in its output (whatever the exit code; a path that holds the word is not it) means that the proxy forwarded one claim during this check and the gateway recorded exactly that claim as accepted. After every claim the device row (`last_result`, `last_claim_at`) holds the decision of that claim (the exact word: `accepted`, `accepted_with_warnings` or `denied`, and exactly its time), `access_until` (the end of the certificate of the record, the decision time for an accepted claim with none, null after a denial), `last_reasons` (the `reasons` of a denied answer, the `warnings` of an accepted one; the field must be present, a denial has a reason and no text is blank) and `standing` (non_compliant, in_grace or compliant from the decision; the same on the record). When the real `check` sent a claim, the client shows ACCEPTED for an accepted answer and DENIED for a denied one; a client that fails to read the answer is a finding. One exception, backlog item (4): the gateway marks a clean claim that waits for the owner's acceptance as `accepted_with_warnings` in the device row and as `accepted` in the record. |

The oracle holds only facts the contract states (a start per failing control, whether a known value was seen, the grace lengths of the manifest). Where the contract is not exact (an unknown that became a known failure) it uses the latest allowed deadline, so a finding is never a guess. Every time it uses is a time that the gateway wrote (the record's decision time, a start, a deadline), so the tolerance is 2 s (the cut to whole seconds).

## Limits of pass 1

- The clock is moved by backdating stored starts. A bug in how the gateway reads its own clock is not covered.
- No `[schedule]` in the manifest: the real client installs no job, and the 2x interval limit of I1 is not exercised.
- I6 covers answers that arrive at once. The proxy now sees both directions, so a later pass can hold or cut an answer. A Rust host does not get Tear's socket control.
- Not covered, backlog for a product change (the gateway exposes nothing to read): (1) the identity of a stored claim: `claims show` could expose the claim nonce; (2) the stored signatures of an acceptance (`accept_owner_signature`, `accept_device_signature`): the log entry and the device row are checked, the signatures are not; (3) the fingerprint of the stored certificate: I1 compares only its end; (4) a product finding: for a clean claim that waits for the owner's acceptance, `claims show` says `accepted` and the device row says `accepted_with_warnings`; the two views of one decision should use one word. The model keeps the exception for this one case. A stranger process on the gateway port is detected: the readiness check needs the manifest and the company key of this trial's invitation.
- Fields of the docs that no oracle reads yet (pass 2): `note`, `code`, `pseudonym` and `enrolled_at` of the device row; `device_note`, `os`, `client_version`, `trust_level`, `grace` and `failed_controls` of `claims show` and `claims list`; `ca_pem` and `log_checkpoint` of the claim answer; the `inactive` standing (the manifest has no schedule). The full field list is in the record of fix round 5.
- A claim is tied to its record by the id watermark (the highest id of the list) and its content, not by a key: the gateway keeps no nonce or request hash next to the claim. A claim that the gateway stored twice is a finding; two different claims with the same manifest and values cannot be told apart if the gateway swapped their records.
- One device, one manifest change per trial; the accept can repeat.
- The replies carry times of the real clock, so `--twice` reports a divergence. A `--replay` token reproduces the action sequence.

## Run it

```sh
# 1. A throwaway PostgreSQL (fictional credentials). Remove it when you are done.
docker run -d --rm --label tear-model=1 --name tear-model-pg -e POSTGRES_USER=pact -e POSTGRES_PASSWORD=pact -e POSTGRES_DB=postgres -p 127.0.0.1::5432 postgres:17-alpine
# 2. The real programs (repository root).
cargo build -p open-pact-gateway -p open-pact-client
# 3. tear, at the revision below, once per machine.
cargo install --locked --git https://github.com/anomalyco/tear --rev d1cb093381c114b1cdd38c99385efd85478fdabc tear-cli
# 4. The model.
cd crates/open-pact-tear
TEAR_MODEL_PG=127.0.0.1:<port of docker port tear-model-pg 5432> \
OPEN_PACT_GATEWAY_BIN=<root>/target/debug/open-pact-gateway \
OPEN_PACT_CLIENT_BIN=<root>/target/debug/open-pact-client \
tear test Cargo.toml --runs 200
```

`.github/workflows/tear.yml` does the same by hand (`workflow_dispatch`, input `runs`). One run takes about 4 s, so 200 runs take about 13 minutes.

## Pinned revision

`tear-host` (Cargo.toml) and `tear-cli` (the install line above and the workflow) are both `anomalyco/tear` revision `d1cb093381c114b1cdd38c99385efd85478fdabc` (`tear 0.3.1`). Tear is days old: move the revision only on purpose and change all three places.
