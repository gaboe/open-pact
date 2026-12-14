# open-pact-tear

A [Tear](https://github.com/anomalyco/tear) model test of the claim, gateway and certificate flow.
Test only: `publish = false`, its own Cargo workspace (the root workspace lists it in `exclude`), not in any release artifact, package or PR check.

## What it runs

One host, `sys`, with two real programs:

- the real gateway binary (`open-pact-gateway serve`, its own PostgreSQL database per trial), and
- the real client binary (`open-pact-client join`, `check`, `accept`), with a software device key in a temporary home.

A counting TCP proxy sits between every client and the gateway (it is the public URL of the gateway). It counts `POST /v1/claim` and `POST /v1/device/accept` and stamps the time of each claim, so the host knows which requests the gateway received and when it received them.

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
| all | `claim-answer-is-not-a-decision`, `claim-not-evaluated` | Only HTTP 200 with `accepted` or `accepted_with_warnings`, or HTTP 403 with `denied`, is a decision. A 5xx, a rate limit, a body without a status, or a refused nonce (the nonce of every claim is new) is a finding, never a denial. |
| I1 | `I1-certificate-ends-before-nearest-grace`, `I1-accepted-claim-has-certificate` | The end of the certificate (read from the certificate) never passes the nearest grace deadline of a failing control, the consent deadline, or `claim_max_age`. An accepted claim with time left under these limits has a certificate. |
| I2 | `I2-claim-after-grace-denied`, `I2-denied-inside-grace`, `I2-denied-claim-has-no-certificate` | A claim sent after the grace of a control that it still fails is denied and gets no certificate. A claim inside every running grace is not denied. |
| I3 | `I3-failure-kept-until-passing-value`, `I3-failure-start-kept`, `I3-passing-value-clears`, `I3-accept-drops-consent-start` | The failing list of `devices list --json` keeps a failure until a passing value, and a passing value clears it. The control that waits for the owner (`uptime_days`) is in the list from the first claim after the manifest change, with that start, and an accept drops it. |
| I4 | `I4-clean-claim-under-accepted-manifest-accepted`, `I4-accept-succeeds`, `I4-accept-reaches-gateway`, `I4-repeated-accept-same-answer`, `I4-repeated-accept-same-device` | A clean claim under the accepted manifest is accepted. Every `accept`, a repeat too, sends one `POST /v1/device/accept` to the gateway and gets the answer of the first one. |
| I5 | `I5-future-claim-refused`, `I5-future-claim-leaves-starts` | A claim 10 minutes ahead is refused (HTTP 403 `denied`) and the failing list is the same before and after. |
| I6 | `I6-client-shows-accepted-only-if-gateway-accepted`, `I6-no-certificate-without-acceptance` | After the real `check`, ACCEPTED in its output (whatever the exit code) means that this check sent a claim, the answer it kept is an acceptance, and the gateway decided that claim (`last_claim_at` not before the send) as accepted. |

The oracle holds only facts the contract states (a start per failing control, whether a known value was seen, the grace lengths of the manifest). Where the contract is not exact (an unknown that became a known failure) it uses the latest allowed deadline, so a finding is never a guess.

## Limits of pass 1

- The clock is moved by backdating stored starts. A bug in how the gateway reads its own clock is not covered.
- No `[schedule]` in the manifest: the real client installs no job, and the 2x interval limit of I1 is not exercised.
- I6 covers answers that arrive at once. Lost, delayed or reordered answers need a proxy between client and gateway (a later pass). A Rust host does not get Tear's socket control.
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
