# Privacy policy

Last changed: 2026-12-31.

This policy covers the open-pact client (the `open-pact-client` command line), both desktop apps (`open-pact` and `open-pact-admin`) and the gateway software. It describes the releases of the [gaboe/open-pact](https://github.com/gaboe/open-pact) repository. A build from a fork can differ. open-pact is a proof of concept, not for production.

## Who is responsible

The open-pact project publishes software. It runs no gateway. It receives no claims, keys or telemetry from users. A claim is a signed report about the security settings of your device.

You join the gateway of a company. That company is the data controller. It decides which settings your device reports, how long it keeps the claims and who receives them. These rules are in the manifest, a file that the company signs. The manifest names the controller in `data_controller`.

## What stays on your device

- Private keys. The client makes a device key, an owner key and a VPN key. It sends their public keys and signatures, never a private key. The owner key and the VPN key are files. [Security](#security) says where the device key is.
- The claim log, `claims.jsonl`. It keeps the exact bytes of a claim request and of the answer after the client reads the full answer. It also keeps the HTTP status, the origin of the gateway address and the device pseudonym (an identifier made from the device key). A lost or unreadable answer can leave no record of the send. The client does not delete entries from the log.
- The reasons behind a failed check, such as the name of a browser profile. The client never signs or sends them.
- The other client files, such as the signed manifest and the VPN certificate. [The file table in the README](../README.md#run) lists them.
- The settings of the client app, such as the language, in `open-pact-app/settings.json` in the configuration folder of your operating system.
- The settings of the admin app in `open-pact-admin/settings.json`: cluster context, namespace, `kubectl` path and appearance. The app also keeps copies of earlier manifests in `open-pact-admin/backups` in the local data folder.

## What the client sends to the company gateway

The transparency log is a list of records on the gateway that only grows. A checkpoint is its signed state at one size. Witnesses are outside services that also sign checkpoints. A hash is a short fingerprint of some data.

| When | What the client sends |
| --- | --- |
| Join, before you sign | Requests for public data of the gateway, such as the manifest and the log key. They carry no device key or pseudonym. |
| Join, when you sign | The manifest with the company signature, your owner public key and your signature on the manifest, the device public key, the invitation code, and a signature of the owner key and of the device key on the enrolment. |
| Join, while you wait for approval | Signed requests for the state of your device and your log entries: the device pseudonym, the device public key, a one-time number and a signature. |
| Accept a changed manifest | The device pseudonym, the device public key, a one-time number, the hashes of the old and the new manifest, your owner public key and the signatures. |
| Check, by hand or by the scheduled job | Requests for the manifest and the log, and a signed request like the one above. Then the claim and the VPN certificate request. |
| `status --online`, the desktop app status, `log prove` and the history of the company rules | Requests for the manifest and the log. Requests about your device are signed, as above. |

A request for the transparency log or for the history of the company rules can include the witness rules from your signed manifest. A request that proves that two checkpoints agree includes their sizes. Every connection shows your IP address.

The claim is signed with the device key. It holds these fields:

- the hash of the manifest
- the device pseudonym and the device public key
- a one-time number and the time
- the client version and the operating system
- the trust level that the client states
- whether the computer is a virtual machine, only if the manifest lists `virtualized` in `disclosed_metadata`
- the last log checkpoint that the client verified, only if the manifest lists `log_checkpoint`
- the hash of the VPN certificate request
- a result for each control (one security check) that the manifest lists, if the client has a value that the signed manifest allows. The client can leave a control out.

A result is a word from a short list, a whole number, a time or nothing. [Controls by platform](controls.md) describes each control. For example, the browser check reads browser settings on your device, but the claim holds only `on`, `off`, `unknown` or `n/a`.

The VPN certificate request holds the VPN public key, an empty subject and no attributes. If the gateway enforces another manifest than the one you signed, the client also sends the manifest that you signed.

These values identify your device or you:

- The device pseudonym. It is a hash of the device public key, and it stays the same while the device keeps that key.
- The device public key and your owner public key.
- The invitation code. The company can attach a note to the invitation, such as your name or your e-mail address. The gateway links that note to your device.
- The VPN certificate. Its name (common name) is the hexadecimal part of the device pseudonym. It also holds the VPN public key.
- Your IP address.

## What the gateway stores and can send on

The company runs the gateway. The gateway software stores these records.

**Claims**

- For an enrolled device whose claim reaches the storage step: the signed claim, the device pseudonym, the verified trust level, the time of receipt, the verdict (allowed or denied), the deletion deadline and the month of its encryption key. Denied claims can be among them.
- For an issued VPN certificate: its fingerprint and end time.
- The gateway does not store a claim that it refuses early, for example for a bad signature, or a claim that holds data the signed manifest does not allow. In the second case it records a general reason on the device record.

**Device records**

- The pseudonym, your owner public key, your signatures and the state (pending, approved or revoked).
- The enrolment time, a link to the hash of the invitation code and a random value (salt) for the log.
- The hash of the signed manifest, the hash of the enforced manifest and the deadline to accept it.
- The time, result, reasons and warnings of the last claim, and the end of VPN access.

**Failing and missing controls**

- The control and the manifest.
- When the failure or the missing result started, and when the gateway last saw it missing.
- The end of a grace period (time to fix the problem), and whether there was no result or a failing value.

**Activity records**

- The link to your invitation, the time of the last claim and whether the device has sent one.
- The limit for inactivity, when the device was marked inactive and a counter of these changes.

**Invitations and requests**

- The note of the operator, the hash of the invitation code, the creation, expiry and use times, and the pseudonym of the device that used it.
- One-time numbers that the gateway issued for requests. Each is valid for five minutes. The gateway removes it after use or after it expires.

**Transparency log and manifest history**

- The transparency log holds a salted hash of the pseudonym, not the pseudonym. An entry for an accepted manifest holds that value and the manifest hash. Other entries hold manifest hashes and deletion counts. Outside witnesses get checkpoints and proofs, not the entries.
- Manifest versions: full text, hash, time, note of the administrator and whether the version is active.
- Signatures of witnesses, with the checkpoint and the time of receipt.

**Microsoft Entra ID sign-in**

The company can use [Microsoft Entra ID sign-in](entra.md). Then:

- Your browser connects to Microsoft, which is asked for your identity, profile and e-mail address. The gateway sets a cookie in your browser.
- The gateway keeps the sign-in state, a one-time number, a verification value and the creation time in its database. It removes the record when it processes a callback with matching browser state and a sign-in code. A later sign-in removes records older than ten minutes.
- The gateway sends Microsoft the sign-in code, its own application credentials, its return address and the verification value, and gets an identity token. It can also fetch the public signing keys of Microsoft.
- The gateway keeps your account ID, display name if supplied, and your sign-in name or e-mail address with the invitation. It prefers the sign-in name when Microsoft supplies it. It uses up to 200 characters of that value as the invitation note. It writes up to 100 characters of that value and of the account ID to the server log. The success page shows the chosen value and the invitation.

**IP address and server logs**

The gateway uses the source address of the incoming connection to limit requests for one-time numbers, failed enrolments and Entra sign-ins. It keeps short-term counts in memory and groups ordinary IPv6 addresses by their network prefix. It does not write the address to its database or log. A proxy of the company can see and log your original address.

Server logs include activity of the transparency log, details of sign-in problems and the expiry time of invitations. If the gateway cannot prepare a SIEM event after automatically approving a device, it logs a warning with the device pseudonym. If the company turns on the log of slow requests, it records the route, method, status class and duration.

**SIEM export**

A SIEM is a system that collects security events. The company can turn on the [SIEM export](../README.md#siem-export). It is off by default. The gateway then writes events to a file or sends them over TLS to a syslog receiver (a log server) that the company chooses.

| Event | What it holds |
| --- | --- |
| Claim | Time, device pseudonym, invitation note, manifest hash, client version, operating system, trust levels, verdict, reasons and warnings, end of access, each control result with its status, and grace deadlines, also for the minimum client version. |
| Device approved or revoked | Device pseudonym, time, invitation note if there is one, and the position of the entry in the log. |
| Device stopped sending claims or sends them again | Device pseudonym, time, invitation note if there is one, time of the last claim and a counter of these changes. |

**Administrators**

The administrators of the company can read the device records and the claims with the gateway commands and the `open-pact-admin` app. That app uses your `kubectl` credentials to contact the Kubernetes API (the management interface of the server cluster) of the selected cluster. It reads cluster and gateway information and runs gateway commands there. It can send invitation notes, device identifiers, claim filters, manifest text and change notes, and receive device and claim records.

## Other network connections

The client and the desktop apps also connect to these hosts. Your computer shows its IP address to each of them. GitHub, Apple and Microsoft handle it under their own privacy statements.

| Connection | What starts it | How to turn it off |
| --- | --- | --- |
| Update check: GitHub, for the latest release | `status --online` on an enrolled device. The desktop apps at start and every 24 hours, and from **Check for Updates**. The client app also each time it reads the status, for example every 15 minutes on the status screen. A Windows desktop app from Scoop reads the Scoop bucket on GitHub. When the command-line client checks for an update, it sends its installed version to GitHub in the request header. | Set `OPEN_PACT_NO_UPDATE_CHECK=1` in the environment of the client or the app. |
| Release notes and release page: GitHub | You open the notes of an offered update, or follow the link to the release page. After an update, the app shows the notes that it includes. If it includes none, opening them opens the release page. | Do not open them. |
| Downloads: GitHub or your package manager | An app update can download an installer script and release files, or run the package manager. The Windows instructions for the system client download release files and Cosign (a signature checker) when you run them. The page after an Entra sign-in can link to a download site that the company sets. | Do not start the update or the download. |
| VPN probe: the addresses in the schedule of the signed manifest, to see whether the VPN is up. A host name can need a DNS lookup. With a server name, the client also sends that name and an HTTPS request. | When the signed manifest sets VPN probe addresses, the scheduled job and online status can probe them. | Turning off the scheduled job stops its probes. Online status can still probe. |
| `softwareupdate` on macOS, which asks Apple for pending updates | A check run or `check --dry-run`, only if the manifest lists `antimalware_signature_age_days@2`. | It is part of that check. |
| Microsoft Entra ID sign-in, in your browser | You open the `/join` link of the company. | Do not open the link. Ask the company for an invitation instead. |
| Kubernetes API of the company, from the admin app | You use the admin app with a selected cluster. | Do not use the admin app. |

The client and the apps send no telemetry to the project.

## Subprocessors

The project uses no subprocessors, because it processes no user data. The company names its recipients in `claim_recipients` in the manifest.

## Security

- The client uses TLS (`https://`) for the gateway. It accepts plain `http://` only for a gateway on the same computer, or with the development flag `--insecure-dev`.
- The company signs the manifest. The device key signs each claim.
- The client reuses an existing device key. For a new key it normally uses the Secure Enclave on a Mac, or the TPM on Windows during a join as administrator. These are hardware key stores. Linux and `--software-key` use a key file. The client can also use a file when the hardware is not available. If a join plan calls for the TPM and the key cannot be made, that join stops.
- The gateway encrypts each stored claim and its identifying data with a key for the month in which the claim is due for deletion. A key that the operator provides encrypts the month keys. The time of receipt, deletion deadline, key month and allowed or denied flag are not encrypted. Device records and invitations are not encrypted in this way.

open-pact is a proof of concept, not for production. It has no attestation: the gateway cannot verify that a claim comes from an unchanged client or from a hardware key.

## Retention and deletion

The manifest states how long the company keeps claims, in `claim_retention`. The gateway sets the deletion deadline of a claim when it receives it, from the signed manifest. A cleanup every hour deletes claims past their deadline. It also deletes claims older than a shorter period in the current manifest of the gateway, and the key of a past month when no claim uses it.

This cleanup does not delete these:

- device records, activity records and records of failing and missing controls
- invitations, with their notes and Entra ID data
- transparency log entries, manifest versions, witness signatures and server logs
- SIEM files and copies in a SIEM
- backups made earlier. Backups can still hold claims and their encrypted month keys. Reading an encrypted claim also requires the operator's key. Older gateway versions stored claims without this encryption. Those copies can remain readable in earlier backups and database logs.

The gateway software has no command that deletes a device record or an invitation. A revoked device keeps its records. Ask the company how long it keeps them.

Revoking a device stops new VPN certificates while it stays revoked. A certificate already issued can work until it expires, at most 24 hours after the gateway decided to issue it.

Most client files stay until you remove them or run `uninstall`. The client replaces old job logs. The scheduled job can remove the VPN certificate and CA file after a control failure. [`uninstall`](client.md#remove-open-pact) removes the scheduled job that runs as you, the device key and the client files that it recognizes, including the claim log. It does not remove the program, the settings and backups of the desktop apps, or files that you added. An administrator removes a Windows SYSTEM job.

## Your choices

- Read the manifest before you sign it. `join` shows it.
- Run `open-pact-client check --dry-run` on a joined device to preview a claim. It does not send the claim or make a signed request about your device. It still requests the manifest and log data from the gateway, and it can start `softwareupdate` (see [Other network connections](#other-network-connections)).
- Run `open-pact-client log show` to read what the client recorded of its sends and the answers.
- Run `open-pact-client schedule off` to stop automatic sending. For a Windows SYSTEM job, ask an administrator to follow the removal instructions that the command displays. If you later sign a new manifest that has a schedule, sending can turn on again once your join is complete and the scheduled job is ready.
- Do not accept a changed manifest. The client then keeps to the controls of the manifest that you signed, your automatic-sending setting stays as it was, and the gateway can deny claims or access.
- Run `open-pact-client uninstall` to remove the client data. It does not tell the company.
- Ask the company to revoke your device, or to answer a request about your data.

## Contact and changes

Ask questions about the software in the [GitHub issues](https://github.com/gaboe/open-pact/issues). Issues are public: put no personal data in them. Ask questions about your data to the controller that the manifest names.

The [Git history of this file](https://github.com/gaboe/open-pact/commits/main/docs/privacy.md) shows its changes.
