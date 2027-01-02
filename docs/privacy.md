# Privacy policy

Last changed: 2027-01-02.

This policy covers the open-pact client (`open-pact-client`), the two desktop apps (`open-pact` and `open-pact-admin`), the macOS menu bar helper, the gateway and the witness software. It describes the releases of the [gaboe/open-pact](https://github.com/gaboe/open-pact) repository. A build from a fork can differ. open-pact is a proof of concept, not for production.

## Who is responsible

The open-pact project publishes software. The software sends no claims, keys or telemetry to the project. A company installs and runs its own gateway.

A claim is a signed report about the security settings of your device. The gateway uses claims to decide whether to issue a VPN certificate and to see when a device stops reporting.

The company signs a file called the manifest. It lists the results that your device reports and says how long the gateway keeps claims. It also names the recipients of claims that the company declares, and the data controller in `data_controller`.

## What stays on your device

- The client makes three private keys: a device key that signs claims, an owner key that signs the manifest, and a VPN key. The client never sends a private key. It sends only public keys and signatures. The client does not encrypt the owner key, the VPN key, a device key kept in a file, or the claim log. [Security](#security) says when the device key is in hardware.
- The claim log, `claims.jsonl`, keeps the exact bytes of the request and answer after the client reads the full answer. It also keeps the recording time, hashes of the request and answer, the HTTP status, the gateway address without its path and the device pseudonym (an identifier made from the device key). A lost or unreadable answer can leave no record of the send. The log can mark an answer as unverified. The client does not delete individual entries.
- The scheduled job keeps the last check results in `report-state.json` even when it sends no claim. The file can hold local explanations, whether the VPN probe succeeded and times of events. An explanation can name a browser profile. The job log, `schedule.log`, and its previous copy can also hold results and explanations. The claim contains no local explanations. The gateway makes its own reasons for its decision.
- The client keeps your choices and join progress in `device.json`. On macOS, the job can reuse a recent browser protection result from `web-protection.json` if managed settings alone do not decide the result. The client saves this result and its time when you run a check yourself, the gateway accepts the claim, and the client has verified the answer. On macOS, the client also keeps Apple's last clear answer about pending XProtect updates, with the installed XProtect version and the time of the query, in `xprotect-update.json`. This file is not sent.
- [The file table in the README](../README.md#run) lists the main client files, including the signed manifest and VPN certificate.
- The client app keeps its language, appearance, last seen version and menu bar choice in `open-pact-app/settings.json` in the configuration folder of your operating system. The macOS menu bar helper reads the local check status and saves your choice if you hide it.
- The admin app keeps its cluster context, namespace, `kubectl` path and appearance in `open-pact-admin/settings.json`. It keeps copies of earlier manifests in `open-pact-admin/backups` in the local data folder. Its Terminal view keeps commands, input and output in memory. An invitation command can print an invitation and its note. Copying from Terminal puts the copied text on the clipboard.
- On Windows, the desktop updater can keep update and restart status in `%LOCALAPPDATA%\open-pact`. An update result can include the version and error text. A restart record can include the version, recording time and Windows boot counter. An installation for the whole computer can leave an installer and a detailed installation log outside the client folder.

## What the client reads

On Windows, a check can read all the security settings that the client knows, even if the manifest lists only one control. A dry run (`check --dry-run`) reads the same settings. [Controls by platform](controls.md) describes them.

A job that runs as Windows SYSTEM can read the browser settings of every regular user profile, including profiles of people who are signed out. To find those settings, it reads profile paths and Windows account identifiers. It can read screen saver and PowerShell settings of signed-in users. The work account check uses the person at the console. SYSTEM is the default when you first join from an administrator prompt and have made no choice about how the job runs.

A result can reflect another person's settings. Tell the other people who use this computer about these checks. The claim contains only results that the signed manifest allows. It contains no profile names or account identifiers from these checks.

On macOS, a browser protection check you run can read your browser profiles. The scheduled job reads managed settings and can reuse the [saved browser result](#what-stays-on-your-device).

On Linux, a check can read your browser profiles. This includes a check by the scheduled job.

The scheduled job also looks for detections by Windows Defender or ClamAV on Linux and for clearing of the Windows Security log. It looks for these events even if the manifest lists no control for them.

## What the client sends to the company gateway

When you join, you approve a first claim. The join wizard can send it after the company approves the device, even if you turned automatic sending off. The client app can also check and send a claim after you accept changed rules or run a fix. If a Windows SYSTEM job is active, the app asks that job to check. The job then sends a claim only when the schedule allows it. On macOS, **Check now** in the menu bar checks the computer and can send a claim.

Automatic sending follows the schedule in the manifest that you signed. The scheduled job sends a claim when the interval in the schedule has passed. Some schedules also send a claim when the computer connects to the VPN.

A new security event, a new failure, a control that passes again or removal of the local VPN certificate after a failure can trigger an extra claim when the schedule allows. The trigger does not add an event record to the claim.

The transparency log is a list of records on the gateway that only grows. A checkpoint is its signed state at one size. Witnesses are outside services that also sign checkpoints. A hash is a short fingerprint of some data.

| When | What the client sends |
| --- | --- |
| Join, before you sign | Requests for public data of the gateway, such as the manifest and the log key. They carry no device key or pseudonym. |
| Join, when you sign | The manifest with the company signature, your owner public key and your signature on the manifest, the device public key, the invitation code, and a signature of the owner key and of the device key on the enrolment. |
| Join, while you wait for approval | Signed requests for the state of your device and your log entries: the device pseudonym, the device public key, a one-time number and a signature. |
| Accept a changed manifest | The device pseudonym, the device public key, a one-time number, the hashes of the old and the new manifest, your owner public key and the signatures. |
| Check, by hand or by the scheduled job | Requests for the manifest and the log, and a signed request like the one above. If the check can send a claim, it sends the claim and the VPN certificate request. |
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

The gateway software stores these records.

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

- The device pseudonym, the control and the manifest.
- When a failure or a missing result started, and when the gateway last saw a missing result. A failure record can also hold the end of the grace period (time to fix the problem).
- Whether the result failed or was unknown, or whether your signed manifest does not yet allow the control.
- A separate record of when a control was first known to fail. It stays when you accept a changed manifest, until the gateway accepts a passing result.
- An accepted passing result removes the failure records of that control. A result that arrives removes the record that it was missing. Accepting changed rules can remove older registrations of your device and the records of controls that the earlier manifest did not collect.

**Activity records**

- The link to your invitation, the time of the last claim and whether the device has sent one.
- The limit for inactivity, when the device was marked inactive and a counter of these changes.

**Invitations and requests**

- The note of the operator, the hash of the invitation code, the creation, expiry and use times, and the pseudonym of the device that used it.
- One-time numbers that the gateway issued for requests. Each is valid for five minutes. The gateway removes it after use or after it expires.

**Transparency log and manifest history**

- Entries for enrolment, approval and revocation hold a hash made from the pseudonym and a random value from the enrolment. Each new enrolment has its own random value. An entry for accepting rules holds that device hash and the accepted manifest hash. A manifest publication records the manifest hash. A claim cleanup records deletion counts.
- Outside witnesses get checkpoints and proofs of how the log grew, not the entries. The gateway sends an approved device only its own entries and entries about manifests. A witness keeps its last checkpoints and the public log keys it trusts.
- Manifest versions: full text, hash, time, note of the administrator and whether the version is active.
- Signatures of witnesses, with the checkpoint and the time of receipt.

### Microsoft Entra ID sign-in

The company can use [Microsoft Entra ID sign-in](entra.md). Then:

- Your browser connects to the sign-in service, which is asked for your identity, profile and e-mail address. The company can set the service address. The default is Microsoft. The gateway sets a cookie with a random value to match the browser to the sign-in request. The cookie expires after ten minutes at most. A successful sign-in clears it.
- The gateway keeps the sign-in state, a one-time number, a verification value and the creation time in its database. It removes the record when it processes a callback with matching browser state and a sign-in code. A later sign-in removes records older than ten minutes.
- The gateway sends the sign-in service the sign-in code, its own application credentials, its return address and the verification value. It gets an identity token and can fetch the service's public signing keys.
- The gateway creates the invitation before you sign the manifest. It keeps your account ID, display name if supplied, and your sign-in name or e-mail address with the invitation. It prefers the sign-in name when the service supplies it. It uses up to 200 characters of that value as the invitation note. It writes up to 100 characters of that value and of the account ID to the server log. The success page shows the chosen value and the invitation.
- The invitation is valid for 15 minutes. Its data stays in the gateway after it expires, even if you never join.

**IP address and server logs**

The gateway counts requests for each IP address to limit one-time numbers, failed enrolments and Entra sign-ins. For most IPv6 addresses it counts for the network. It keeps the counts only in memory. An address can stay there until the gateway clears old counts to make space, or restarts. The gateway does not write the address to its database or log. A company proxy can see and log your original address.

Server logs include activity of the transparency log, details of sign-in problems and the expiry time of invitations. If the gateway cannot prepare a SIEM event after automatically approving a device, it logs a warning with the device pseudonym. If the company turns on the log of slow requests, it records the route, method, status class and duration.

### SIEM export

A SIEM is a system that collects security events. The company can turn on the [SIEM export](../README.md#siem-export). It is off by default. The gateway then writes events to a file or sends them over TLS to a syslog receiver (a log server) that the company chooses.

The company sets the export target separately from the manifest. The gateway does not check the target against `claim_recipients`. A SIEM file holds readable JSON outside the encryption for stored claims. On Unix, the company can allow a group to read the file. The exporter does not delete its copies.

When an enrolled device returns after a period of inactivity, a refused claim can still trigger a return event even if the gateway does not store or export the claim itself. The return event can include the invitation note.

| Event | What it holds |
| --- | --- |
| Claim | Time, device pseudonym, invitation note, manifest hash, client version, operating system, trust levels, verdict, reasons and warnings, end of access, each control result with its status, and grace deadlines, also for the minimum client version. |
| Device approved or revoked | New state, device pseudonym, time, invitation note if there is one, and the position of the entry in the log. |
| Device stopped sending claims or sends them again | New state, device pseudonym, time, invitation note if there is one, time of the last claim and a counter of these changes. |

**Administrators**

The administrators of the company can read the device records and the claims with the gateway commands and the `open-pact-admin` app. That app uses your `kubectl` credentials to contact the Kubernetes API (the management interface of the server cluster) of the selected cluster. It reads cluster and gateway information and runs gateway commands there. It can send invitation notes, device identifiers, claim filters, manifest text and change notes, and receive device and claim records.

## Other network connections

The client and the desktop apps also connect to these hosts. Your computer shows its IP address to each of them. GitHub, Apple and Microsoft handle it under their own privacy statements.

| Connection | What starts it | How to turn it off |
| --- | --- | --- |
| Update check: GitHub, for the latest release | `status --online` on an enrolled device can send the installed client version in a request header. When the client app reads status online, it can send its built-in client version the same way. The status screen can refresh every 15 minutes. The desktop apps also check at start and every 24 hours, and from **Check for Updates**. A Windows desktop app from Scoop reads the Scoop bucket on GitHub. | Set `OPEN_PACT_NO_UPDATE_CHECK=1` in the environment of the client or the app. |
| Release notes and release page: GitHub | You open the notes of an offered update, or follow the link to the release page. After an update, the app shows the notes that it includes. If it includes none, opening them opens the release page. | Do not open them. |
| Downloads: GitHub or your package manager | An app update can download an installer script and release files, or run the package manager. The Windows instructions for the system client download release files and Cosign (a signature checker) when you run them. The page after an Entra sign-in can link to a download site that the company sets. | Do not start the update or the download. |
| VPN probe: the addresses in the schedule of the signed manifest, to see whether the VPN is up. A host name can need a DNS lookup. With a server name, the client also sends that name and an HTTPS request. | The job can probe at each wake, including between claims and off the VPN. The job normally wakes every minute. Online status can also probe. | Turning off the scheduled job stops its probes. Online status can still probe. |
| `softwareupdate` on macOS, which asks Apple for pending updates | A check that you run or `check --dry-run`, each time. The scheduled job asks again only when it has no clear answer from the last 6 hours for the installed XProtect version. Only if the manifest lists `antimalware_signature_age_days@2`. | It is part of that check. |
| [Entra sign-in service](#microsoft-entra-id-sign-in), in your browser | You open the `/join` link of the company. | Do not open the link. Ask the company for an invitation instead. |
| Kubernetes API of the company, from the admin app | You use the admin app with a selected cluster. | Do not use the admin app. |

The client app can show a command that updates the Windows Defender signatures. The app does not run it. If you run it, Windows looks for new signatures online.

## Subprocessors

The software sends no claims, device identifiers, keys or telemetry to the open-pact project, so the project uses no subprocessors for them. The company can use its own service providers, for example for hosting, sign-in or a [SIEM](#siem-export). The company declares who receives claims in `claim_recipients` in the manifest. The software does not check that this list is complete. [Other network connections](#other-network-connections) lists the services that your computer contacts directly.

## Security

- The client uses TLS (`https://`) for the gateway. It accepts plain `http://` only for a gateway on the same computer, or with the development flag `--insecure-dev`.
- The company signs the manifest. The device key signs each claim.
- The client reuses an existing device key. For a new key it normally uses the Secure Enclave on a Mac, or the TPM on Windows during a join as administrator. These are hardware key stores. Linux and `--software-key` use a key file. The client can also use a file when the hardware is not available. If a join plan calls for the TPM and the key cannot be made, that join stops.
- The gateway encrypts each stored claim and its identifying data with a key for the month in which the claim is due for deletion. The operator's key encrypts the month keys. The time of receipt, deletion deadline, key month and allowed or denied flag are outside this encryption, as are device records, invitations and [SIEM files](#siem-export).
- The Docker Compose demo uses a publicly known key if the operator sets no key. Keep real device data out of the demo.

open-pact has no attestation: the gateway cannot verify that a claim comes from an unchanged client or from a hardware key.

## Retention and deletion

The manifest states how long the company keeps claims, in `claim_retention`. The gateway sets the deletion deadline of a claim when it receives it, from the signed manifest. A cleanup every hour deletes claims past their deadline. It also deletes claims older than a shorter period in the current manifest of the gateway, and the key of a past month when no claim uses it.

This cleanup does not delete these:

- device records, activity records and records of failing and missing controls
- invitations, with their notes and Entra ID data
- transparency log entries, manifest versions, witness signatures and server logs
- SIEM files and copies in a SIEM
- backups made earlier. Backups can still hold claims and their encrypted month keys. Reading an encrypted claim also requires the operator's key. Older gateway versions stored claims without this encryption. Those copies can remain readable in earlier backups and database logs.

The gateway software has no command to erase a device record or an invitation on request. A revoked device keeps its records. Ask the company how long it keeps them.

Revoking a device stops new VPN certificates while it stays revoked. A certificate already issued can work until it expires, at most 24 hours after the gateway decided to issue it.

Most client files stay until you remove them or run `uninstall`. The client replaces old job logs. When `schedule off` succeeds for a job that runs as you, it removes the job's state and logs. The scheduled job can remove the VPN certificate and CA file after a control failure.

The Windows SYSTEM job keeps its state and log under `%ProgramData%\open-pact\system`. The account the job runs for can read its state. `uninstall` leaves the job and those files in place. Ask an administrator to follow the [Windows removal steps](windows-machine-install.md#remove-the-package) for the job and its files.

[`uninstall`](client.md#remove-open-pact) removes the scheduled job that runs as you and the macOS menu bar helper's job. It removes the device key and the client files it recognizes, including the claim log. These things stay:

- a Windows TPM key that your account cannot delete, and the file that names it. An account with permission can remove them.
- the program, and the settings and backups of the desktop apps
- Windows update and installation files outside the client folder
- files that you added

Run `open-pact-client uninstall --dry-run` to see the removal plan.

## Your choices

- Read the manifest before you sign it. Interactive `join` in a terminal shows the controller, the claim recipients and how long claims are kept, and gives you the path to the full manifest. The client app's join screen and `join --preview` do not show these three. Before you sign there, ask the company for the manifest, or open `/v1/manifest` at the gateway address in a browser.
- Run `open-pact-client check --dry-run` on a joined device to preview a claim. It does not send the claim or make a signed request about your device. It still requests the manifest and log data from the gateway, and it can start `softwareupdate` (see [Other network connections](#other-network-connections)).
- Run `open-pact-client log show` to read the decoded claims and recorded answers. For the full recorded request, including the VPN certificate request and any attached manifest, run `open-pact-client log show --json` and read `sends[].raw`.
- Run `open-pact-client schedule off` to stop automatic sending. For a Windows SYSTEM job, see the [removal steps above](#retention-and-deletion). After you finish joining, `accept` can turn scheduled sending back on if the manifest has a schedule and the job is installed successfully. This can happen even if the manifest did not change.
- Do not accept a changed manifest. The client then keeps to the controls of the manifest that you signed, your automatic-sending setting stays as it was, and the gateway can deny claims or access.
- Run `open-pact-client uninstall` to remove the client data. It does not tell the company.
- Ask the company to revoke your device, or to answer a request about your data.

## Contact and changes

Ask questions about the software in the [GitHub issues](https://github.com/gaboe/open-pact/issues). Issues are public: put no personal data in them. Ask questions about your data to the controller that the manifest names.

The [Git history of this file](https://github.com/gaboe/open-pact/commits/main/docs/privacy.md) shows its changes.
