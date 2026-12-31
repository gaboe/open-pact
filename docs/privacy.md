# Privacy policy

Last changed: 2026-12-31.

This policy covers the open-pact client (the `open-pact-client` command line), both desktop apps (`open-pact` and `open-pact-admin`) and the gateway software. It describes the releases of the [gaboe/open-pact](https://github.com/gaboe/open-pact) repository. A build from a fork can differ. open-pact is a proof of concept, not for production.

## Who is responsible

The open-pact project publishes software. It runs no gateway. It receives no claims, keys or telemetry from users.

You join the gateway of a company. That company is the data controller. It decides which settings your device reports, how long it keeps the claims and who receives them. The manifest that the company signs names the controller in `data_controller`.

## What stays on your device

- Private keys. The client makes a device key, an owner key and a VPN key. It sends their public keys and signatures, never a private key. The owner key and the VPN key are files. [Security](#security) says where the device key is.
- The claim log, `claims.jsonl`. It holds every claim that the client sent and every answer, byte for byte. The client does not delete entries from it.
- The reasons behind a failed check, such as the name of a browser profile. The client never signs or sends them.
- The other client files, such as the signed manifest and the VPN certificate. [The file table in the README](../README.md#run) lists them.
- The settings of the desktop apps, such as the language, in `open-pact-app/settings.json` in the configuration folder of your operating system.

## What the client sends to the company gateway

| When | What the client sends |
| --- | --- |
| Join, before you sign | Requests for public data of the gateway, such as the manifest and the log key. They hold no data about your device. |
| Join, when you sign | The manifest with the company signature, your owner public key and your signature on the manifest, the device public key, the invitation code, and a signature of the owner key and of the device key on the enrolment. |
| Join, while you wait for approval | Signed requests for the state of your device and your log entries: the device pseudonym, the device public key, a one-time number and a signature. |
| Accept a changed manifest | The device pseudonym, the device public key, a one-time number, the hashes of the old and the new manifest, your owner public key and the signatures. |
| Check, by hand or by the scheduled job | Requests for the manifest and the log, and a signed request like the one above. Then the claim and the VPN certificate request. |
| `status --online`, the desktop app status, `log prove` and the history of the company rules | Requests for the manifest and the log. Requests about your device are signed, as above. |

The claim is signed with the device key. It holds these fields:

- the hash of the manifest
- the device pseudonym and the device public key
- a one-time number and the time
- the client version and the operating system
- the trust level that the client states
- whether the computer is a virtual machine, only if the manifest lists `virtualized` in `disclosed_metadata`
- the last log checkpoint that the client verified, only if the manifest lists `log_checkpoint`
- the hash of the VPN certificate request
- one result for each control that the manifest lists

A result is a word from a short list, a whole number, a time or nothing. [Controls by platform](controls.md) describes each control. For example, the browser check reads browser settings on your device, but the claim holds only `on`, `off`, `unknown` or `n/a`.

The VPN certificate request holds the VPN public key, an empty subject and no attributes. If the gateway enforces another manifest than the one you signed, the client also sends the manifest that you signed.

These values identify your device or you:

- The device pseudonym. It is a hash of the device public key, and it stays the same while the device keeps that key.
- The device public key and your owner public key.
- The invitation code. The company can attach a note to the invitation, such as your name or your e-mail address. The gateway links that note to your device.
- The VPN certificate. It carries the device pseudonym.
- Your IP address, which every connection shows.

## What the gateway stores and can send on

The company runs the gateway. The gateway software stores these records:

- Claims. It stores each claim of an enrolled device that it evaluates, with its signature, the device pseudonym, the verified trust level, and the hash and end time of the VPN certificate. It stores denied claims too. It does not store a claim that holds a field the manifest does not allow.
- Device records: the pseudonym, your owner public key, your signatures, the state (pending, approved or revoked), the enrolment time, the time, result and reasons of the last claim, and the end of VPN access.
- Failing and missing controls of a device, with the time the failure started.
- Invitations: the note of the operator, the creation, expiry and use times, and the pseudonym of the device that used the invitation.
- A transparency log that only grows. A device entry holds a salted hash of the pseudonym, not the pseudonym. Other entries hold manifest hashes and deletion counts. Outside witnesses get log checkpoints and proofs, not the entries.

The company can use [Microsoft Entra ID sign-in](entra.md). Then the gateway also stores your account ID, e-mail address and name with the invitation, uses your e-mail address as the invitation note, and writes your e-mail address and account ID to its server log. The sign-in page sets a cookie in your browser.

The gateway uses your IP address to limit the number of requests. It keeps the address in memory and does not write it to its database or its log. Other equipment of the company, such as a proxy, can log it.

The company can turn on the [SIEM export](../README.md#siem-export). It is off by default. The gateway then sends events to a server or a file that the company chooses. A claim event holds the time, the device pseudonym, the invitation note, the manifest hash, the client version, the operating system, the trust levels, the verdict, the reasons and warnings, the end of access, and each control result with its status. Other events tell that a device was approved or revoked, stopped sending claims or sends them again.

The company's administrators can read the device records and the claims with the gateway commands and the `open-pact-admin` app. That app reaches the company gateway through `kubectl`.

## Other network connections

The client and the desktop apps also connect to these hosts. Your computer shows its IP address to each of them. GitHub, Apple and Microsoft handle it under their own privacy statements.

| Connection | What starts it | How to turn it off |
| --- | --- | --- |
| Update check: GitHub, for the latest release | `status --online` on an enrolled device. The desktop apps at start and every 24 hours, and from **Check for Updates**. The client app also each time it reads the status, for example every 15 minutes on the status screen. A Windows desktop app from Scoop reads the Scoop bucket on GitHub. | Set `OPEN_PACT_NO_UPDATE_CHECK=1` in the environment of the client or the app. |
| Release notes and release page: GitHub | You select **What's new**. | Do not select it. |
| Downloads: GitHub or your package manager | You select **Update** or **Install for the whole computer**, or you run an install or update command. | Do not start the update. |
| VPN probe: the addresses in the schedule of the signed manifest | The scheduled job at each wake, `status --online` and the desktop app status. | `schedule off` stops the job. A status read still probes. |
| `softwareupdate` on macOS, which asks Apple for pending updates | A check run, only if the manifest lists `antimalware_signature_age_days@2`. | It is part of that check. |
| Microsoft Entra ID sign-in, in your browser | You open the `/join` link of the company. | Do not open the link. Ask the company for an invitation instead. |

The client and the apps send no telemetry to the project.

## Subprocessors

The project uses no subprocessors, because it processes no user data. The company names its recipients in `claim_recipients` in the manifest.

## Security

- The client uses TLS (`https://`) for the gateway. It accepts plain `http://` only for a gateway on the same computer, or with the development flag `--insecure-dev`.
- The company signs the manifest. The device key signs each claim.
- The device key is in the Secure Enclave on a Mac or in the TPM on Windows where that is available. Windows needs a join as administrator for that. In other cases, including Linux, the device key is a software key in a file.
- The gateway encrypts stored claims with a key for each month. A key that the operator provides encrypts the month keys. The gateway does not encrypt device records and invitations in the same way.

open-pact is a proof of concept, not for production. It has no attestation: the gateway cannot verify that a claim comes from an unchanged client or from a hardware key.

## Retention and deletion

The manifest states how long the company keeps claims, in `claim_retention`. The gateway deletes each claim when this time ends. It runs the deletion every hour. It also deletes the key of a past month when no claim uses it.

The deletion of claims and month keys does not delete these:

- device records and failing control records
- invitations, with their notes and Entra ID data
- transparency log entries and server logs
- copies in a SIEM
- backups made earlier. A backup that holds a month key still lets the company read those claims.

The gateway software has no command that deletes a device record or an invitation. A revoked device keeps its records. Ask the company how long it keeps them.

A VPN certificate is not revoked. It ends on its own after 24 hours or less.

Files on your device stay until you remove them. [`uninstall`](client.md#remove-open-pact) removes the scheduled job that runs as you, the device key and the client files. It does not remove the program, the settings file of the desktop apps or files that you added. An administrator removes a Windows SYSTEM job.

## Your choices

- Read the manifest before you sign it. `join` shows it.
- Run `open-pact-client check --dry-run` on a joined device to see a claim. It sends no claim.
- Run `open-pact-client log show` to read what the client sent and what the gateway answered.
- Run `open-pact-client schedule off` to stop automatic sending. If you later accept a manifest that has a schedule, sending turns on again.
- Do not accept a changed manifest. The client then keeps to the controls of the manifest that you signed, and the gateway can deny access. Automatic sending continues until you turn it off.
- Run `open-pact-client uninstall` to remove the client data. It does not tell the company.
- Ask the company to revoke your device, or to answer a request about your data.

## Contact and changes

Ask questions about the software in the [GitHub issues](https://github.com/gaboe/open-pact/issues). Issues are public: put no personal data in them. Ask questions about your data to the controller that the manifest names.

The [Git history of this file](https://github.com/gaboe/open-pact/commits/main/docs/privacy.md) shows its changes.
