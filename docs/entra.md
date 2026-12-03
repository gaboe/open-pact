# Administer the Microsoft Entra ID sign-in

This guide is for the person who runs the gateway and the Microsoft Entra ID tenant. It covers the sign-in that people use to join: they open `https://<gateway>/join`, sign in with their company account, and the gateway gives them a one-time invitation that opens the desktop client. The manual `opi1:` invitation from `open-pact-gateway invite` still works for people without a tenant account.

Every value in this guide is fictional. The tenant is `00000000-0000-4000-8000-000000000001`, the application is `00000000-0000-4000-8000-000000000002` and the gateway is `https://pact.example.com`. Replace them with yours.

## How a join works

1. The person opens `https://pact.example.com/join`. The gateway stores a one-time login (state, nonce, PKCE verifier) for 10 minutes and redirects the browser to Microsoft. It also sets a cookie that ties the sign-in to that browser: `__Host-op_entra_state` on https, `op_entra_state` on http (for a test on localhost).
2. The person signs in. Microsoft redirects the browser to `https://pact.example.com/v1/entra/callback`.
3. The gateway exchanges the code for an ID token, checks the signature with the keys of your tenant, and checks the issuer, the application, the tenant, the nonce and the time window. A token that fails any check gets no invitation.
4. The gateway creates an invitation that lives 15 minutes and works once. Its note is the e-mail address of the person. The gateway also keeps the object ID, the e-mail address and the name of the account with the invitation.
5. The page shows a button that opens `open-pact://join?invitation=…`. The desktop client opens its join screen with the invitation filled in. The person still presses "Sign and join". If the app does not open, the page shows the invitation text and the command `open-pact-client join '<invitation>'`.
6. With `ENTRA_AUTO_APPROVE=true`, the gateway approves the device when it enrols. Without it, IT approves the device as for any invitation, unless `AUTO_APPROVE=true` approves every device.

## Set up

You need an account that may register applications in the tenant, and the Directory (tenant) ID.

### In the portal

1. Open the Microsoft Entra admin center, then Identity > Applications > App registrations > New registration.
2. Name: `open-pact gateway`. Supported account types: "Accounts in this organizational directory only" (single tenant).
3. Redirect URI: platform Web, value `https://pact.example.com/v1/entra/callback`. The value must equal the gateway `PUBLIC_URL` plus `/v1/entra/callback`.
4. Register. Copy the Application (client) ID and the Directory (tenant) ID from the Overview page.
5. Certificates & secrets > New client secret. Copy the secret value now. The portal shows it once. Write down the expiry date.
6. API permissions: Microsoft Graph, delegated permissions `openid`, `profile`, `email` and `User.Read`. "Grant admin consent" is optional while everyone may sign in: each person then agrees once at the first sign-in. It is required when you turn on "Assignment required?" (see "Limit who can join"), because a person cannot agree on their own then.

### With the az CLI

Save the permissions as `graph-permissions.json`. The IDs are Microsoft constants.

```json
[
  {
    "resourceAppId": "00000003-0000-0000-c000-000000000000",
    "resourceAccess": [
      { "id": "37f7f235-527c-4136-accd-4a02d197296e", "type": "Scope" },
      { "id": "14dad69e-099b-42c9-810b-d002981feec1", "type": "Scope" },
      { "id": "64a6cdd6-aab1-4aaf-94b8-3cc8405e90d0", "type": "Scope" },
      { "id": "e1fe6dd8-ba31-4d61-89e7-88639da4683d", "type": "Scope" }
    ]
  }
]
```

```sh
az login --tenant 00000000-0000-4000-8000-000000000001
az ad app create --display-name "open-pact gateway" --sign-in-audience AzureADMyOrg \
  --web-redirect-uris https://pact.example.com/v1/entra/callback \
  --required-resource-accesses @graph-permissions.json
az ad sp create --id <appId>
az ad app credential reset --id <appId> --display-name gateway-2026 --years 1
az ad app permission admin-consent --id <appId>
```

`az ad app create` prints `appId`, the client ID. `az ad sp create` creates the enterprise application that Assignment required (below) needs. `credential reset` prints the client secret once. `admin-consent` needs an administrator role. It is optional while everyone may sign in, and required for "Assignment required?".

### In the gateway

Store the secret in a Kubernetes Secret and set the Helm values:

```sh
kubectl create secret generic pact-entra --from-literal=client-secret='<the secret>'
```

```yaml
publicUrl: https://pact.example.com
entra:
  enabled: true
  tenantId: 00000000-0000-4000-8000-000000000001
  clientId: 00000000-0000-4000-8000-000000000002
  clientSecret:
    name: pact-entra
    key: client-secret
  autoApprove: false
```

Without Helm, set `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`, optionally `ENTRA_AUTO_APPROVE`, and `PUBLIC_URL`. `ENTRA_TENANT_ID` must be the GUID, not a domain name, because the token names the tenant by its GUID. `ENTRA_CLIENT_ID` must be a GUID too; the gateway lowercases it and trims spaces and a trailing newline from `ENTRA_CLIENT_SECRET`. `PUBLIC_URL` has no path, no query and no fragment: the routes sit at the root of the address. `ENTRA_AUTHORITY` defaults to `https://login.microsoftonline.com`. Set it for a sovereign cloud, for example `https://login.microsoftonline.us`. It must be an https address without a query or a fragment; only a loopback address (`localhost`, any `127.0.0.0/8` address, `::1`) may use http, for a test. `ENTRA_JOIN_MAX_PER_WINDOW` (default 1000) and `ENTRA_JOIN_WINDOW_SECS` (default 60) limit how many sign-ins one client address may start in a window. Behind an ingress that hides the client address, the limit counts all people together in each replica: keep `ENTRA_JOIN_MAX_PER_WINDOW` x (600 / `ENTRA_JOIN_WINDOW_SECS`) at 10,000 or more (1000 per 60 s) as a planning value, because the gateway holds 10,000 unfinished sign-ins for 10 minutes. Each replica keeps its own count. A gateway exposed directly, with no proxy, sees each client's own address and should use a lower `ENTRA_JOIN_MAX_PER_WINDOW`, for example 120 per 60 seconds with one replica. With Helm, set `entra.join.maxPerWindow` and `entra.join.windowSecs`; [Deploy with Helm](gateway.md#deploy-with-helm) explains the count. When only some of the three settings are present, or `PUBLIC_URL` is missing, the gateway refuses to start. When none is present, `/join` and the callback answer 404.

Check: open `https://pact.example.com/join`, sign in, and see the page with the "Open in open-pact" button. The gateway prints `Entra sign-in at https://pact.example.com/join for tenant …` at start.

## Rotate the client secret before it expires

A client secret expires. After that date every sign-in fails with AADSTS7000222 (the secret expired). AADSTS7000215 means the value is wrong. Rotate the secret before the expiry date.

See the expiry date:

```sh
az ad app credential list --id <appId> --query "[].{name:displayName,end:endDateTime,keyId:keyId}" -o table
```

The portal shows the same on Certificates & secrets. Then:

```sh
# 1. Create the new secret and keep the old one (--append).
az ad app credential reset --id <appId> --append --display-name gateway-2027 --years 1
# 2. Put the new value in the Kubernetes Secret.
kubectl create secret generic pact-entra --from-literal=client-secret='<new secret>' --dry-run=client -o yaml | kubectl apply -f -
# 3. Restart the gateway. It reads the secret at start.
kubectl rollout restart deploy/pact-gateway
# 4. Wait until every new pod is ready and the old pods are gone. Until then an old pod with the old secret can answer.
kubectl rollout status deploy/pact-gateway
# 5. Sign in once at https://pact.example.com/join.
# 6. Delete the old secret, only after steps 4 and 5 succeeded.
az ad app credential delete --id <appId> --key-id <old keyId>
```

## Add or change a gateway address

Each address needs its own redirect URI. `az ad app update --web-redirect-uris` replaces the whole list, so name every address:

```sh
az ad app update --id <appId> --web-redirect-uris https://pact.example.com/v1/entra/callback https://pact2.example.com/v1/entra/callback
```

Then set `publicUrl` (`PUBLIC_URL`) to the new address and roll out the gateway. The redirect URI that the gateway sends is always `PUBLIC_URL` plus `/v1/entra/callback`. Invitations that the gateway creates name `PUBLIC_URL` as the gateway, so a changed address needs a new invitation.

## Limit who can join

By default every account of the tenant can sign in. To limit it:

1. Entra admin center > Enterprise applications > open-pact gateway > Properties > "Assignment required?" = Yes. With the CLI: `az ad sp update --id <appId> --set appRoleAssignmentRequired=true`.
2. Grant admin consent: API permissions > "Grant admin consent", or `az ad app permission admin-consent --id <appId>`. With "Assignment required?" on, a person cannot agree to the permissions on their own, so an assigned person gets AADSTS65001 until you grant it.
3. Users and groups > Add user/group, and assign a group.

An account that is not assigned gets AADSTS50105 from Microsoft and never reaches the gateway. The exception is an account with the Global Administrator role: Microsoft lets it sign in without an assignment. Guest accounts of your tenant can sign in unless this setting excludes them.

## When someone leaves

Disabling the account in Entra stops new sign-ins at `/join`. It does not remove anything else:

- An invitation that the person already received stays valid until its 15 minutes end.
- A device that already joined keeps its access until you revoke it.

Revoke the device in open-pact. Find the note (the e-mail address of the person) and the pseudonym:

```sh
kubectl exec deploy/pact-gateway -- open-pact-gateway devices list
kubectl exec deploy/pact-gateway -- open-pact-gateway devices revoke 'pseudonym:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
```

After that, `/v1/claim` denies the device with "device revoked", and the device key cannot join again. Access that the device already holds ends when its current certificate expires.

## ENTRA_AUTO_APPROVE

With `ENTRA_AUTO_APPROVE=true` (Helm `entra.autoApprove`), the gateway approves a device at enrolment when its invitation came from an Entra sign-in. It writes the `device_approved` log entry and sends the SIEM event, as `AUTO_APPROVE` does. An invitation that IT created with `invite` stays pending while `AUTO_APPROVE=false`. `AUTO_APPROVE=true` still approves every device, whatever the invitation.

Keep it off when IT must see each device before it gets access, or when your tenant has guest or contractor accounts that must not get access without a review. The sign-in proves who the person is. It does not prove that the device is the person's own or that the person should have access. The manifest checks still decide each claim.

The admin app shows the state on its Devices screen. A line says whether the company sign-in is on, with the first 8 characters of the tenant and whether devices are approved automatically, and a button copies the join link. The admin app reads it from `status --json` (the `entra` field, see [docs/gateway.md](gateway.md)). The client secret is never shown.

## Check sign-ins

- At Microsoft: Entra admin center > Monitoring & health > Sign-in logs. Filter Application = `open-pact gateway`. Check "User sign-ins (non-interactive)" too if you look for token requests.
- At the gateway: `kubectl logs deploy/pact-gateway | grep 'entra join'`.

```text
entra join: invitation for alex.example@example.com (oid 00000000-0000-4000-8000-0000000000a1), expires 2026-11-30T12:15:00Z
entra join refused: state_cookie (the state is not the one of the browser cookie)
```

A refusal line has a reason code and a detail. The codes are `microsoft_error`, `state_cookie`, `state_unknown`, `state_expired`, `no_code`, `token_endpoint`, `token_unreachable`, `join_rate`, `too_many_logins`, `database` and `id_token_<reason>` (`malformed`, `algorithm`, `unknown_key`, `signature`, `issuer`, `audience`, `tenant`, `nonce`, `expired`, `not_yet_valid`, `no_user`). The detail holds the AADSTS code when Microsoft sent one. The log never holds the code, the client secret, a token or the invitation. The success line holds the e-mail address and object ID of the person, which are personal data: keep log retention in line with your rules.

## Troubleshoot

Microsoft shows these errors on its own page, or sends them to the callback, which shows the code.

| Code or text | Cause | Fix |
| --- | --- | --- |
| AADSTS50011 | The redirect URI is not registered, or differs from `PUBLIC_URL` plus `/v1/entra/callback` (scheme, host, path, or a trailing slash). | Add the exact URI to the app registration. |
| AADSTS700016 | Microsoft does not find the application in the tenant: wrong client ID or wrong tenant ID. | Compare `ENTRA_CLIENT_ID` and `ENTRA_TENANT_ID` with the Overview page. |
| AADSTS65001 | Consent is missing. | Grant admin consent on API permissions, or let the person agree at sign-in. |
| AADSTS7000215 | The client secret value is wrong. | Check the Kubernetes Secret for a secret ID instead of the value. Create a new secret and rotate. |
| AADSTS7000222 | The client secret expired. | Rotate the secret (see above). |
| AADSTS50105 | Assignment required is on and the account is not assigned. | Assign the person or a group. |
| AADSTS50020 | The account belongs to another tenant. | Sign in with a company account. |

Callback page texts:

| Page text | Cause |
| --- | --- |
| Microsoft did not sign you in: <code> | The person cancelled, or Microsoft refused. The code names the reason (an AADSTS code or a value such as `access_denied`). Without a code, the page says only "Microsoft did not sign you in." |
| Too many sign-ins were started from this address. Try again in a minute. | One client address passed `ENTRA_JOIN_MAX_PER_WINDOW`. |
| This sign-in did not start in this browser. Start again. | The state cookie is missing or differs, or the query has a repeated parameter: the person opened the callback in another browser, a browser blocks cookies, or a page tried to finish another sign-in. |
| This sign-in link was already used. Start again. | The person reloaded or went back to the callback page. |
| The sign-in took longer than 10 minutes. Start again. | The person was slow. |
| Microsoft refused the sign-in (<code>). | The token step failed. See the table above. |
| Microsoft did not answer. Try again. | The gateway cannot reach `login.microsoftonline.com`. Check the egress rules and DNS of the gateway pod. |
| Your account belongs to another organization. | The `tid` claim is not your tenant. Check `ENTRA_TENANT_ID`. |
| Microsoft's token is outside its time window. Check the clock of the gateway. | The clock of the gateway differs by more than 5 minutes. Fix time synchronization on the node. |
| The sign-in answer did not verify. | The token failed a check (see the `id_token_…` code in the log). Check `ENTRA_CLIENT_ID` and `ENTRA_AUTHORITY`. |
| Too many sign-ins are in progress. Try again in a few minutes. | The gateway holds 10,000 unfinished sign-ins. They expire after 10 minutes. |

`/join` answers 404 when the three `ENTRA_*` settings are not set. The browser shows a blank page: check that the gateway started with them.
