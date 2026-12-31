# Changelog

## 1.5.2

### Fixed

- A very long run of spaces in a stylesheet read by `themeFromCss` and its siblings or in a `CAUTHY_KEY`, or of slashes in `basePath`, no longer keeps the process busy for seconds. All three come from the application itself, never from a visitor.
- The README and the warning of `requestHeader: 'warn'` send whoever still uses `cauthy-auth` in the browser to 0.44: 0.43 has an open redirect.

## 1.5.1

### Security

- **A person with a second step is asked for it after a mailed link or its code too.** Cauthy now answers `mfa_required` there, as it does to a password; earlier versions of this package answer `unavailable` (502) to it, and the person cannot get in by mail. Upgrade before Cauthy starts answering so. Screens made with `@cauthyhq/react` need 1.1.2.

## 1.5.0

### Added

- **`cloudflare: true`**, off by default: behind Cloudflare, the person's address is taken from `CF-Connecting-IP`, only when the last hop in `X-Forwarded-For` (what Express's `req.ip` and Fastify's `request.ip` say, in their adapters) is one of Cloudflare's. Turn it on only when the application cannot be reached around Cloudflare. `clientIp`, when given, still decides.

## 1.4.1

### Fixed

- **Invitations open the application's page on a key held by a system client.** On `CAUTHY_KEY`, when the key's client is not the one people sign in with (`sign_in_client_id`), `auth.system.members.add`, `auth.system.invite` and `auth.system.invitations` named the key's system client. That client has none of the application's addresses, so Cauthy refused the application's page and the link (mailed or answered with `deliver: false`) opened Cauthy's own. They now name the sign-in client, the same one the screens use.

## 1.4.0

### Added

- **Invitations the application mails itself**: `deliver: false` on `auth.system.members.add` and `auth.system.invite` makes Cauthy mail nothing and answer the link as `invitation: { url, expiresAt }` (when an account was made). The link is the one Cauthy's mail would have carried: the application's accept-invitation page (`acceptInviteUrl` / `CAUTHY_ACCEPT_INVITE_URL`) with its token, single use, seven days. Needs a Cauthy that knows `deliver` (answers `deliver_needs_system` to anything but an application's own token).
- **`auth.system.invitations`**: `link(userId)` issues a fresh link for an account that has no password yet, mailed by nobody; `resend(userId)` has Cauthy mail it again. Either way the link before stops working. Types `InvitationLink` and `InvitationDelivery` are exported.
- **`members.list` says who has not accepted yet**: `invited: true` for a member whose invitation was sent and not accepted (their `status` is `active` all along). Needs a Cauthy that lists it.

## 1.3.1

### Removed

- The startup refusal 1.3.0 gave a deploy still configured for a contract, and the `contract`, `keys`, `rootKey` and `rootKeyPrevious` option stubs: what is left of that configuration is ignored.
- `FakeCauthy` no longer answers a `contract` field on `GET /v1/connect/self`, as Cauthy does not.

## 1.3.0

Contracts are retired, and contract mode is removed (not deprecated): an application once connected by contract runs on its `CAUTHY_KEY` alone, and its people stay signed in. Protect sign-in with the **Protect sign-in** switches on the application's card in Cauthy's dashboard.

### Changed

- **On `CAUTHY_KEY`, people sign in through the client Cauthy names** (`sign_in_client_id` of `GET /v1/connect/self`, read at startup and every 5 minutes). An application once connected by contract has its key on the link's service client (`pact.<link>.service`) and its people, and their refresh tokens, on the link's sign-in client (`pact.<link>`): the authorize redirect, the code exchange, renewals, revocation, sign-out, the account page, the look and the hosted-page and invitation calls now go as that client. It is a public client: the key's assertion (`private_key_jwt`) proves the key's own client only, and the code exchange uses PKCE and carries the system's proof (`X-Cauthy-System-Token`). A renewal outside the handler waits for Cauthy's answer first, so a refresh token is never spent on the wrong client. When the two clients are the same, nothing changes.
- **The same key keeps every session**: a cookie sealed by 1.2.1 by contract on `CAUTHY_KEY` is read and renewed by 1.3 on the same key, without the `contract` option. `CAUTHY_KEY_PREVIOUS` still names the key's client.
- **`@cauthyhq/node/testing`**: `FakeCauthy.signInClients` (the key's client → the sign-in client `GET /v1/connect/self` names). The fake now binds a code to the client that asked for it and a refresh token to the client it was issued to, as Cauthy does.
- **"Keep me signed in" is the workspace's setting** (`persistent_sessions` of `GET /v1/auth/settings`, set with `PUT /v1/settings/auth`): `/methods.persistentSessions` follows it. `FakeCauthy` keeps it as a workspace setting and, as Cauthy does, refuses `allow_persistent_sessions` on a client with `400 persistent_sessions_moved`. The conformance script no longer passes the runner's ignored `--client-id`.

### Removed

- **Contract mode**: the `contract` option, `auth.pact` (its JWKS route at the contract's `jwks_url` path, `keys` and `status()`), and the SDK-side `require_verified_email` check of a link (Cauthy enforces the client's switch at the token endpoint).
- **The 1.1 way of contracts**: the contract root keys, the `keys` store and the `rootKey` / `rootKeyPrevious` options, including the read-only readers of 1.2 beside `CAUTHY_KEY`. Sessions sealed with the contract root key and not read during the 1.2 rotation window are no longer read. `CAUTHY_SECRET` beside `CAUTHY_KEY` is still read-only for the window.
- **Exports**: `readContract`, `failClosed`, `STANDARD_VARIABLES` and the types `ContractOptions`, `ResolvedContract`, `PactItem`, `PactStatus`, `CauthyPact`, `KeyStore`, `PactKeys`, `StoredKey`; the whole `@cauthyhq/node/keys` entry (`memoryKeyStore`, `postgresKeyStore`, `fileKeyStore`, `pactKeysTableSql`, `Query`); `Identity.contract`, `FakeCauthy.contract` and the `CauthyKeyReason` `key_contract_issuer`.

## 1.2.1

### Fixed

- **Moving to `CAUTHY_KEY`**: a session sealed with `CAUTHY_SECRET`, the contract root key or `CAUTHY_KEY_PREVIOUS` is sealed again with the key on the first request that reads it through the handler or an adapter (`GET <basePath>/session`, `req.cauthy()`, …), not only when its access token is renewed. A session read during the window now outlives the old secret's removal.
- the previous contract root key beside `CAUTHY_KEY` and the contract root key is read too: sessions sealed before a root rotation that was still open at the move stay readable. 1.2.0 read the current root only.
- A session cookie that no configured key opens is still cleared, and is now said once per process (`console.warn`), naming the secret to keep beside `CAUTHY_KEY` for the window.
- Covered end to end with the published packages: sessions signed in by `cauthy-auth` 0.41.0 and 0.42.0 (contract, the contract root key, `keys`) and by `@cauthyhq/node` 1.1.0 (`CAUTHY_SECRET`), read by 1.2 at `GET /api/id/session`, fresh and renewed.

## 1.2.0

One variable for every application: `CAUTHY_KEY`.

### Added

- **`CAUTHY_KEY`** (`key/cauthy-key.md` of the spec): Cauthy's address, the application's client and a 32-byte secret in one value, made by Cauthy's dashboard in the browser. `createCauthy()` reads it and nothing else: the session-cookie keys and an Ed25519 key are derived from it, the application authenticates with `private_key_jwt` (`EdDSA`) on every token and revoke call, never with a client secret, and asks Cauthy who it is (`GET /v1/connect/self`: workspace, system, addresses), revalidated every 5 minutes. The `key` option takes it in code.
- **Startup**: a damaged key throws `CauthyKeyError` at once with its reason (`key_format`, `key_version`, `key_checksum`, `key_issuer`, `key_client`, `key_secret`, `key_contract_issuer`, `key_previous_mismatch`), never the value. Cauthy unreachable: the server starts and `/api/auth/*` answers `503 unavailable` until Cauthy answers. Cauthy refusing the key: `503 misconfigured`, logged once with the `kid`. `auth.ready()` awaits the identity.
- **The redirect URI** comes from the request's origin when it is one of the application's addresses in Cauthy, else the only one; otherwise `400 unknown_origin`.
- **A contract on top of the key**: `createCauthy({ contract: { graph, system } })` with `CAUTHY_KEY` needs no key store and no table. The key proves the link's service client; the JWKS route publishes the key's Ed25519 public half (and the previous key's during a rotation). The key must name the graph's Cauthy.
- **`CAUTHY_KEY_PREVIOUS`** (`keyPrevious`) for rotations: its sessions are read, never written. `CAUTHY_SECRET` and the contract root key beside the key are read-only too while an application moves (one warning each); with the contract root key, a contract and `keys`, the old RS256 keys stay published beside the new one.
- **`createVerifierFromEnv()`**: a token verifier from `CAUTHY_KEY` alone (issuer, audience and workspace from Cauthy).
- `verifyWebhook` takes the issuer from `CAUTHY_KEY` when it is set.
- `parseKey`, `composeKey`, `KEY_REPLACES`, `CauthyKeyError`, and the types `CauthyKey`, `CauthyKeyReason`, `Identity`.
- **`@cauthyhq/node/testing`**: `FakeCauthy.issueKey(issuer?, { clientId? })`, `revokeKey(kid)`, `registeredKids()`, `appUrls`, `system`, `tenantId`, `contract`, `oauthRequests`. The fake checks Ed25519 assertions (signature, `kid`, `iss`/`sub`/`aud`, lifetime, replay) and answers `GET /v1/connect/self`, with `ETag`.

### Refused beside `CAUTHY_KEY`

`CAUTHY_ISSUER`, `CAUTHY_CLIENT_ID`, `CAUTHY_CLIENT_SECRET`, `CAUTHY_SYSTEM`, `CAUTHY_TENANT`, `CAUTHY_SYSTEM_KEY`, `CAUTHY_SYSTEM_KEY_ID`, `CAUTHY_BASE_URL`, `CAUTHY_AUDIENCE`, `CAUTHY_TENANT_ID`, and the options `issuer`, `clientId`, `clientSecret`, `secret`, `system`, `tenant`, `audience`, `tenantId`, `systemKey`, `rootKey` (and `keys`, except beside the contract root key with a contract while moving).

### Deprecated (removed in 2.0)

One `DeprecationWarning` (code `CAUTHY_DEPRECATED`) per process each: configuring with the `CAUTHY_*` variables or their options; the contract root keys and the `keys` store; a verifier reading `CAUTHY_ISSUER`, `CAUTHY_AUDIENCE` or `CAUTHY_TENANT_ID`. They keep working through 1.x.

### Unchanged

Applications on the 1.1 variables or on the contract root key work as before, apart from the warning. The MCP variables (`CAUTHY_MCP_*`) are not part of this change.

## 1.1.0 — security release

Cauthy now marks the tokens a machine holds, and names the client a person's token was issued through. This release makes `verifyToken` use those marks. Refusing a machine's token where a person is expected is a fix, not a break, so it ships as a minor version: upgrade.

### Security

- **A client's own token no longer passes as a person's.** A `client_credentials` token carries `token_use: "client"` and the client's public `client_id`. `verifyToken`, `createTokenVerifier`, `auth.verifyToken` and `auth.tokenVerifier` now refuse it with the reason `client_token` (rule R13 of the spec's `verification/rules.md`), by the claim's presence, whatever its value. In 1.0 such a token was accepted as a person whose `userId` was the client's id.
- **By contract, a person's token issued through another client is refused** with `wrong_client` (rule R15): `auth.verifyToken` and `auth.tokenVerifier` check the token's `azp` against the link's sign-in client. A token with no `azp` passes. A call that names another `clientId` in contract mode is a `CauthyConfigError`.
- `token_use` and `azp`, when present, must be strings (`invalid_claim` otherwise, rule R8).

### Backends that serve machines

If an endpoint is called by machines with a `client_credentials` token, pass `allowClientTokens: true` to the verifier that guards it:

```ts
const verifyMachine = auth.tokenVerifier({ allowClientTokens: true })
const who = await verifyMachine(request)
who.clientId // the client's public id; who.userId is its internal id
```

Without it those calls get `client_token` (answer 401) after the upgrade.

### Added

- `TokenIdentity.authorizedParty`: the token's `azp`, the client a person's token was issued through; absent when none was named.
- `TokenIdentity.clientId`: the token's `client_id` (a client's own token, with `allowClientTokens`; an AI agent's).
- `VerifyTokenOptions.allowClientTokens` (default `false`) and `VerifyTokenOptions.clientId` (default none; by contract, the link's sign-in client).
- `TokenRefusal` gains `client_token` and `wrong_client`.

### Notes

- Cauthy now answers its JWKS with `max-age=300` and publishes a key at least that long before it signs with it. Nothing changes here: the keys are kept for the answer's `max-age` and fetched again on an unknown `kid`.
- A session that began through a client renews only through it. The SDK already renews with the `clientId` it signed in with, and sends that `clientId` on its own screens' calls: keep one `clientId` per deployment.

### Development

- vitest 4.1.12, fastify 5.12.8 (tests), and postcss 8.5.32 and esbuild 0.28.2 by override: every open advisory was in development dependencies only. `npm audit` reports none.

## 1.0.0

First release: the server half of `cauthy-auth` 0.42 (see the README, "Moving from cauthy-auth").
