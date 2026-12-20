# AGENTS.md — fido-demo

FIDO2/WebAuthn demo server (Node.js + Express). Single-package repo, no build step, one test script, no CI.

## Commands

```bash
npm install                        # install deps (npm, lockfileVersion 2)
node app.js                        # start server on HTTP:80 and HTTPS:443
./node_modules/.bin/bower install  # restore bower_components/ if missing (gitignored)
```

`npm test` (= `node test/pin-policy.test.js`) runs the PIN-policy tests. No `npm start`, no lint, no format, no typecheck scripts exist.

Ports 80 and 443 require elevated privileges on Linux/macOS. On Windows, run as Administrator if binding fails.

## TLS / HTTPS

- Self-signed certificate (30 years, expires 2056) stored in `ssl/server.pfx` (passphrase: empty string)
- `ssl/server.pfx` is loaded by `app.js` at startup via `https.createServer({ pfx, passphrase })`
- To regenerate the cert on Windows (PowerShell, run as admin):
  ```powershell
  $cert = New-SelfSignedCertificate -Subject "CN=fido-demo" -DnsName "localhost","fido.demo.gemalto.com" `
      -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
      -NotAfter (Get-Date).AddYears(30) -CertStoreLocation "Cert:\CurrentUser\My"
  $pfxBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, "")
  [IO.File]::WriteAllBytes("ssl\server.pfx", $pfxBytes)
  ```

## Configuration (`config.json`)

- `httpOrigin` / `httpsOrigin`: expected WebAuthn origin per protocol — must match the browser's request origin exactly. The correct one is selected automatically based on `req.protocol`.
- `rpId` is derived from `httpOrigin`: `"localhost"` if it contains `"localhost"`, else `"fido.demo.gemalto.com"`
- To run on a non-localhost host, update **both** `httpOrigin` and `httpsOrigin` and ensure `rpId` resolves correctly
- `httpPort` (default `80`) and `httpsPort` (default `443`) control which ports are bound

## Architecture

| Layer | Location |
|-------|----------|
| Entry point | `app.js` |
| Route handlers | `routes/` (admin, credential, default, mds, pin-rules, webauthn) |
| Business logic | `class/` (database.js, user.js, webauthn-utils.js, pin-policy.js) |
| Views | `views/` (Pug templates) |
| Static assets | `static/` (CSS, JS, images, MDS blob) |
| Flat-file DB | `database/` (lowdb v1, JSON files, **gitignored**) |
| Front-end deps | `bower_components/` (**gitignored**, served statically by Express) |

Database files (`database/*.json`) are created empty by lowdb on first run. The device catalog needs to be populated manually — it requires an `"Unknown"` sentinel entry (`aaguid: "Unknown", display: false`) for unknown AAGUIDs to resolve.

## Known Gotchas

- **Session secret is ephemeral**: regenerated at each startup (`crypto.randomBytes`). Every server restart logs everyone out.
- **`static/aaguid/` must exist**: certificates are written there at attestation time. If the directory is absent, `fs.writeFileSync` throws. Create it manually if needed.
- **`android-safetynet` attestation is broken**: references `ctapMakeCredResp` (undefined) — will throw `ReferenceError` at runtime.
- **Deprecated `new Buffer.from()`** in `webauthn-utils.js:202` — produces a deprecation warning on modern Node.js; change to `Buffer.from(...)`.
- **No HTTPS**: server is plain HTTP. The production origin (`https://fido.demo.gemalto.com`) requires a reverse proxy or TLS terminator.
- **Admin password**: stored as a client-side `CryptoJS.SHA256` hash in `database/users.json` (plain text in the DB file).

## WebAuthn Attestation Support

| Format | Status |
|--------|--------|
| `fido-u2f` | Supported |
| `packed` (with x5c) | Supported |
| `android-safetynet` | Broken (runtime error) |
| `android-key` | Commented out |

EC curves are configured by `ecCurves` in `config.json` (default `["P-256","P-384","P-521"]`), mapped in the `EC_CURVES` table in `class/webauthn-utils.js`: P-256 → ES256 (`-7`, SHA-256), P-384 → ES384 (`-35`, SHA-384), P-521 → ES512 (`-36`, SHA-512). Post-quantum: ML-DSA-44/65/87 (COSE `-48`/`-49`/`-50`, IANA registry, RFC 9964) are configured by `pqcAlgs` in `config.json` (`PQC_ALGS` in `webauthn-utils.js`). Keys are COSE `kty 7` (AKP), public key in label `-1`; the raw key is stored as-is (length 1312/1952/2592 identifies the variant). Verification uses `crypto.verify(null, ...)` (pure ML-DSA, no pre-hash). Only self attestation (`packed`, no `x5c`) is verified for ML-DSA keys. Node 24 / OpenSSL 3.5 is required. Browsers and authenticators must support ML-DSA for it to be usable; this repo has not been tested with a real authenticator.

The registration modal ("WebAuthn options") shows one checkbox per enabled curve (`app.locals.ecCurves`) and per ML-DSA variant (`app.locals.pqcAlgs`); the selection is sent as `ecCurves` + `pqcAlgs` in `getMakeCredentialsChallenge`, stored in `session.register.keyAlgs` (`selectKeyAlgs`), and used both for `pubKeyCredParams` and for the attestation check. Nothing selected falls back to all enabled algorithms. Registrations with an algorithm not in the selection are rejected. RS256 (`-257`) is advertised in `pubKeyCredParams` but RSA keys are not parsed (COSE RSA keys fail).

Advanced registration options (modal section "FIDO2 advanced"), all built in `authenticatorMakeCredential`: `credProtect` (WebAuthn `credentialProtectionPolicy`), `minPinLength`, `largeBlob` (registration `support` only), `attestation` (`direct`/`enterprise`), `hints` (WebAuthn L3), `attestationFormats` (restricted to `SUPPORTED_ATTESTATION_FORMATS`: `fido-u2f`, `packed`). The option values are listed in `views/layout.pug` and must match `CRED_PROTECT_POLICIES` / `HINTS` in `webauthn-utils.js`. Unknown values are silently dropped.

Result visibility (shown on `/main`):
- Registration: `buildRegistrationInfo` (webauthn-utils.js) decodes flags, curve, `clientExtensionResults` and authenticator extension outputs from authData. It is stored as `info` on the credential in `database/credentials.json` together with the `requested` options. Credentials created before this feature have no `info`.
- Login: `buildAssertionInfo` result is kept in `session.authenticate.info` and shown as "Last authentication". Only assertions that pass verification are stored.
- `largeBlob` read/write during authentication is NOT requested by the server; only the registration `support` output is shown.

## Admin Endpoints (no auth UI — call directly)

```
GET /admin/clear    # delete all non-admin users
GET /admin/users    # return user count
GET /admin/devices  # return device catalog as JSON
GET /mds/get        # return decoded FIDO MDS JWT payload
```

## PIN rules page (/pin-rules)

Public page (no login) that explains the PIN policy of a Thales security key; it is the target of the CTAP `pinComplexityPolicyURL`. Format: `/pin-rules?v=1&p=<C4 hex, 0-11 bytes>[&d=<deny list id>]`. No parameter at all shows a link builder (plain GET form). The page is end-user facing and shows no technical detail by default; adding `&tech=1` appends a collapsible "Technical details" section (C4 fields, normalised C4, version, deny list id). The link builder has a checkbox for it.

- `class/pin-policy.js`: pure module (no Express, no I/O). `decode(query) -> {policy, errors, builder, tech}`, `describe(policy) -> [rules]`, `technicalRows(policy)`. All user-facing text is in `STRINGS`; the deny list registry is `DENY_LISTS` (edit it to add lists). Versions are dispatched through the `VERSIONS` table (add `2` for a future layout).
- `routes/pin-rules.js` renders `views/pin-rules.pug` (HTTP 400 when there are errors). No client-side JS; collapsibles are `<details>`. Everything goes through Pug escaping and error messages never echo the query.
- Validation errors are all listed; no partial rules are ever shown. The "required class must be allowed" check is applied only when the complexity bit (01h) is on.
- Tests: `npm test` (acceptance table, injection and rendering checks). Layout: standalone `views/pin-layout.pug` (no navbar, no Bootstrap, no scripts) and `static/css/pin-rules.css`; the route is mounted before the session middleware (no cookie).