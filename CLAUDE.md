# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

FileKey is an offline, accountless web app that encrypts and shares files using passkeys (WebAuthn PRF). It's a static site — no backend. The user's encryption identity is derived deterministically from their passkey, so nothing is stored beyond the passkey itself. Live at filekey.app.

**All code lives in [reference/](reference/).** The repo root holds only README, LICENSE, and `reference/`. Run every command from inside `reference/`.

## Commands

The project uses [Bun](https://bun.sh) (not npm/node for the main app). From `reference/`:

```bash
bun install
bun test                       # all crypto-core tests (test/*.test.ts)
bun test test/streaming.test.ts   # run a single test file
bun test --test-name-pattern "foo"  # run tests matching a name
bun run build:web              # full static build into web/dist + recover.html + blog
bun run serve                  # dev server at http://localhost:8787 (localhost is a WebAuthn secure context)
bun run vectors                # regenerate test/vectors.json (cross-impl KATs)
```

`build:web` runs four steps in order: `gen-source.ts` (dumps readable source to `web/source.txt`), `bun build` of the app/worker/selftest entrypoints, `build-recover.ts` (the standalone offline `recover.html`), and `build-blog.ts`. Build outputs (`web/dist/`, `web/source.txt`, `web/recover.html`, `web/blog/`, etc.) are gitignored — never commit them.

The E2E suite is separate (plain Node + playwright-core, its own `package.json`). From `reference/e2e/`:

```bash
npm install
node run.mjs                   # differential suite vs real deployed prod/staging, CDP virtual passkey
node derisk-roundtrip.mjs      # faster standalone subsets: derisk-{identity,roundtrip,large,share}.mjs
```

See [reference/e2e/README.md](reference/e2e/README.md) for the cross-engine (WebKit/Firefox) crypto-portability harness.

## Architecture

The codebase is deliberately layered so the cryptographic core is fully testable headless, with the passkey hardware isolated to one provider module.

### Layer 1 — PRF-agnostic core ([reference/src/](reference/src/))

Takes a 32-byte `prf_secret` (or `master_prk`) as input; no WebAuthn, no DOM. This is what `bun test` exercises. Public surface is re-exported from [src/index.ts](reference/src/index.ts).

- **[identity.ts](reference/src/identity.ts)** — the derivation chain: `prf_secret → master_prk` (HKDF-Extract) `→ identity_ikm` (HKDF-Expand, bound to the canonical RP-ID) `→ static P-256 keypair` (HPKE DeriveKeyPair). Same passkey always reproduces the same identity. Also computes the 6-word BIP39 identity fingerprint.
- **[cipher.ts](reference/src/cipher.ts)** — encrypt/decrypt. Built on async generators so multi-GB files never sit whole in memory; the buffered `encrypt`/`decrypt` are thin wrappers that drive the generators. **Two suites:**
  - **Suite 0x01** (`SUITE_ID`): HPKE Auth, DHKEM(P-256)+HKDF-SHA-256+AES-256-GCM-STREAM. Used for sharing and (historically) self-encryption.
  - **Suite 0x02** (`SUITE_SELF`): symmetric self-encryption, no KEM. File keys derive straight from `master_prk` via HKDF, so the file carries no public key — post-quantum-safe. Requires `Identity.masterPrk` (throws `master_prk_missing` otherwise). `decrypt` dispatches on the header's suite byte; old 0x01 self-files still open.
- **[namespace.ts](reference/src/namespace.ts)** — a namespace is a canonical RP-ID and its 4-byte tag (`SHA-256(rp_id)[0:4]`). `NamespaceSet` dispatches an incoming file to the right namespace by header tag and rejects tag collisions. This is how multi-deployment interop works.
- **[wire.ts](reference/src/wire.ts)** — byte-exact builders/parsers for the 12-byte header, HPKE info transcript, AAD, and chunk nonces.
- **[metadata.ts](reference/src/metadata.ts)**, **[sharekey.ts](reference/src/sharekey.ts)** (bech32-style `fkey…` public address), **[recovery.ts](reference/src/recovery.ts)** (24-word BIP39 backup of `master_prk`), **[bytes.ts](reference/src/bytes.ts)** (the `ByteSource` streaming abstraction, constant-time compare, hex/varint helpers).

### Layer 2 — WebAuthn PRF provider ([reference/web/webauthn.ts](reference/web/webauthn.ts))

Browser-only. Runs the passkey ceremony and produces the 32-byte `prf_secret` the core consumes. Credentials are discoverable (`residentKey: required`) so re-auth needs no stored credential ID. The deployment RP-ID is normalized to the registrable domain (apex), so the same identity works across `filekey.app`, `v1.filekey.app`, `www.filekey.app`.

### Layer 3 — Web app ([reference/web/](reference/web/))

- **[app.ts](reference/web/app.ts)** — the whole UI/flow (a faithful reproduction of v1's typewriter-chat UX). File routing is by the `FKEY` magic header, not the filename extension. Deviations from v1 are tagged `// SPEC-DELTA`.
- **[worker.ts](reference/web/worker.ts)** — off-main-thread encrypt/decrypt/zip for large files. **WebAuthn/PRF must stay on the main thread** (no `navigator.credentials` in a Worker), so the worker never derives identity — it receives already-derived key material (`CryptoKeyPair` survives `postMessage`; `Identity`/`Namespace` class instances do not, so they're rebuilt inside).
- **[recover.ts](reference/web/recover.ts)** → bundled into the self-contained offline `recover.html` break-glass tool. **[contacts.ts](reference/web/contacts.ts)**, **[bundle.ts](reference/web/bundle.ts)** (folder/multi-file zip), **[sw.js](reference/web/sw.js)** (PWA offline cache), **[selftest.ts](reference/web/selftest.ts)**.

## Conventions and gotchas

- **The protocol spec is normative.** Constants, labels, and procedures cite spec sections (`§4.2`, `§6.4`, etc.) throughout [src/constants.ts](reference/src/constants.ts) and the source. The exact label bytes (`FILEKEY-v1/…`) and wire layout are part of the on-disk format — changing them breaks every existing file and every other conforming implementation. Treat them as frozen.
- **Cross-implementation test vectors** live in [test/vectors.json](reference/test/vectors.json) and are checked by `vectors.test.ts`. If you touch any derivation or wire-format code, these must still pass (regenerate intentionally with `bun run vectors` only when the format change is deliberate).
- **Safari/WebKit DeriveKeyPair workaround** ([identity.ts](reference/src/identity.ts)): the P-256 keypair is derived with `@noble` and imported as a complete JWK (x, y, d), because WebKit refuses to synthesize a public key from a private-scalar-only key. It is byte-identical to `@hpke/core` (verified by vectors). Don't "simplify" this back to `kem.deriveKeyPair()` — it breaks all of FileKey on Safari. The private key is imported **non-extractable**; HPKE is always handed the full `keyPair` (never the bare private key) so it never tries to re-export it.
- **CSP allows the app's inline script by SHA-256 hash, not `unsafe-inline`** ([vercel.json](reference/vercel.json) has the literal hash; `build-recover.ts` computes recover.html's hash at build time). If you change an inline `<script>`, the corresponding hash must be updated or the page is blocked.
- **Streaming decryption is not all-or-nothing** unless buffered. `decryptStream` authenticates each chunk before yielding it, but truncation/size-mismatch is only caught after the last chunk. The buffered `decrypt` (Policy A) holds everything and releases only on full success — prefer it unless the file is too large.
- **Secret scrubbing**: raw key material (`master_prk`, KEM seeds, derived AES bytes) is `.fill(0)`'d after use. It's best-effort (JS can't guarantee wiping) but keep the pattern when adding crypto.
- TypeScript is `strict` with `noUncheckedIndexedAccess`. Bun is the test runner and bundler; the app has no framework.

## Versioning and compatibility

`web/version.json` holds the user-facing version and release notes (surfaced in-app). FileKey 1.1+ uses the current standards-based format and **cannot open original-FileKey files**; those open at v1.filekey.app (the `v1` git branch) with the same passkey. Self-hosting requires the host's registrable domain not be a public suffix (an RP-ID of `github.io` is rejected by browsers) — see the README's self-hosting note.
