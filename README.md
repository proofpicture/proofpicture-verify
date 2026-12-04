# proofpicture-verify

Standalone, zero-dependency open-source verifier for **Proof Picture** evidence bundles (`.zip`) and extracted artifacts (`proof-manifest.json` + PNG/PDF).

It recomputes the artifact's `SHA-256` hash locally and verifies the Blind Notary `Ed25519` signature against the pinned public keys—100% offline.

## CLI Usage (Node.js 20+)

```bash
node verify.mjs path/to/proof-folder.zip
node verify.mjs path/to/extracted-folder/
node verify.mjs path/to/capture-redacted-stamped.png path/to/proof-manifest.json
```

Optional flag:
- `--pubkey <spki-base64>` (or `--pubkey <keyId>=<spki-base64>`) to verify against a custom Ed25519 SPKI public key instead of the pinned keys.

Exit codes:
- `0` — `VALID` (SHA-256 matches and Ed25519 signature is valid)
- `1` — `INVALID` (tampered file, altered receipt, missing/unpinned key, or malformed input)

## Offline Browser Usage (`verify.html`)

1. Open `verify.html` directly in any modern browser (Chrome, Edge, Firefox, Safari) — even with Wi-Fi unplugged.
2. Drop a `.zip` Proof Folder (or select the artifact file + `proof-manifest.json`).
3. View the local `SHA-256` and `Ed25519` verification result immediately. Zero network requests are made.

## Self-Test

```bash
node test.mjs
```

## Links

- Live Web Verifier: https://proofpicture.me
- Chrome Extension: [**Proof Picture** on Chrome Web Store](https://chromewebstore.google.com/detail/fbafnbinpmenlmehlflipjoiiebmlmpg)
- Technical Specification: [SPEC.md](./SPEC.md)
- License: [MIT](./LICENSE)
