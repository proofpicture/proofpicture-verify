# Proof Picture Verification Specification (v1.0)

This document specifies the Proof Folder format, canonical Ed25519 notary payload, SHA-256 digest rules, and pinned public keys used by Proof Picture.

## 1. Proof Folder Format (`.zip`)

A Proof Folder is a standard PKZIP archive containing:

| File | Required | Description |
| --- | --- | --- |
| `proof-manifest.json` | Yes | JSON metadata, artifact SHA-256 digest, and Blind Notary receipt. |
| `<artifact>` | Yes | The sealed evidence file, typically `capture-redacted-stamped.png` or `document-redacted-sealed.pdf` (resolved from `artifact.filename` or `filename` in the manifest). |
| `HOW-TO-VERIFY.txt` | No | Plain-text verification instructions for human recipients. |

Security limits enforced by compliant verifiers:
- Maximum 50 archive entries
- Maximum 100 MB total uncompressed size
- Maximum 2 MB for `proof-manifest.json`
- Flat basenames only (no `/`, `\`, `..`, or control characters)

## 2. Manifest & Receipt Schema (`proof-manifest.json`)

```json
{
  "schemaVersion": "1.0",
  "tool": "Proof Picture v...",
  "filename": "capture-redacted-stamped.png",
  "sha256": "<64-char lowercase hex>",
  "artifact": {
    "filename": "capture-redacted-stamped.png",
    "mimeType": "image/png",
    "byteLength": 123456,
    "sha256": "<64-char lowercase hex>"
  },
  "capturedAtUtc": "2026-12-03T20:00:00.000Z",
  "notary": {
    "version": 1,
    "mode": "live",
    "receiptId": "<uuid-or-id>",
    "keyId": "notary-2026q4-prod",
    "serverUtc": "2026-12-03T20:00:01.234Z",
    "signedPayload": "v1|<receiptId>|<sha256>|<serverUtc>|<keyId>",
    "signatureBase64Url": "<base64url-encoded 64-byte Ed25519 signature>",
    "registryUrl": "https://..."
  }
}
```

If both top-level `sha256` and `artifact.sha256` are present, they must match (case-insensitively).

## 3. SHA-256 Hashing

The verifier computes `SHA-256` directly over the raw bytes of the artifact file (`capture-redacted-stamped.png` or `document-redacted-sealed.pdf`) and formats the digest as 64 lowercase hexadecimal characters (`[a-f0-9]{64}`).

## 4. Canonical Signed Payload

The Blind Notary signs the UTF-8 byte encoding of the following pipe-delimited string:

```text
v1|<receiptId>|<sha256>|<serverUtc>|<keyId>
```

A verifier MUST check all of the following before accepting a receipt:
1. `notary.version === 1` and `notary.mode !== "sandbox_demo"`.
2. `notary.signedPayload` splits on `|` into exactly 5 fields with field 0 equal to `"v1"`.
3. Field 1 equals `notary.receiptId`.
4. Field 2 is a 64-character hex string equal (case-insensitively) to the locally computed artifact `SHA-256`.
5. Field 3 equals `notary.serverUtc`.
6. Field 4 equals `notary.keyId`.

## 5. Ed25519 Signature Encoding

- **Algorithm**: Pure Ed25519 (RFC 8032).
- **Message**: UTF-8 bytes of `notary.signedPayload`.
- **Signature**: `notary.signatureBase64Url` decoded from Base64URL (RFC 4648 §5, with or without `=` padding) into a 64-byte raw signature.
- **Public Key**: SubjectPublicKeyInfo (SPKI) DER-encoded Ed25519 public key (44 bytes: 12-byte ASN.1 header + 32-byte public key).

## 6. Pinned Public Keys & Fingerprints

| Key ID | SPKI Base64 | SPKI SHA-256 Fingerprint |
| --- | --- | --- |
| `notary-2026q4-prod` | `MCowBQYDK2VwAyEA+jSMyNZ7+dm7kEc0mQimUkAhRHyQuSDszpV19VVUt4c=` | `3fa3bceed1e401a132dafdae45654be6c8330ab2baadf83f54e945f1f586fd1c` |
| `notary-2026q4-dev` | `MCowBQYDK2VwAyEAMKjjmCkxOX2/yvZT38r7BFfAdhZbYcF8lyHAc3HCmsE=` | `d87644627f4c059123a9233fd9ad7a465dfb1bbcaf35ac28304f109479774406` |

## 7. Threat Model & Limitations

**What a valid verification proves:**
- A valid signature proves **post-capture byte integrity from timestamp `T` (`serverUtc`) onward**: the exact bytes of the artifact existed at or before `serverUtc`, were hashed to `sha256`, and have not been altered by even a single bit since the Blind Notary signed the receipt.
- Because only the SHA-256 hash is sent to the Blind Notary, the notary never sees image pixels, URLs, or redacted content.

**What a valid verification does NOT prove:**
- **It does NOT prevent pre-capture webpage tampering.** If a user opens Chrome DevTools (`Inspect Element`), edits DOM text, or loads a spoofed local page *before* taking the screenshot, the resulting PNG will still receive a valid SHA-256 hash and a valid Ed25519 timestamp for those doctored pixels.
- **It does NOT prove the authenticity of the underlying website or legal truth of the content.** A timestamp attests *when* a specific byte sequence was sealed, not *whether* the webpage shown in the screenshot was genuine or unaltered prior to capture.
