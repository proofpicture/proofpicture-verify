#!/usr/bin/env node
/**
 * Standalone zero-dependency Proof Picture verifier (Node.js 20+).
 * Verifies local SHA-256 digest and Blind Notary Ed25519 signature offline.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

export const PINNED_NOTARY_PUBLIC_KEYS = {
  "notary-2026q4-dev":
    "MCowBQYDK2VwAyEAMKjjmCkxOX2/yvZT38r7BFfAdhZbYcF8lyHAc3HCmsE=",
  "notary-2026q4-prod":
    "MCowBQYDK2VwAyEA+jSMyNZ7+dm7kEc0mQimUkAhRHyQuSDszpV19VVUt4c=",
};

const SEALED_PNG_FILENAME = "capture-redacted-stamped.png";
const SEALED_PDF_FILENAME = "document-redacted-sealed.pdf";
const PROOF_MANIFEST_FILENAME = "proof-manifest.json";
const HOW_TO_VERIFY_FILENAME = "HOW-TO-VERIFY.txt";

const MAX_ZIP_ENTRIES = 50;
const MAX_ZIP_UNCOMPRESSED_BYTES = 100 * 1024 * 1024; // 100 MB
const MAX_ZIP_MANIFEST_BYTES = 2 * 1024 * 1024; // 2 MB

function isSafeArchiveBasename(name) {
  if (!name || name.length > 128) return false;
  if (
    name.includes("/") ||
    name.includes("\\") ||
    name.includes("..") ||
    name.includes("\0")
  ) {
    return false;
  }
  return !/[\x00-\x1f\x7f]/.test(name);
}

function base64UrlToBuffer(b64u) {
  const normalized = b64u.trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad =
    normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + pad, "base64");
}

function parsePublicKey(rawKey) {
  const trimmed = rawKey.trim();
  if (trimmed.includes("-----BEGIN PUBLIC KEY-----")) {
    return crypto.createPublicKey({ key: trimmed, format: "pem", type: "spki" });
  }
  const der = Buffer.from(trimmed, "base64");
  return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

/**
 * Minimal, strict PKZIP parser using Central Directory + node:zlib.
 * Supports Store (0) and Deflate (8) with zip-bomb protections.
 */
function extractZipEntries(zipBuf) {
  if (zipBuf.length < 22) {
    throw new Error("Invalid .zip file: too small.");
  }

  // Locate End of Central Directory (EOCD: 0x06054b50)
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBuf.length - 65557);
  for (let i = zipBuf.length - 22; i >= minOffset; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("Invalid .zip file: End of Central Directory not found.");
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error(`Invalid evidence bundle: archive exceeds ${MAX_ZIP_ENTRIES} entries.`);
  }
  if (cdOffset >= eocdOffset) {
    throw new Error("Invalid .zip file: malformed Central Directory offset.");
  }

  const entries = {};
  let cursor = cdOffset;
  let declaredTotalBytes = 0;
  let actualTotalBytes = 0;

  for (let idx = 0; idx < totalEntries; idx++) {
    if (cursor + 46 > eocdOffset || zipBuf.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error("Invalid .zip file: malformed Central Directory header.");
    }

    const compressionMethod = zipBuf.readUInt16LE(cursor + 10);
    const compressedSize = zipBuf.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuf.readUInt32LE(cursor + 24);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const localHeaderOffset = zipBuf.readUInt32LE(cursor + 42);

    const nameStart = cursor + 46;
    const nameEnd = nameStart + nameLen;
    if (nameEnd > eocdOffset) {
      throw new Error("Invalid .zip file: truncated entry filename.");
    }
    const name = zipBuf.subarray(nameStart, nameEnd).toString("utf8");
    cursor = nameEnd + extraLen + commentLen;

    declaredTotalBytes += uncompressedSize;
    if (declaredTotalBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error("Invalid evidence bundle: archive exceeds 100 MB uncompressed size limit.");
    }
    if (
      (name === PROOF_MANIFEST_FILENAME || name === HOW_TO_VERIFY_FILENAME) &&
      uncompressedSize > MAX_ZIP_MANIFEST_BYTES
    ) {
      throw new Error("Invalid evidence bundle: metadata file exceeds size limit.");
    }

    if (!isSafeArchiveBasename(name)) {
      continue;
    }

    if (
      localHeaderOffset + 30 > cdOffset ||
      zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50
    ) {
      throw new Error(`Invalid .zip file: malformed local header for "${name}".`);
    }

    const lfhNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const lfhExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lfhNameLen + lfhExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > cdOffset) {
      throw new Error(`Invalid .zip file: truncated data for "${name}".`);
    }

    const compressedSlice = zipBuf.subarray(dataStart, dataEnd);
    let content;
    if (compressionMethod === 0) {
      content = Buffer.from(compressedSlice);
    } else if (compressionMethod === 8) {
      content = zlib.inflateRawSync(compressedSlice, {
        maxOutputLength: MAX_ZIP_UNCOMPRESSED_BYTES - actualTotalBytes,
      });
    } else {
      throw new Error(`Unsupported ZIP compression method (${compressionMethod}) for "${name}".`);
    }

    actualTotalBytes += content.length;
    if (actualTotalBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error("Invalid evidence bundle: decompressed content exceeds 100 MB limit.");
    }

    entries[name] = content;
  }

  return entries;
}

function resolveNotaryAndExpectedHash(parsedJson) {
  if (!parsedJson || typeof parsedJson !== "object" || Array.isArray(parsedJson)) {
    throw new Error("Manifest/receipt JSON must be an object.");
  }

  // Support standalone notary receipt JSON if passed directly
  if (
    parsedJson.version === 1 &&
    typeof parsedJson.signedPayload === "string" &&
    typeof parsedJson.signatureBase64Url === "string"
  ) {
    return {
      notary: parsedJson,
      manifestSha256: null,
      artifactFilename: null,
    };
  }

  if (parsedJson.schemaVersion !== "1.0") {
    throw new Error(`Unsupported proof-manifest.json schemaVersion: "${parsedJson.schemaVersion}".`);
  }

  const topSha = typeof parsedJson.sha256 === "string" ? parsedJson.sha256.toLowerCase() : null;
  const artSha =
    parsedJson.artifact && typeof parsedJson.artifact.sha256 === "string"
      ? parsedJson.artifact.sha256.toLowerCase()
      : null;

  if (topSha && artSha && topSha !== artSha) {
    throw new Error("Manifest top-level sha256 disagrees with artifact.sha256.");
  }

  const manifestSha256 = artSha || topSha;
  if (!manifestSha256 || !/^[a-f0-9]{64}$/.test(manifestSha256)) {
    throw new Error("Manifest is missing a valid 64-char hex sha256 digest.");
  }

  const artifactFilename =
    (parsedJson.artifact && typeof parsedJson.artifact.filename === "string" && parsedJson.artifact.filename) ||
    (typeof parsedJson.filename === "string" && parsedJson.filename) ||
    null;

  return {
    notary: parsedJson.notary ?? null,
    manifestSha256,
    artifactFilename,
  };
}

export function verifyArtifactAndManifest({
  artifactBytes,
  artifactFilename,
  manifestJson,
  pubkeyOverride,
}) {
  const computedSha256 = crypto
    .createHash("sha256")
    .update(artifactBytes)
    .digest("hex")
    .toLowerCase();

  let parsed;
  try {
    parsed = JSON.parse(manifestJson);
  } catch {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      reason: "Receipt / proof-manifest.json is not valid JSON.",
    };
  }

  let resolved;
  try {
    resolved = resolveNotaryAndExpectedHash(parsed);
  } catch (err) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      reason: err.message,
    };
  }

  if (resolved.manifestSha256 && resolved.manifestSha256 !== computedSha256) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      expectedSha256: resolved.manifestSha256,
      reason: "Artifact SHA-256 does not match manifest sha256 (file was modified).",
    };
  }

  const notary = resolved.notary;
  if (!notary) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      reason: "Manifest has no Blind Notary receipt (unnotarized bundle).",
    };
  }

  if (
    notary.mode === "sandbox_demo" ||
    notary.keyId === "sandbox_demo" ||
    (typeof notary.receiptId === "string" && notary.receiptId.startsWith("sandbox-demo-"))
  ) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: "Practice Sandbox demo seal — not a live Ed25519 notary signature.",
    };
  }

  if (
    notary.version !== 1 ||
    typeof notary.receiptId !== "string" ||
    typeof notary.keyId !== "string" ||
    typeof notary.serverUtc !== "string" ||
    typeof notary.signedPayload !== "string" ||
    typeof notary.signatureBase64Url !== "string"
  ) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      reason: "Notary receipt is malformed or missing required fields.",
    };
  }

  // Canonical payload: v1|<receiptId>|<sha256>|<serverUtc>|<keyId>
  const parts = notary.signedPayload.split("|");
  if (parts.length !== 5 || parts[0] !== "v1") {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: "Signed notary payload does not match canonical v1 format.",
    };
  }

  const [, payloadReceiptId, payloadSha256, payloadServerUtc, payloadKeyId] = parts;
  if (
    payloadReceiptId !== notary.receiptId ||
    payloadServerUtc !== notary.serverUtc ||
    payloadKeyId !== notary.keyId
  ) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: "Notary receipt metadata disagrees with signedPayload fields.",
    };
  }

  const normalizedPayloadHash = (payloadSha256 || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalizedPayloadHash)) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: "Signed notary payload contains an invalid SHA-256 digest.",
    };
  }

  if (normalizedPayloadHash !== computedSha256) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: "Signed SHA-256 differs from artifact SHA-256 (artifact was altered).",
    };
  }

  let keyRaw = null;
  if (pubkeyOverride) {
    if (typeof pubkeyOverride === "string") {
      keyRaw = pubkeyOverride;
    } else if (typeof pubkeyOverride === "object") {
      keyRaw = pubkeyOverride[notary.keyId] ?? pubkeyOverride["*"] ?? null;
    }
  }
  if (!keyRaw) {
    keyRaw = PINNED_NOTARY_PUBLIC_KEYS[notary.keyId] ?? null;
  }

  if (!keyRaw) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: `Notary key "${notary.keyId}" is not in the pinned verification keyring (use --pubkey to override).`,
    };
  }

  try {
    const publicKey = parsePublicKey(keyRaw);
    const sigBytes = base64UrlToBuffer(notary.signatureBase64Url);
    const payloadBytes = Buffer.from(notary.signedPayload, "utf8");
    const ok = crypto.verify(null, payloadBytes, publicKey, sigBytes);

    if (!ok) {
      return {
        valid: false,
        filename: artifactFilename,
        computedSha256,
        keyId: notary.keyId,
        receiptId: notary.receiptId,
        serverUtc: notary.serverUtc,
        reason: "Ed25519 notary signature is cryptographically invalid.",
      };
    }

    return {
      valid: true,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
    };
  } catch (err) {
    return {
      valid: false,
      filename: artifactFilename,
      computedSha256,
      keyId: notary.keyId,
      receiptId: notary.receiptId,
      serverUtc: notary.serverUtc,
      reason: `Failed to verify Ed25519 signature: ${err.message}`,
    };
  }
}

function loadInputPaths(inputs) {
  if (inputs.length === 1) {
    const target = path.resolve(inputs[0]);
    const stat = fs.statSync(target);

    if (stat.isDirectory()) {
      const manifestPath = path.join(target, PROOF_MANIFEST_FILENAME);
      if (!fs.existsSync(manifestPath)) {
        throw new Error(`Missing ${PROOF_MANIFEST_FILENAME} in directory: ${target}`);
      }
      const manifestJson = fs.readFileSync(manifestPath, "utf8");
      const parsed = JSON.parse(manifestJson);
      const expectedName =
        (parsed.artifact && parsed.artifact.filename) ||
        parsed.filename ||
        SEALED_PNG_FILENAME;
      const candidateNames = [expectedName, SEALED_PNG_FILENAME, SEALED_PDF_FILENAME];
      let artifactPath = null;
      let artifactFilename = null;
      for (const name of candidateNames) {
        if (isSafeArchiveBasename(name)) {
          const p = path.join(target, name);
          if (fs.existsSync(p) && fs.statSync(p).isFile()) {
            artifactPath = p;
            artifactFilename = name;
            break;
          }
        }
      }
      if (!artifactPath) {
        throw new Error(`Could not find artifact file (${expectedName}) in directory: ${target}`);
      }
      return {
        artifactBytes: fs.readFileSync(artifactPath),
        artifactFilename,
        manifestJson,
      };
    }

    // Single file -> must be .zip
    const zipBytes = fs.readFileSync(target);
    const entries = extractZipEntries(zipBytes);
    const manifestBytes = entries[PROOF_MANIFEST_FILENAME];
    if (!manifestBytes) {
      throw new Error(`Invalid evidence bundle: missing ${PROOF_MANIFEST_FILENAME}.`);
    }
    const manifestJson = manifestBytes.toString("utf8");
    const parsed = JSON.parse(manifestJson);
    const rawExpected =
      (parsed.artifact && parsed.artifact.filename) ||
      parsed.filename ||
      SEALED_PNG_FILENAME;
    const expectedName =
      isSafeArchiveBasename(rawExpected) &&
      rawExpected !== PROOF_MANIFEST_FILENAME &&
      rawExpected !== HOW_TO_VERIFY_FILENAME
        ? rawExpected
        : SEALED_PNG_FILENAME;

    const artifactBytes =
      entries[expectedName] ??
      entries[SEALED_PNG_FILENAME] ??
      entries[SEALED_PDF_FILENAME];
    if (!artifactBytes) {
      throw new Error(`Invalid evidence bundle: missing ${expectedName}.`);
    }
    const actualFilename = entries[expectedName]
      ? expectedName
      : entries[SEALED_PNG_FILENAME]
        ? SEALED_PNG_FILENAME
        : SEALED_PDF_FILENAME;

    return {
      artifactBytes,
      artifactFilename: actualFilename,
      manifestJson,
    };
  }

  if (inputs.length === 2) {
    const p1 = path.resolve(inputs[0]);
    const p2 = path.resolve(inputs[1]);
    const isJson1 = p1.toLowerCase().endsWith(".json");
    const isJson2 = p2.toLowerCase().endsWith(".json");

    if (isJson1 === isJson2) {
      throw new Error(
        "When passing two files, provide one artifact (.png/.pdf) and one receipt/manifest (.json)."
      );
    }

    const manifestPath = isJson1 ? p1 : p2;
    const artifactPath = isJson1 ? p2 : p1;
    return {
      artifactBytes: fs.readFileSync(artifactPath),
      artifactFilename: path.basename(artifactPath),
      manifestJson: fs.readFileSync(manifestPath, "utf8"),
    };
  }

  throw new Error("Expected 1 (.zip or folder) or 2 (artifact + receipt.json) paths.");
}

function printUsage() {
  console.log(`Usage:
  node verify.mjs <proof-folder.zip> [--pubkey <spki-base64>]
  node verify.mjs <extracted-folder/> [--pubkey <spki-base64>]
  node verify.mjs <artifact.png|pdf> <proof-manifest.json> [--pubkey <spki-base64>]

Options:
  --pubkey <key>   Override pinned public key (SPKI base64, PEM, or <keyId>=<spki-base64>)
  -h, --help       Show this help message`);
}

function parseArgs(argv) {
  const positional = [];
  let pubkeyOverride = null;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      return { help: true, positional, pubkeyOverride };
    }
    if (arg === "--pubkey") {
      const val = argv[++i];
      if (!val) throw new Error("--pubkey requires a value.");
      const eqIdx = val.indexOf("=");
      if (eqIdx > 0 && !val.startsWith("-----BEGIN") && !val.endsWith("=")) {
        pubkeyOverride = pubkeyOverride || {};
        pubkeyOverride[val.slice(0, eqIdx)] = val.slice(eqIdx + 1);
      } else if (eqIdx > 0 && val.slice(0, eqIdx).includes("notary-")) {
        pubkeyOverride = pubkeyOverride || {};
        pubkeyOverride[val.slice(0, eqIdx)] = val.slice(eqIdx + 1);
      } else {
        pubkeyOverride = val;
      }
      continue;
    }
    positional.push(arg);
  }

  return { help: false, positional, pubkeyOverride };
}

function main() {
  try {
    const { help, positional, pubkeyOverride } = parseArgs(process.argv.slice(2));
    if (help || positional.length === 0) {
      printUsage();
      process.exit(help ? 0 : 1);
    }

    const loaded = loadInputPaths(positional);
    const result = verifyArtifactAndManifest({
      ...loaded,
      pubkeyOverride,
    });

    if (result.valid) {
      console.log("STATUS: VALID");
      console.log(`File:           ${result.filename}`);
      console.log(`SHA-256:        ${result.computedSha256}`);
      console.log(`Timestamp UTC:  ${result.serverUtc}`);
      console.log(`Key ID:         ${result.keyId}`);
      console.log(`Receipt ID:     ${result.receiptId}`);
      process.exit(0);
    } else {
      console.error("STATUS: INVALID");
      console.error(`File:           ${result.filename}`);
      console.error(`SHA-256:        ${result.computedSha256}`);
      if (result.serverUtc) console.error(`Timestamp UTC:  ${result.serverUtc}`);
      if (result.keyId) console.error(`Key ID:         ${result.keyId}`);
      if (result.receiptId) console.error(`Receipt ID:     ${result.receiptId}`);
      console.error(`Reason:         ${result.reason}`);
      process.exit(1);
    }
  } catch (err) {
    console.error("STATUS: INVALID");
    console.error(`Reason:         ${err.message}`);
    process.exit(1);
  }
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));

if (isDirectRun) {
  main();
}
