#!/usr/bin/env node
/**
 * Self-test suite for proofpicture-verify-oss.
 * Generates an ephemeral Ed25519 keypair, dummy PNG, and signed Proof Folder,
 * then tests valid verification and tamper detection (1-byte PNG flip, 1-char timestamp flip).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";

const VERIFY_SCRIPT = path.resolve(
  path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")),
  "verify.mjs"
);

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZip(entries) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const { name, data, deflate } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const method = deflate ? 8 : 0;
    const compData = deflate ? zlib.deflateRawSync(data) : data;
    const crc = crc32(data);

    const lfh = Buffer.alloc(30 + nameBuf.length);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compData.length, 18);
    lfh.writeUInt32LE(data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    nameBuf.copy(lfh, 30);

    const cdh = Buffer.alloc(46 + nameBuf.length);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compData.length, 20);
    cdh.writeUInt32LE(data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);
    nameBuf.copy(cdh, 46);

    localParts.push(lfh, compData);
    cdParts.push(cdh);
    offset += lfh.length + compData.length;
  }

  const cdBuf = Buffer.concat(cdParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function runVerify(args) {
  return spawnSync(process.execPath, [VERIFY_SCRIPT, ...args], {
    encoding: "utf8",
  });
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "proofpicture-verify-test-"));

try {
  // 1. Ephemeral Ed25519 keypair
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ format: "der", type: "spki" });
  const spkiB64 = spkiDer.toString("base64");

  // 2. Dummy PNG (valid PNG magic + dummy payload)
  const dummyPng = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    Buffer.from("DUMMY_PROOF_PICTURE_TEST_PAYLOAD_2026", "utf8"),
  ]);
  const sha256 = crypto.createHash("sha256").update(dummyPng).digest("hex");

  // 3. Canonical signed receipt + manifest
  const keyId = "notary-ephemeral-test";
  const receiptId = "rcpt-test-0001";
  const serverUtc = "2026-12-03T20:00:00.000Z";
  const signedPayload = `v1|${receiptId}|${sha256}|${serverUtc}|${keyId}`;
  const sigBase64Url = crypto
    .sign(null, Buffer.from(signedPayload, "utf8"), privateKey)
    .toString("base64url");

  const manifest = {
    schemaVersion: "1.0",
    tool: "Proof Picture Test",
    filename: "capture-redacted-stamped.png",
    sha256,
    artifact: {
      filename: "capture-redacted-stamped.png",
      mimeType: "image/png",
      byteLength: dummyPng.length,
      sha256,
    },
    capturedAtUtc: serverUtc,
    notary: {
      version: 1,
      mode: "live",
      receiptId,
      keyId,
      serverUtc,
      signedPayload,
      signatureBase64Url: sigBase64Url,
      registryUrl: "https://proofpicture.me",
    },
  };
  const manifestBuf = Buffer.from(JSON.stringify(manifest, null, 2) + "\n", "utf8");

  // Write extracted folder
  const extractedDir = path.join(tmpDir, "extracted");
  fs.mkdirSync(extractedDir);
  const pngPath = path.join(extractedDir, "capture-redacted-stamped.png");
  const manifestPath = path.join(extractedDir, "proof-manifest.json");
  fs.writeFileSync(pngPath, dummyPng);
  fs.writeFileSync(manifestPath, manifestBuf);

  // Build valid .zip (PNG Store + Manifest Deflate, matching production)
  const zipPath = path.join(tmpDir, "proof-folder.zip");
  fs.writeFileSync(
    zipPath,
    buildZip([
      { name: "capture-redacted-stamped.png", data: dummyPng, deflate: false },
      { name: "proof-manifest.json", data: manifestBuf, deflate: true },
    ])
  );

  // Test 1: Valid .zip
  const resZip = runVerify([zipPath, "--pubkey", spkiB64]);
  assert.equal(resZip.status, 0, `Expected exit 0 for valid zip, got ${resZip.status}: ${resZip.stderr}`);
  assert.match(resZip.stdout, /STATUS:\s+VALID/);
  assert.match(resZip.stdout, new RegExp(sha256));
  console.log("PASS: Valid .zip bundle verified (exit 0)");

  // Test 2: Valid extracted folder
  const resDir = runVerify([extractedDir, "--pubkey", spkiB64]);
  assert.equal(resDir.status, 0, `Expected exit 0 for valid folder, got ${resDir.status}: ${resDir.stderr}`);
  assert.match(resDir.stdout, /STATUS:\s+VALID/);
  console.log("PASS: Valid extracted folder verified (exit 0)");

  // Test 3: Valid explicit file pair
  const resPair = runVerify([pngPath, manifestPath, "--pubkey", spkiB64]);
  assert.equal(resPair.status, 0, `Expected exit 0 for valid file pair, got ${resPair.status}: ${resPair.stderr}`);
  assert.match(resPair.stdout, /STATUS:\s+VALID/);
  console.log("PASS: Valid PNG + manifest.json pair verified (exit 0)");

  // Test 4: Flip 1 byte in PNG -> must fail with exit 1
  const tamperedPng = Buffer.from(dummyPng);
  tamperedPng[tamperedPng.length - 1] ^= 0x01;
  const tamperedZipPath = path.join(tmpDir, "tampered-png.zip");
  fs.writeFileSync(
    tamperedZipPath,
    buildZip([
      { name: "capture-redacted-stamped.png", data: tamperedPng, deflate: false },
      { name: "proof-manifest.json", data: manifestBuf, deflate: true },
    ])
  );
  const resTamperedPng = runVerify([tamperedZipPath, "--pubkey", spkiB64]);
  assert.equal(resTamperedPng.status, 1, "Expected exit 1 when 1 byte in PNG is flipped");
  assert.match(resTamperedPng.stderr, /STATUS:\s+INVALID/);
  console.log("PASS: 1-byte PNG tamper detected (exit 1)");

  // Test 5: Flip 1 char in receipt timestamp -> must fail with exit 1
  const tamperedManifest = structuredClone(manifest);
  tamperedManifest.notary.serverUtc = "2026-12-03T20:00:01.000Z";
  const tamperedManifestBuf = Buffer.from(JSON.stringify(tamperedManifest, null, 2), "utf8");
  const tamperedTsZipPath = path.join(tmpDir, "tampered-timestamp.zip");
  fs.writeFileSync(
    tamperedTsZipPath,
    buildZip([
      { name: "capture-redacted-stamped.png", data: dummyPng, deflate: false },
      { name: "proof-manifest.json", data: tamperedManifestBuf, deflate: true },
    ])
  );
  const resTamperedTs = runVerify([tamperedTsZipPath, "--pubkey", spkiB64]);
  assert.equal(resTamperedTs.status, 1, "Expected exit 1 when 1 char in receipt timestamp is flipped");
  assert.match(resTamperedTs.stderr, /STATUS:\s+INVALID/);
  console.log("PASS: 1-char receipt timestamp tamper detected (exit 1)");

  console.log("ALL TESTS PASSED");
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
