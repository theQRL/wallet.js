#!/usr/bin/env node
/**
 * Compare seed -> key derivation between wallet.js and go-qrllib.
 *
 * The sign/verify steps only prove that each implementation accepts the
 * other's signature under the public key it was handed. Neither re-derives
 * keys from the seed, so they pass even when the two implementations turn
 * the same wallet seed into different keys. This step closes that gap: both
 * sides derive from the same fixed seed, so public key and address must be
 * identical.
 *
 * Reads: /tmp/wallet_js_output.json (wallet_sign.js)
 *        $TMPDIR/wallet_cross_verify/go_qrllib_output.json (wallet_sign_goqrllib.go)
 */
import fs from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const JS_OUTPUT = '/tmp/wallet_js_output.json';
const GO_OUTPUT = join(tmpdir(), 'wallet_cross_verify', 'go_qrllib_output.json');

function load(path) {
  if (!fs.existsSync(path)) {
    console.error(`Input file not found: ${path}`);
    process.exit(1);
  }
  return JSON.parse(fs.readFileSync(path, 'utf-8'));
}

function requireString(source, data, field) {
  const value = data[field];
  if (typeof value !== 'string' || value.length === 0) {
    console.error(`FAILED: ${source} output has no "${field}"`);
    process.exit(1);
  }
  return value;
}

function main() {
  const js = load(JS_OUTPUT);
  const go = load(GO_OUTPUT);

  // Hex and the address body are compared case-insensitively: the address
  // string form (checksummed or lowercase) is not what is under test here.
  const fields = ['seed', 'descriptor', 'signingContext', 'publicKey', 'address'];
  const mismatches = [];
  for (const field of fields) {
    const a = requireString('wallet.js', js, field).toLowerCase();
    const b = requireString('go-qrllib', go, field).toLowerCase();
    if (a !== b) {
      mismatches.push(field);
    }
  }

  console.log('Comparing seed derivation, wallet.js vs go-qrllib...');
  console.log(`  Seed: ${js.seed}`);
  console.log(`  wallet.js address: ${js.address}`);
  console.log(`  go-qrllib address: ${go.address}`);
  console.log(`  wallet.js PK (first 64 chars): ${js.publicKey.slice(0, 64)}...`);
  console.log(`  go-qrllib PK (first 64 chars): ${go.publicKey.slice(0, 64)}...`);

  if (mismatches.length > 0) {
    console.error(`FAILED: implementations disagree on: ${mismatches.join(', ')}`);
    if (mismatches.includes('publicKey')) {
      console.error('  The same wallet seed produced different keys. Check that both sides');
      console.error('  use the same seed -> ML-DSA seed derivation (and that GO_QRLLIB_PIN');
      console.error('  points at a go-qrllib commit with the derivation wallet.js implements).');
    }
    process.exit(1);
  }

  console.log('PASSED: same seed yields the same public key and address');
}

main();
