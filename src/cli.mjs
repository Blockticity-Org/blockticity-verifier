#!/usr/bin/env node
/**
 * btverify — command line interface.
 *
 * verify  runs OFFLINE by default. That default is the point: the common case should
 *         need no network, no endpoint, and no permission from anyone.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { verifyBundle } from './core.mjs';
import { verifyOnline, buildBundle, DEFAULT_ENDPOINTS } from './online.mjs';

const USAGE = `
btverify — verify Blockticity certificates across chains

USAGE
  btverify verify <bundle.json> [--online] [--json]
  btverify bundle --blob <blobId> [--patch <patchId>] [options] [-o out.json]
  btverify --help

VERIFY
  --online     also confirm each anchor against its chain. Default is OFFLINE:
               no network calls at all, works in an air-gapped environment.
  --json       emit the verdict as JSON (for scripting / CI)

BUNDLE  (build a self-contained proof others can verify offline)
  --blob <id>          Walrus blob id
  --patch <id>         Walrus quilt patch id (REQUIRED for quilted content)
  --id <string>        issuer's certificate identifier (serial / COA id)
  --evm-contract <0x>  ERC-721 contract to also anchor against
  --evm-token <n>      token id
  --evm-chain <id>     numeric chain id (e.g. 28530)
  --aggregator <url>   override the Walrus aggregator
  -o <file>            write bundle here (default: stdout)

EXIT CODES
  0 verified · 1 verification failed · 2 usage or runtime error
`;

function arg(argv, name, fallback = undefined) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

function fmtVerdict(v) {
  const L = [];
  const mark = b => (b === true ? '✓' : b === false ? '✗' : '·');
  L.push('');
  L.push(v.ok ? '  ✅ VERIFIED' : '  ❌ NOT VERIFIED');
  L.push('');
  if (v.certificateId) L.push(`  certificate   ${v.certificateId}`);
  L.push(`  mode          ${v.mode}${v.mode === 'offline' ? '  (no network calls)' : ''}`);
  L.push(`  sha-256       ${v.content.sha256}`);
  L.push(`  size          ${v.content.byteLength.toLocaleString()} bytes`);
  if (v.content.selfConsistent !== null) {
    L.push(`  self-consistent ${mark(v.content.selfConsistent)}`);
  }
  L.push('');
  L.push('  ANCHORS');
  for (const a of v.anchors) {
    const where = `${a.chain}${a.network ? '/' + a.network : ''}`;
    L.push(`    ${mark(a.digestMatches)} ${where.padEnd(20)} ${a.kind || ''}`);
    if (a.contract)  L.push(`        contract  ${a.contract}`);
    if (a.reference) L.push(`        reference ${a.reference}`);
    L.push(`        commitment ${a.committedDigest}`);
    L.push(`        checked   ${a.checked}${a.checked === 'offline' ? '  (asserted by the bundle, not observed)' : '  (read from chain)'}`);
    if (a.observedDigest) L.push(`        observed  ${a.observedDigest}`);
    if (a.error) L.push(`        note      ${a.error}`);
  }
  if (v.seal) {
    L.push('');
    L.push('  SEAL');
    L.push(`    gated            ${mark(v.seal.gated)}`);
    if (v.seal.packageIdOnWire) L.push(`    policy package   ${v.seal.packageIdOnWire}`);
    if (v.seal.policyMatchesDeclared !== null && v.seal.policyMatchesDeclared !== undefined) {
      L.push(`    matches declared ${mark(v.seal.policyMatchesDeclared)}`);
    } else if (v.seal.policyVerified === false) {
      L.push(`    policy binding   NOT VERIFIED  — bundle declares no seal.packageId`);
    }
    if (v.seal.allowlist) L.push(`    allowlist        ${v.seal.allowlist}`);
    const auth = v.seal.observedAllowlist?.members ?? v.seal.authorized ?? [];
    if (auth.length) {
      L.push(`    authorized       ${auth.length} address(es)${v.seal.observedAllowlist ? ' (read from chain)' : ' (per bundle)'}`);
      auth.slice(0, 5).forEach(m => L.push(`                     ${m}`));
      if (auth.length > 5) L.push(`                     … and ${auth.length - 5} more`);
    }
    L.push(`    contents exposed ${mark(false)}  — verification never decrypts`);
  }
  if (v.warnings.length) {
    L.push('');
    L.push('  WARNINGS');
    v.warnings.forEach(w => L.push(`    ! ${w}`));
  }
  if (v.errors.length) {
    L.push('');
    L.push('  ERRORS');
    v.errors.forEach(e => L.push(`    ✗ ${e}`));
  }
  L.push('');
  L.push('  WHAT THIS MEANS');
  String(v.proves).replace(/(.{1,74})(\s|$)/g, '$1\n').trimEnd().split('\n')
    .forEach(line => L.push(`    ${line.trim()}`));
  L.push('');
  return L.join('\n');
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === '--help' || cmd === '-h') { console.log(USAGE); return 0; }

  if (cmd === 'verify') {
    const file = argv[1];
    if (!file || file.startsWith('-')) { console.error('error: verify needs a bundle file\n' + USAGE); return 2; }
    let bundle;
    try { bundle = JSON.parse(readFileSync(file, 'utf8')); }
    catch (e) { console.error(`error: could not read bundle — ${e.message}`); return 2; }

    const verdict = argv.includes('--online')
      ? await verifyOnline(bundle, DEFAULT_ENDPOINTS)
      : verifyBundle(bundle);

    console.log(argv.includes('--json') ? JSON.stringify(verdict, null, 2) : fmtVerdict(verdict));
    return verdict.ok ? 0 : 1;
  }

  if (cmd === 'bundle') {
    const blobId = arg(argv, '--blob');
    const patchId = arg(argv, '--patch');
    if (!blobId && !patchId) { console.error('error: bundle needs --blob or --patch\n' + USAGE); return 2; }

    const contract = arg(argv, '--evm-contract');
    const desc = {
      id: arg(argv, '--id'),
      blobId, patchId,
      aggregator: arg(argv, '--aggregator'),
      ...(contract ? {
        evm: {
          chain: 'evm',
          contract,
          tokenId: arg(argv, '--evm-token'),
          chainId: Number(arg(argv, '--evm-chain', '28530')),
        },
      } : {}),
    };

    const bundle = await buildBundle(desc);
    const out = arg(argv, '-o');
    const text = JSON.stringify(bundle, null, 2);
    if (out) { writeFileSync(out, text); console.error(`wrote ${out} (${text.length.toLocaleString()} bytes)`); }
    else console.log(text);
    return 0;
  }

  console.error(`error: unknown command "${cmd}"\n` + USAGE);
  return 2;
}

main()
  .then(code => process.exit(code))
  .catch(e => { console.error(`error: ${e.message}`); process.exit(2); });
