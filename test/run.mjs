/**
 * Self-test. Runs entirely OFFLINE — no network, no fixtures fetched.
 *
 * If the offline core is the thing everyone is asked to trust, its tests must be
 * runnable by anyone, anywhere, including inside an isolated boundary. That means
 * the tests build their own bundles rather than reaching for anything remote.
 */

import { createHash } from 'node:crypto';
import { verifyBundle, validateBundle, inspectSeal, sha256Hex, BUNDLE_VERSION } from '../src/core.mjs';
import { digestFromTokenURI, tryEndpoints } from '../src/chains.mjs';

let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); console.log(`  ✓ ${name}`); pass++; }
  catch (e) { console.log(`  ✗ ${name}\n      ${e.message}`); fail++; }
};
const eq = (a, b, m) => { if (a !== b) throw new Error(m || `expected ${JSON.stringify(b)}, got ${JSON.stringify(a)}`); };
const ok = (v, m) => { if (!v) throw new Error(m || 'expected truthy'); };

const PKG = '0x44c8cb3be55791e4710206879cef2da6f795a226f95cb3e76b184d74d1ed5601';

function bundleFor(bytes, extra = {}) {
  const digest = sha256Hex(bytes);
  return {
    bundleVersion: BUNDLE_VERSION,
    certificate: { id: 'TEST-0001', encoding: 'base64', bytes: Buffer.from(bytes).toString('base64'), sha256: digest },
    anchors: [{ chain: 'walrus', network: 'mainnet', kind: 'walrus-blob', reference: 'blob-test', committedDigest: digest }],
    ...extra,
  };
}

/** Build bytes shaped like real Seal ciphertext: 0x00 || 32-byte package id || body. */
function sealBytes(pkgHex = PKG, body = 'ciphertext-body') {
  return Buffer.concat([
    Buffer.from([0x00]),
    Buffer.from(pkgHex.replace(/^0x/, ''), 'hex'),
    Buffer.from(body, 'utf8'),
  ]);
}

console.log('\ncore — happy path');
t('verifies a well-formed bundle', () => {
  const v = verifyBundle(bundleFor(Buffer.from('hello certificate')));
  ok(v.ok, 'should verify');
  eq(v.mode, 'offline');
  eq(v.errors.length, 0);
  eq(v.anchors[0].checked, 'offline');
});

t('reports the real sha-256', () => {
  const bytes = Buffer.from('hello certificate');
  const expect = createHash('sha256').update(bytes).digest('hex');
  eq(verifyBundle(bundleFor(bytes)).content.sha256, expect);
});

t('offline verdict does NOT claim the chain was observed', () => {
  const v = verifyBundle(bundleFor(Buffer.from('x')));
  ok(/NOT independently observed/i.test(v.proves), 'must disclose the offline limit');
});

t('never claims the contents are true', () => {
  const v = verifyBundle(bundleFor(Buffer.from('x')));
  ok(/does NOT attest/i.test(v.proves) && /issuer is the source of truth/i.test(v.proves));
});

console.log('\ncore — tamper detection');
t('detects a flipped byte', () => {
  const b = bundleFor(Buffer.from('hello certificate'));
  b.certificate.bytes = Buffer.from('hello certificatX').toString('base64');
  const v = verifyBundle(b);
  ok(!v.ok, 'must fail');
  ok(v.errors.some(e => /disagrees with the bytes/.test(e)));
});

t('detects an anchor that commits to different content', () => {
  const b = bundleFor(Buffer.from('hello certificate'));
  b.anchors[0].committedDigest = 'f'.repeat(64);
  const v = verifyBundle(b);
  ok(!v.ok);
  ok(v.errors.some(e => /does not match the committed digest/.test(e)));
});

t('rejects a bundle with no anchors', () => {
  const b = bundleFor(Buffer.from('x')); b.anchors = [];
  const v = verifyBundle(b);
  ok(!v.ok);
  ok(v.errors.some(e => /no anchors/.test(e)));
});

t('rejects an unsupported bundle version', () => {
  const b = bundleFor(Buffer.from('x')); b.bundleVersion = '9.0';
  ok(validateBundle(b).some(e => /unsupported bundleVersion/.test(e)));
});

t('rejects a malformed digest', () => {
  const b = bundleFor(Buffer.from('x')); b.anchors[0].committedDigest = 'not-a-digest';
  ok(!verifyBundle(b).ok);
});

console.log('\ncore — online observation overrides assertion');
t('a lying bundle is caught when the chain disagrees', () => {
  const bytes = Buffer.from('hello certificate');
  const b = bundleFor(bytes);
  const v = verifyBundle(b, { liveAnchors: [{ index: 0, observedDigest: 'a'.repeat(64) }] });
  ok(!v.ok, 'must fail when chain disagrees with the bundle');
  ok(v.errors.some(e => /misrepresents the anchor/.test(e)));
  eq(v.anchors[0].checked, 'online');
});

t('online confirmation upgrades the claim', () => {
  const bytes = Buffer.from('hello certificate');
  const b = bundleFor(bytes);
  const v = verifyBundle(b, { liveAnchors: [{ index: 0, observedDigest: sha256Hex(bytes) }] });
  ok(v.ok);
  eq(v.mode, 'online');
  ok(/verified against the chain directly/i.test(v.proves));
});

t('a failed live check degrades to a warning, not a false pass', () => {
  const b = bundleFor(Buffer.from('x'));
  const v = verifyBundle(b, { liveAnchors: [{ index: 0, error: 'RPC timeout' }] });
  ok(v.ok, 'still verifies against the asserted commitment');
  eq(v.anchors[0].checked, 'offline');
  ok(v.warnings.some(w => /live check failed/.test(w)));
});

console.log('\nseal');
t('recognises Seal ciphertext and reads the policy off the wire', () => {
  const s = inspectSeal(sealBytes(), PKG);
  ok(s.looksEncrypted);
  eq(s.packageIdOnWire.toLowerCase(), PKG.toLowerCase());
  eq(s.matchesDeclared, true);
});

t('catches ciphertext bound to a DIFFERENT policy', () => {
  const other = '0x' + '11'.repeat(32);
  const b = bundleFor(sealBytes(other), { seal: { gated: true, packageId: PKG } });
  const v = verifyBundle(b);
  ok(!v.ok);
  ok(v.errors.some(e => /Seal policy mismatch/.test(e)));
});

t('catches a bundle claiming gated over plaintext', () => {
  const b = bundleFor(Buffer.from('plain text'), { seal: { gated: true, packageId: PKG } });
  const v = verifyBundle(b);
  ok(!v.ok);
  ok(v.errors.some(e => /declares seal.gated but the bytes are not Seal ciphertext/.test(e)));
});

t('gated ciphertext with NO declared packageId warns instead of implying a verified binding', () => {
  const ct = sealBytes(PKG);
  // seal block present, but no packageId to check the wire value against
  const b = bundleFor(ct, { seal: { gated: true } });
  const v = verifyBundle(b);
  ok(v.ok, 'bundle is still valid — absence of a declared policy is not a failure');
  eq(v.seal.policyVerified, false, 'policyVerified must be false, not undefined');
  ok(v.warnings.some(w => /NOT verified/i.test(w)), 'must warn that the policy binding was not verified');
  eq(v.seal.packageIdOnWire, PKG, 'still reports what it observed off the wire');
});

t('gated ciphertext WITH a matching declared packageId is marked verified', () => {
  const ct = sealBytes(PKG);
  const v = verifyBundle(bundleFor(ct, { seal: { gated: true, packageId: PKG } }));
  ok(v.ok);
  eq(v.seal.policyVerified, true);
  eq(v.warnings.filter(w => /NOT verified/i.test(w)).length, 0, 'no spurious warning when the policy IS verified');
});

t('never exposes contents', () => {
  const b = bundleFor(sealBytes(), { seal: { gated: true, packageId: PKG, allowlist: '0xabc', authorized: ['0xdef'] } });
  const v = verifyBundle(b);
  eq(v.seal.contentsExposed, false);
  ok(!JSON.stringify(v).includes('ciphertext-body'), 'verdict must not carry payload');
});

console.log('\ntokenURI digest honesty');
t('hashes an inline data: URI', () => {
  const payload = Buffer.from('{"name":"COA"}');
  const d = digestFromTokenURI('data:application/json;base64,' + payload.toString('base64'));
  ok(d.digestible);
  eq(sha256Hex(d.bytes), sha256Hex(payload));
});

t('REFUSES to treat a pointer URI as a commitment', () => {
  for (const uri of ['ipfs://QmAbc', 'https://example.com/x.json', 'walrus://blob']) {
    const d = digestFromTokenURI(uri);
    ok(!d.digestible, `${uri} must not be digestible`);
    ok(/commits to a location, not to bytes/.test(d.reason));
  }
});

/**
 * Endpoint fallback. Still offline: the transport is injected, so this exercises the
 * fallback CONTROL FLOW without touching a network.
 */
console.log('\nendpoint fallback (online path, tested offline)');
const ta = async (name, fn) => {
  try { await fn(); console.log(`  ✓ ${name}`); pass++; }
  catch (e) { console.log(`  ✗ ${name}\n      ${e.message}`); fail++; }
};

await ta('falls through a deprecated endpoint to a live one', async () => {
  const tried = [];
  const got = await tryEndpoints(['https://sunset.example', 'https://live.example'], async (url) => {
    tried.push(url);
    if (url.includes('sunset')) throw new Error('JSON-RPC on public fullnodes has been deprecated');
    return 'observed';
  });
  eq(got, 'observed');
  eq(tried.length, 2, 'must try the second endpoint after the first fails');
});

await ta('stops at the first endpoint that answers', async () => {
  const tried = [];
  await tryEndpoints(['https://a.example', 'https://b.example'], async (url) => { tried.push(url); return 'ok'; });
  eq(tried.length, 1);
});

await ta('names every endpoint when all of them fail', async () => {
  let err = null;
  try {
    await tryEndpoints(['https://a.example', 'https://b.example'],
      async (url) => { throw new Error('unreachable ' + url); });
  } catch (e) { err = e; }
  ok(err, 'must throw when nothing answers — silence is not a pass');
  ok(/all 2 endpoint\(s\) failed/.test(err.message), err?.message);
  ok(/a\.example/.test(err.message) && /b\.example/.test(err.message), 'both endpoints must be named');
});

await ta('a single URL still works unchanged', async () => {
  eq(await tryEndpoints('https://only.example', async () => 'ok'), 'ok');
});

console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
