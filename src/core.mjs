/**
 * OFFLINE VERIFICATION CORE
 *
 * Zero network calls. Zero dependencies. Given a proof bundle, this returns a verdict.
 *
 * This file is deliberately the whole trust story. Everything else in this repo —
 * the CLI, the online fetchers, the chain adapters — exists only to ASSEMBLE a bundle
 * and hand it to `verifyBundle()`. If you do not trust the online path, gather a bundle
 * however you like and call this directly.
 *
 * WHAT THIS PROVES
 *   The certificate bytes hash to the digest that the bundle records as committed
 *   on-chain, and (if gated) the bytes are genuinely Seal ciphertext bound to the
 *   declared policy package.
 *
 * WHAT THIS DOES NOT PROVE
 *   1. That the recorded commitment is what the chain ACTUALLY says. Offline, the
 *      commitment is an assertion inside the bundle. `checked: "offline"` marks this.
 *      Run the online mode (or check the anchor references yourself) to close it.
 *   2. That the certificate's CONTENTS are true. See README, "What this proves".
 *      The issuer is the source of truth; we only make their record tamper-evident.
 *
 * Being precise about (1) is the difference between a verifier and a rubber stamp.
 */

import { createHash, timingSafeEqual } from 'node:crypto';

export const BUNDLE_VERSION = '1.0';
const HEX64 = /^[0-9a-f]{64}$/i;

/** Constant-time hex digest comparison — avoids leaking position of first difference. */
function digestsEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (!HEX64.test(a) || !HEX64.test(b)) return false;
  const ba = Buffer.from(a.toLowerCase(), 'hex');
  const bb = Buffer.from(b.toLowerCase(), 'hex');
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

/**
 * Seal ciphertext self-identifies: byte 0 is the version/tag (0x00), followed by the
 * 32-byte policy package id. We check the SHAPE and the declared package — we never
 * attempt decryption, and this function never sees plaintext.
 */
export function inspectSeal(bytes, declaredPackageId) {
  const out = { looksEncrypted: false, packageIdOnWire: null, matchesDeclared: null };
  if (!bytes || bytes.length < 33) return out;
  if (bytes[0] !== 0x00) return out;

  const pkg = '0x' + Buffer.from(bytes.subarray(1, 33)).toString('hex');
  out.looksEncrypted = true;
  out.packageIdOnWire = pkg;
  if (declaredPackageId) {
    out.matchesDeclared = pkg.toLowerCase() === String(declaredPackageId).toLowerCase();
  }
  return out;
}

/** Structural validation. Returns a list of human-readable problems (empty = fine). */
export function validateBundle(b) {
  const errs = [];
  if (!b || typeof b !== 'object') return ['bundle is not an object'];

  const major = String(b.bundleVersion || '').split('.')[0];
  if (!b.bundleVersion) errs.push('missing bundleVersion');
  else if (major !== '1') errs.push(`unsupported bundleVersion "${b.bundleVersion}" (this build understands 1.x)`);

  const c = b.certificate;
  if (!c || typeof c !== 'object') errs.push('missing certificate');
  else {
    if (!c.bytes) errs.push('missing certificate.bytes');
    if (c.encoding && c.encoding !== 'base64') errs.push(`unsupported certificate.encoding "${c.encoding}"`);
    if (c.sha256 && !HEX64.test(c.sha256)) errs.push('certificate.sha256 is not a 64-char hex digest');
  }

  if (!Array.isArray(b.anchors) || b.anchors.length === 0) {
    errs.push('bundle has no anchors — nothing commits these bytes to any chain');
  } else {
    b.anchors.forEach((a, i) => {
      if (!a || typeof a !== 'object') { errs.push(`anchors[${i}] is not an object`); return; }
      if (!a.chain) errs.push(`anchors[${i}] missing chain`);
      if (!a.committedDigest) errs.push(`anchors[${i}] missing committedDigest`);
      else if (!HEX64.test(a.committedDigest)) errs.push(`anchors[${i}].committedDigest is not a 64-char hex digest`);
    });
  }
  return errs;
}

function decodeBytes(cert) {
  try {
    return Buffer.from(cert.bytes, cert.encoding || 'base64');
  } catch {
    return null;
  }
}

/**
 * Verify a proof bundle. Pure function, no I/O.
 *
 * @param {object} bundle
 * @param {object} [opts]
 * @param {Array}  [opts.liveAnchors] results from an online pass, shaped
 *                 { index, observedDigest, source, error } — merged in so the verdict
 *                 can distinguish an asserted commitment from an observed one.
 * @returns {object} verdict
 */
export function verifyBundle(bundle, opts = {}) {
  const verdict = {
    ok: false,
    bundleVersion: bundle?.bundleVersion ?? null,
    certificateId: bundle?.certificate?.id ?? null,
    mode: opts.liveAnchors ? 'online' : 'offline',
    content: { sha256: null, byteLength: 0, selfConsistent: null },
    anchors: [],
    seal: null,
    warnings: [],
    errors: [],
    proves: null,
  };

  const structural = validateBundle(bundle);
  if (structural.length) {
    verdict.errors = structural;
    return verdict;
  }

  const bytes = decodeBytes(bundle.certificate);
  if (!bytes || bytes.length === 0) {
    verdict.errors.push('certificate.bytes could not be decoded');
    return verdict;
  }

  const computed = sha256Hex(bytes);
  verdict.content.sha256 = computed;
  verdict.content.byteLength = bytes.length;

  // If the bundle asserts its own digest, it must agree with the bytes it carries.
  if (bundle.certificate.sha256) {
    verdict.content.selfConsistent = digestsEqual(computed, bundle.certificate.sha256);
    if (!verdict.content.selfConsistent) {
      verdict.errors.push(
        `certificate.sha256 disagrees with the bytes in this bundle ` +
        `(declared ${bundle.certificate.sha256}, actual ${computed})`);
    }
  } else {
    verdict.content.selfConsistent = null;
    verdict.warnings.push('bundle does not declare certificate.sha256 — digest taken from the bytes alone');
  }

  const live = new Map((opts.liveAnchors || []).map(r => [r.index, r]));

  bundle.anchors.forEach((a, i) => {
    const row = {
      chain: a.chain,
      network: a.network ?? null,
      kind: a.kind ?? null,
      reference: a.reference ?? a.tokenId ?? a.blobId ?? null,
      contract: a.contract ?? a.packageId ?? null,
      committedDigest: a.committedDigest,
      digestMatches: digestsEqual(computed, a.committedDigest),
      checked: 'offline',
      observedDigest: null,
      observationMatchesBundle: null,
      error: null,
    };

    const l = live.get(i);
    if (l) {
      if (l.error) {
        row.error = l.error;
        verdict.warnings.push(`anchor[${i}] (${a.chain}): live check failed — ${l.error}`);
      } else if (l.observedDigest) {
        row.checked = 'online';
        row.observedDigest = l.observedDigest;
        row.observationMatchesBundle = digestsEqual(l.observedDigest, a.committedDigest);
        if (!row.observationMatchesBundle) {
          verdict.errors.push(
            `anchor[${i}] (${a.chain}): the chain says ${l.observedDigest} but the bundle ` +
            `claims ${a.committedDigest} — the bundle misrepresents the anchor`);
        }
        // The verdict must follow what was OBSERVED, not what was asserted.
        row.digestMatches = digestsEqual(computed, l.observedDigest);
      }
    }

    if (!row.digestMatches) {
      verdict.errors.push(
        `anchor[${i}] (${a.chain}${a.network ? '/' + a.network : ''}): certificate does not match ` +
        `the committed digest — expected ${row.committedDigest}, bytes hash to ${computed}`);
    }
    verdict.anchors.push(row);
  });

  // Seal: shape + declared-policy check. No decryption, no contents.
  const declaredPkg = bundle.seal?.packageId ?? null;
  const s = inspectSeal(bytes, declaredPkg);
  if (bundle.seal || s.looksEncrypted) {
    verdict.seal = {
      gated: s.looksEncrypted,
      declaredPackageId: declaredPkg,
      packageIdOnWire: s.packageIdOnWire,
      policyMatchesDeclared: s.matchesDeclared,
      allowlist: bundle.seal?.allowlist ?? null,
      authorized: Array.isArray(bundle.seal?.authorized) ? bundle.seal.authorized : [],
      contentsExposed: false,
    };
    if (bundle.seal?.gated === true && !s.looksEncrypted) {
      verdict.errors.push('bundle declares seal.gated but the bytes are not Seal ciphertext');
    }
    if (s.matchesDeclared === false) {
      verdict.errors.push(
        `Seal policy mismatch — bytes are bound to ${s.packageIdOnWire}, bundle declares ${declaredPkg}`);
    }
    // Ciphertext with nothing to check it against. The bytes ARE gated, but the bundle
    // never says to WHICH policy, so "gated" here is an observation about shape, not a
    // verified binding. Say so rather than let the verdict imply more than was checked.
    if (s.looksEncrypted && !declaredPkg) {
      verdict.seal.policyVerified = false;
      verdict.warnings.push(
        `certificate is Seal ciphertext bound to ${s.packageIdOnWire}, but the bundle declares ` +
        `no seal.packageId — the policy binding was NOT verified, only observed off the wire`);
    } else if (s.looksEncrypted && s.matchesDeclared === true) {
      verdict.seal.policyVerified = true;
    }
  }

  const anchorsOk = verdict.anchors.length > 0 && verdict.anchors.every(a => a.digestMatches);
  verdict.ok = verdict.errors.length === 0 && anchorsOk && verdict.content.selfConsistent !== false;

  const anyOnline = verdict.anchors.some(a => a.checked === 'online');
  verdict.proves = verdict.ok
    ? (anyOnline
        ? 'The certificate is byte-for-byte the document committed on-chain, verified against the chain directly. It does NOT attest that the certificate contents are true — the issuer is the source of truth.'
        : 'The certificate is byte-for-byte the document this bundle records as committed on-chain. The commitment itself was NOT independently observed — re-run online, or check the anchor references, to close that gap. It does NOT attest that the certificate contents are true — the issuer is the source of truth.')
    : 'Verification FAILED. Do not rely on this certificate.';

  return verdict;
}
