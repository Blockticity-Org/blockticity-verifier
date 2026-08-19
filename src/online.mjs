/**
 * ONLINE MODE — a thin wrapper over the offline core.
 *
 * It does exactly two jobs:
 *   1. gather observations from Walrus / the anchor chains
 *   2. hand them to verifyBundle(), which forms the verdict
 *
 * It never decides anything itself. That separation is deliberate: it means the online
 * path cannot be more permissive than the offline one, and the offline core stays the
 * single audited surface.
 */

import { verifyBundle, sha256Hex, BUNDLE_VERSION } from './core.mjs';
import { fetchWalrusBytes, evmTokenURI, digestFromTokenURI } from './chains.mjs';
import { suiAllowlistMembers, SUI_DEFAULTS } from './sui.mjs';

/**
 * Public endpoint defaults. Every one is overridable — a verifier that only works
 * against endpoints WE choose is not independent, which would defeat the purpose.
 *
 * EVM and Walrus values may be a single URL or a fallback list tried in order.
 *
 * Sui is a different shape on purpose: `{ grpc, graphql }`, tried in that order. Sui
 * Foundation disabled JSON-RPC on mainnet full nodes in July 2026 and removes it from the
 * node software entirely in mid-October 2026, so the old JSON-RPC host list was not
 * redundancy, it was several hosts sharing one expiry date. gRPC is the like-for-like
 * replacement; GraphQL is kept behind it as a genuinely independent second protocol. See
 * sui.mjs — still no dependencies.
 *
 * None of this touches the offline path, which is the point of the offline path.
 */
export const DEFAULT_ENDPOINTS = {
  walrusAggregator: 'https://aggregator.walrus-mainnet.walrus.space',
  sui: SUI_DEFAULTS,
  evm: {
    28530: 'https://subnets.avax.network/btic/mainnet/rpc', // Blockticity L1
    43114: 'https://api.avax.network/ext/bc/C/rpc',         // Avalanche C-Chain
    1:     'https://ethereum-rpc.publicnode.com',
    137:   'https://polygon-bor-rpc.publicnode.com',
  },
};

function evmRpcFor(anchor, endpoints) {
  if (anchor.rpc) return anchor.rpc;
  const id = Number(anchor.network ?? anchor.chainId);
  const rpc = endpoints.evm?.[id];
  if (!rpc) throw new Error(`no RPC configured for EVM chain ${anchor.network ?? '?'} — pass anchors[].rpc`);
  return rpc;
}

const EVM_CHAINS = new Set(['evm', 'avalanche', 'ethereum', 'polygon', 'xdc', 'base']);

/**
 * Observe each anchor on its own chain.
 * One anchor failing does NOT abort the rest — a partial observation is still more than
 * none, and the verdict records precisely which anchors were confirmed live and which
 * fell back to the bundle's assertion.
 */
export async function observeAnchors(bundle, endpoints = DEFAULT_ENDPOINTS) {
  const results = await Promise.all((bundle.anchors || []).map(async (a, index) => {
    try {
      const chain = String(a.chain || '').toLowerCase();

      if (chain === 'sui' || chain === 'walrus') {
        // The storage layer IS the anchor here: pull the bytes Walrus serves and hash them.
        const bytes = await fetchWalrusBytes(
          a.aggregator || bundle.storage?.aggregator || endpoints.walrusAggregator,
          { blobId: a.reference || a.blobId || bundle.storage?.blobId,
            patchId: a.patchId || bundle.storage?.patchId });
        return { index, observedDigest: sha256Hex(bytes), source: 'walrus-aggregator' };
      }

      if (EVM_CHAINS.has(chain)) {
        const uri = await evmTokenURI(evmRpcFor(a, endpoints), a.contract, a.tokenId ?? a.reference);
        const d = digestFromTokenURI(uri);
        if (!d.digestible) {
          // Honest partial result: we read the chain, but it commits to a pointer.
          return { index, error: `read tokenURI but could not derive a digest — ${d.reason}` };
        }
        return { index, observedDigest: sha256Hex(d.bytes), source: 'erc721-tokenuri(data:)' };
      }

      return { index, error: `unsupported chain "${a.chain}"` };
    } catch (e) {
      return { index, error: e.message };
    }
  }));
  return results;
}

/** Confirm the Seal allowlist on-chain, so "who is authorized" is observed, not asserted. */
export async function observeSeal(bundle, endpoints = DEFAULT_ENDPOINTS) {
  if (!bundle.seal?.allowlist) return null;
  try {
    return await suiAllowlistMembers(endpoints.sui, bundle.seal.allowlist);
  } catch (e) {
    return { error: e.message };
  }
}

/**
 * Verify a bundle with live observation. Same verdict shape as offline, with
 * `mode: "online"` and per-anchor `checked: "online"` where confirmation succeeded.
 */
export async function verifyOnline(bundle, endpoints = DEFAULT_ENDPOINTS) {
  const liveAnchors = await observeAnchors(bundle, endpoints);
  const verdict = verifyBundle(bundle, { liveAnchors });

  const seal = await observeSeal(bundle, endpoints);
  if (seal && verdict.seal) {
    if (seal.error) {
      verdict.warnings.push(`could not read the Seal allowlist on-chain — ${seal.error}`);
    } else {
      // Record HOW it was observed. A reader who cannot tell which transport produced a
      // result cannot judge how much to trust it, or reproduce it.
      verdict.seal.observedAllowlist = { name: seal.name, members: seal.members, via: seal.transport };
      const declared = (verdict.seal.authorized || []).map(s => String(s).toLowerCase());
      const onChain = (seal.members || []).map(s => String(s).toLowerCase());
      const missing = declared.filter(d => !onChain.includes(d));
      if (missing.length) {
        verdict.warnings.push(
          `bundle lists ${missing.length} authorized address(es) that are NOT on the on-chain allowlist`);
      }
      verdict.seal.authorizedConfirmed = missing.length === 0;
    }
  }
  return verdict;
}

/**
 * Build a self-contained proof bundle by fetching from Walrus.
 * This is how you produce something a third party can verify with the wifi off.
 */
export async function buildBundle(desc, endpoints = DEFAULT_ENDPOINTS) {
  const agg = desc.aggregator || endpoints.walrusAggregator;
  const bytes = await fetchWalrusBytes(agg, { blobId: desc.blobId, patchId: desc.patchId });
  const digest = sha256Hex(bytes);

  const anchors = [];
  anchors.push({
    chain: 'walrus',
    network: desc.walrusNetwork || 'mainnet',
    kind: 'walrus-blob',
    reference: desc.blobId ?? null,
    patchId: desc.patchId ?? null,
    committedDigest: digest,
  });

  if (desc.evm) {
    const a = {
      chain: desc.evm.chain || 'evm',
      network: desc.evm.chainId,
      kind: 'erc721-tokenuri',
      contract: desc.evm.contract,
      tokenId: String(desc.evm.tokenId),
      committedDigest: null,
    };
    try {
      const uri = await evmTokenURI(evmRpcFor({ network: desc.evm.chainId, rpc: desc.evm.rpc }, endpoints),
                                    desc.evm.contract, desc.evm.tokenId);
      const d = digestFromTokenURI(uri);
      a.tokenURI = uri;
      a.committedDigest = d.digestible ? sha256Hex(d.bytes) : digest;
      if (!d.digestible) a.note = d.reason;
    } catch (e) {
      a.note = `could not read tokenURI at build time — ${e.message}`;
      a.committedDigest = digest;
    }
    anchors.push(a);
  }

  return {
    bundleVersion: BUNDLE_VERSION,
    generated: new Date().toISOString(),
    certificate: {
      id: desc.id ?? null,
      encoding: 'base64',
      bytes: bytes.toString('base64'),
      sha256: digest,
    },
    storage: {
      network: 'walrus-' + (desc.walrusNetwork || 'mainnet'),
      blobId: desc.blobId ?? null,
      patchId: desc.patchId ?? null,
      aggregator: agg,
    },
    anchors,
    ...(desc.seal ? { seal: desc.seal } : {}),
  };
}
