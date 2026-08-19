/**
 * CHAIN + STORAGE ADAPTERS  (online mode only)
 *
 * Every function here does network I/O and nothing else. None of them decide anything —
 * they gather observations and hand them to the offline core, which is the only place
 * a verdict is ever formed.
 *
 * Zero dependencies on purpose. ABI encoding for the one ERC-721 call we need is ~20
 * lines, and a verifier that drags in a web3 stack is a verifier nobody audits. It also
 * keeps us clear of Grant Agreement §4.1(o) — no dependency, no viral-licence surface.
 */

const TIMEOUT_MS = 20000;

/** Normalize `url | [url, ...]` into a list. */
function asList(x) {
  return (Array.isArray(x) ? x : [x]).filter(Boolean).map(String);
}

/**
 * Try each endpoint in order and return the first success.
 *
 * Every endpoint here belongs to somebody else, and any of them can be retired, so a
 * single hardcoded host is an unnecessary outage risk.
 *
 * Know what this does and does not buy. A list of hosts survives one operator going
 * away. It does not survive a *protocol* being withdrawn, because then every host on the
 * list fails at once for the same reason. That is why the Sui adapter moved to gRPC
 * instead of growing a longer list of JSON-RPC hosts (see sui.mjs), and why the fallback
 * there is a different protocol rather than another address.
 *
 * If every endpoint fails we throw with all of them named. The caller turns that into a
 * warning, never a pass: losing the ability to observe must degrade the claim, not
 * quietly weaken what the verdict asserts.
 *
 * Exported so the fallback can be tested without a network.
 */
export async function tryEndpoints(endpoints, attempt) {
  const urls = asList(endpoints);
  if (!urls.length) throw new Error('no endpoint configured');
  const failures = [];
  for (const url of urls) {
    try {
      return await attempt(url);
    } catch (e) {
      failures.push(`${url} — ${e.message}`);
    }
  }
  throw new Error(`all ${urls.length} endpoint(s) failed: ${failures.join(' ; ')}`);
}

async function jsonRpcOne(url, method, params) {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!r.ok) throw new Error(`${method} HTTP ${r.status}`);
  const j = await r.json();
  if (j.error) throw new Error(`${method}: ${j.error.message || JSON.stringify(j.error)}`);
  return j.result;
}

/** JSON-RPC against one endpoint or a fallback list of them. */
async function jsonRpc(urls, method, params) {
  return tryEndpoints(urls, url => jsonRpcOne(url, method, params));
}

/* ------------------------------------------------------------------ Walrus */

/**
 * Pull the stored bytes back out of Walrus.
 * Quilted content MUST be fetched by patchId — reading the quilt blob returns the whole
 * container, not the file, so hashing it can never match. That mistake cost us a bad
 * verification pass once; the ordering below encodes the lesson.
 */
export async function fetchWalrusBytes(aggregator, { blobId, patchId } = {}) {
  if (!patchId && !blobId) throw new Error('need blobId or patchId');
  const aggregators = asList(aggregator).length
    ? asList(aggregator)
    : ['https://aggregator.walrus-mainnet.walrus.space'];

  return tryEndpoints(aggregators, async (agg) => {
    const base = agg.replace(/\/$/, '');
    const url = patchId
      ? `${base}/v1/blobs/by-quilt-patch-id/${patchId}`
      : `${base}/v1/blobs/${blobId}`;
    const r = await fetch(url, { signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (!r.ok) throw new Error(`Walrus aggregator ${r.status} for ${patchId ? 'patch ' + patchId : 'blob ' + blobId}`);
    return Buffer.from(await r.arrayBuffer());
  });
}

/* --------------------------------------------------------------------- EVM */

const SEL_TOKEN_URI = '0xc87b56dd'; // keccak("tokenURI(uint256)")[0:4]

function encodeUint256(v) {
  return BigInt(v).toString(16).padStart(64, '0');
}

/** Decode a solidity `string` return value (offset, length, payload). */
function decodeAbiString(hex) {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length < 128) throw new Error('return data too short for a string');
  const offset = Number(BigInt('0x' + h.slice(0, 64))) * 2;
  const len = Number(BigInt('0x' + h.slice(offset, offset + 64)));
  const data = h.slice(offset + 64, offset + 64 + len * 2);
  return Buffer.from(data, 'hex').toString('utf8');
}

/** Read ERC-721 tokenURI(tokenId) from any EVM chain. `rpcUrl` may be a fallback list. */
export async function evmTokenURI(rpcUrl, contract, tokenId) {
  const data = SEL_TOKEN_URI + encodeUint256(tokenId);
  const res = await jsonRpc(rpcUrl, 'eth_call', [{ to: contract, data }, 'latest']);
  if (!res || res === '0x') throw new Error(`tokenURI(${tokenId}) returned empty — token may not exist`);
  return decodeAbiString(res);
}

/**
 * Turn a tokenURI into an observed digest WHERE THAT IS HONEST.
 *
 * A `data:` URI carries the certificate itself, so the chain genuinely commits to the
 * content and we can hash it. Any other scheme (ipfs://, https://, walrus://) means the
 * chain commits to a POINTER, not to bytes — resolving it and hashing the result would
 * prove only that something is currently being served there, which is a different and
 * much weaker claim. We refuse to dress that up as an anchor.
 */
export function digestFromTokenURI(uri) {
  if (typeof uri !== 'string') return { digestible: false, reason: 'tokenURI is not a string' };
  if (!uri.startsWith('data:')) {
    return {
      digestible: false,
      uri,
      reason: `tokenURI is a pointer (${uri.slice(0, 24)}…), not inline content — ` +
              `the chain commits to a location, not to bytes`,
    };
  }
  const comma = uri.indexOf(',');
  if (comma < 0) return { digestible: false, uri, reason: 'malformed data: URI' };
  const meta = uri.slice(5, comma);
  const payload = uri.slice(comma + 1);
  const bytes = /;base64/i.test(meta)
    ? Buffer.from(payload, 'base64')
    : Buffer.from(decodeURIComponent(payload), 'utf8');
  return { digestible: true, uri, bytes };
}

/* --------------------------------------------------------------------- Sui */

/**
 * Sui reads live in `sui.mjs`, on gRPC with a GraphQL second opinion.
 *
 * They used to live here, on JSON-RPC with a list of fallback hosts. That was wrong in a
 * way worth recording: JSON-RPC is being removed from the node software itself in
 * mid-October 2026, so no length of host list survives it. Re-exported here so the
 * adapter surface stays in one place for anyone reading top-down.
 */
export { suiGetObject, suiAllowlistMembers, SUI_DEFAULTS } from './sui.mjs';
