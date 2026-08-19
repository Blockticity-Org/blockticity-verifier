/**
 * SUI TRANSPORT — gRPC first, GraphQL as a second opinion, zero dependencies.
 *
 * The verifier reads exactly one thing off Sui: the Seal allowlist object, so that
 * "who is authorized to decrypt" can be *observed* rather than taken from the bundle's
 * word. One object read. That is the whole requirement, and it is worth stating plainly
 * because it is what makes a hand-rolled client reasonable instead of reckless.
 *
 * Why not JSON-RPC any more
 * -------------------------
 * Sui Foundation disabled JSON-RPC on its mainnet full nodes the week of 2026-07-27, and
 * full decommission (code removal, so no operator can serve it) is set for mid-October
 * 2026. Third-party endpoints still answer today. That is borrowed time with a published
 * expiry date, not redundancy: a list of hosts does not survive the removal of the method
 * they all implement. Mysten's own guidance is gRPC for backend clients, GraphQL where
 * you need indexed or historical queries. So we moved, rather than collecting more hosts.
 *
 * Why not just add a dependency
 * -----------------------------
 * A verifier exists to be audited by people who do not trust us, including in air-gapped
 * environments. Every dependency is a thing they must also audit and a thing that can be
 * withdrawn. gRPC needs HTTP/2, which Node ships in `node:http2`, and the protobuf we
 * touch is three fields out and a handful in. That is a smaller surface than the transitive
 * closure of an SDK. It also keeps us clear of Grant Agreement §4.1(o).
 *
 * The offline core does not import this file and never will.
 */

import http2 from 'node:http2';

const TIMEOUT_MS = 20000;

/* ------------------------------------------------------ protobuf: encoding */
/* Only what a GetObjectRequest needs: varints, tags, length-delimited strings. */

function varint(n) {
  const out = [];
  let v = BigInt(n);
  do { let b = Number(v & 0x7fn); v >>= 7n; if (v) b |= 0x80; out.push(b); } while (v);
  return Buffer.from(out);
}

function lenDelim(field, buf) {
  return Buffer.concat([varint((field << 3) | 2), varint(buf.length), buf]);
}

function pstr(field, s) {
  return lenDelim(field, Buffer.from(s, 'utf8'));
}

/* ------------------------------------------------------ protobuf: decoding */

function readVarint(buf, i) {
  let shift = 0n, val = 0n, b;
  do {
    if (i >= buf.length) throw new Error('truncated varint');
    b = buf[i++];
    val |= BigInt(b & 0x7f) << shift;
    shift += 7n;
  } while (b & 0x80);
  return [val, i];
}

/**
 * Decode a protobuf message into `{ fieldNumber: [{ wire, value }] }`.
 *
 * Deliberately schema-less: it walks the wire format and keeps what it finds. Fields we
 * do not know about are carried, not rejected, which is exactly the tolerance protobuf
 * is designed for and means a server-side schema addition cannot break verification.
 */
function decodeMessage(buf) {
  const out = {};
  let i = 0;
  while (i < buf.length) {
    let key; [key, i] = readVarint(buf, i);
    const field = Number(key >> 3n);
    const wire = Number(key & 7n);
    let value;
    if (wire === 0) { [value, i] = readVarint(buf, i); }
    else if (wire === 2) {
      let len; [len, i] = readVarint(buf, i);
      const n = Number(len);
      if (i + n > buf.length) throw new Error('truncated length-delimited field');
      value = buf.subarray(i, i + n); i += n;
    }
    else if (wire === 5) { value = buf.readUInt32LE(i); i += 4; }
    else if (wire === 1) { value = buf.readDoubleLE(i); i += 8; }
    else throw new Error(`unsupported protobuf wire type ${wire}`);
    (out[field] ||= []).push({ wire, value });
  }
  return out;
}

/* ------------------------------- google.protobuf.Value / Struct / ListValue */
/* `Object.json` (field 100) is a Value, which is how we read a Move struct without
 * carrying a BCS decoder and a Move type system around with us. */

function decodeValue(buf) {
  const f = decodeMessage(buf);
  if (f[1]) return null;                                // null_value
  if (f[2]) return f[2][0].value;                       // number_value
  if (f[3]) return f[3][0].value.toString('utf8');      // string_value
  if (f[4]) return Number(f[4][0].value) !== 0;         // bool_value
  if (f[5]) return decodeStruct(f[5][0].value);         // struct_value
  if (f[6]) return decodeListValue(f[6][0].value);      // list_value
  return undefined;
}

function decodeStruct(buf) {
  const out = {};
  for (const entry of decodeMessage(buf)[1] || []) {    // fields = map<string, Value>
    const kv = decodeMessage(entry.value);
    if (!kv[1]) continue;
    out[kv[1][0].value.toString('utf8')] = kv[2] ? decodeValue(kv[2][0].value) : null;
  }
  return out;
}

function decodeListValue(buf) {
  return (decodeMessage(buf)[1] || []).map(v => decodeValue(v.value));
}

/* --------------------------------------------------------- gRPC over HTTP/2 */

/**
 * One unary gRPC call. Length-prefixed message in, length-prefixed message out.
 *
 * The status can arrive in headers (a trailers-only response, which is how gRPC reports
 * most errors) or in trailers, so both are read. A non-zero status is thrown with the
 * server's own message: an endpoint that refuses must degrade the claim, never silently
 * produce a pass.
 */
function grpcUnary(baseUrl, path, message, { timeoutMs = TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    let session;
    const done = (fn, arg) => { try { session?.close(); } catch { /* already gone */ } fn(arg); };
    try {
      session = http2.connect(baseUrl);
    } catch (e) {
      return reject(new Error(`cannot open HTTP/2 session to ${baseUrl} — ${e.message}`));
    }
    session.on('error', e => done(reject, new Error(`${baseUrl} — ${e.message}`)));

    const prefix = Buffer.alloc(5);
    prefix.writeUInt8(0, 0);                    // not compressed
    prefix.writeUInt32BE(message.length, 1);

    const req = session.request({
      ':method': 'POST',
      ':path': path,
      'content-type': 'application/grpc+proto',
      'te': 'trailers',
      'grpc-accept-encoding': 'identity',
    });
    req.setTimeout(timeoutMs, () => { try { req.close(); } catch {} done(reject, new Error(`${baseUrl} — timed out after ${timeoutMs}ms`)); });

    let status = null, statusMessage = null;
    const takeStatus = h => {
      if (h && h['grpc-status'] != null) { status = String(h['grpc-status']); statusMessage = h['grpc-message']; }
    };
    const chunks = [];
    req.on('response', takeStatus);
    req.on('trailers', takeStatus);
    req.on('data', c => chunks.push(c));
    req.on('error', e => done(reject, new Error(`${baseUrl} — ${e.message}`)));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      if (status !== null && status !== '0') {
        return done(reject, new Error(`${baseUrl} — gRPC status ${status}: ${decodeURIComponent(statusMessage || 'no message')}`));
      }
      if (body.length < 5) return done(reject, new Error(`${baseUrl} — empty gRPC response`));
      const len = body.readUInt32BE(1);
      done(resolve, body.subarray(5, 5 + len));
    });
    req.end(Buffer.concat([prefix, message]));
  });
}

/** Field numbers from sui/rpc/v2/object.proto — the only schema knowledge we hold. */
const OBJ_ID = 2, OBJ_TYPE = 6, OBJ_JSON = 100;

/**
 * `sui.rpc.v2.LedgerService/GetObject`, asking only for the fields we use.
 *
 * The read mask matters beyond politeness: without it the server defaults to
 * id/version/digest and the object's contents never arrive.
 */
async function getObjectGrpc(baseUrl, objectId, opts = {}) {
  const readMask = lenDelim(3, Buffer.concat([
    pstr(1, 'object_id'), pstr(1, 'object_type'), pstr(1, 'json'),
  ]));
  const request = Buffer.concat([pstr(1, objectId), readMask]);
  const service = opts.service || 'sui.rpc.v2.LedgerService';

  const respBytes = await grpcUnary(baseUrl, `/${service}/GetObject`, request, opts);
  const resp = decodeMessage(respBytes);
  if (!resp[1]) throw new Error(`object ${objectId} not returned by ${baseUrl}`);
  const obj = decodeMessage(resp[1][0].value);
  return {
    objectId: obj[OBJ_ID]?.[0].value.toString('utf8') ?? objectId,
    objectType: obj[OBJ_TYPE]?.[0].value.toString('utf8') ?? null,
    fields: obj[OBJ_JSON] ? decodeValue(obj[OBJ_JSON][0].value) : null,
    transport: `grpc ${baseUrl}`,
  };
}

/* ------------------------------------------------------------------ GraphQL */

/**
 * The same read over GraphQL RPC.
 *
 * Not a preference — Mysten's guidance is that GraphQL earns its place on joined or
 * historical queries, and this is neither. It is here as a *different protocol on a
 * different service*, so that the fallback path fails independently instead of being
 * three hosts that all die on the same day. That was the flaw in the previous version.
 */
async function getObjectGraphql(url, objectId, { timeoutMs = TIMEOUT_MS } = {}) {
  const query = `query($id: SuiAddress!) {
    object(address: $id) { address asMoveObject { contents { type { repr } json } } }
  }`;
  // fetch() reports transport failures as a bare "fetch failed", which is useless in a
  // multi-endpoint error. Name the endpoint that failed, always.
  let r;
  try {
    r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, variables: { id: objectId } }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    throw new Error(`${url} — ${e.cause?.message || e.message}`);
  }
  if (!r.ok) throw new Error(`${url} — HTTP ${r.status}`);
  const body = await r.json();
  if (body.errors?.length) throw new Error(`${url} — ${body.errors.map(e => e.message).join('; ')}`);
  const move = body.data?.object?.asMoveObject;
  if (!move) throw new Error(`${url} — object ${objectId} not found`);
  return {
    objectId: body.data.object.address,
    objectType: move.contents?.type?.repr ?? null,
    fields: move.contents?.json ?? null,
    transport: `graphql ${url}`,
  };
}

/* ------------------------------------------------------------- public API */

/**
 * Default Sui endpoints, in the order they are tried.
 *
 * Public load-balancer URLs are fine for a verifier — this is one occasional read, not a
 * production workload — but every entry is overridable, and anyone running their own full
 * node should point at it. A verifier that only works against endpoints WE choose is not
 * independent, which would defeat the purpose of publishing it.
 */
export const SUI_DEFAULTS = {
  grpc: ['https://fullnode.mainnet.sui.io:443'],
  graphql: ['https://graphql.mainnet.sui.io/graphql'],
};

function normalizeEndpoints(sui) {
  if (!sui) return SUI_DEFAULTS;
  if (typeof sui === 'string') return { grpc: [sui], graphql: [] };
  if (Array.isArray(sui)) return { grpc: sui, graphql: [] };
  return {
    grpc: [].concat(sui.grpc ?? []).filter(Boolean),
    graphql: [].concat(sui.graphql ?? []).filter(Boolean),
  };
}

/**
 * Read a Sui object, trying gRPC then GraphQL, and report which transport was used.
 *
 * If every transport fails we throw naming all of them. The caller turns that into a
 * warning and an unobserved anchor, never a pass.
 */
export async function suiGetObject(endpoints, objectId, opts = {}) {
  const { grpc, graphql } = normalizeEndpoints(endpoints);
  if (!grpc.length && !graphql.length) throw new Error('no Sui endpoint configured');

  const failures = [];
  for (const url of grpc) {
    try { return await getObjectGrpc(url, objectId, opts); }
    catch (e) { failures.push(e.message); }
  }
  for (const url of graphql) {
    try { return await getObjectGraphql(url, objectId, opts); }
    catch (e) { failures.push(e.message); }
  }
  throw new Error(`could not read Sui object ${objectId}: ${failures.join(' ; ')}`);
}

/**
 * Read the on-chain Seal allowlist membership.
 *
 * Reports WHO may decrypt. It never touches contents, which is the whole reason a bundle
 * for a gated certificate is safe to publish: authorization is public, the certificate
 * stays sealed.
 */
export async function suiAllowlistMembers(endpoints, allowlistId, opts = {}) {
  const res = await suiGetObject(endpoints, allowlistId, opts);
  const f = res.fields;
  if (!f || typeof f !== 'object') {
    throw new Error(`allowlist ${allowlistId} has no readable contents`);
  }
  const list = f.list ?? f.members ?? [];
  return {
    id: res.objectId,
    name: f.name ?? null,
    members: Array.isArray(list) ? list : [],
    type: res.objectType,
    transport: res.transport,
  };
}

/* Exported for tests: the codec is the part worth testing without a network. */
export const _internals = { decodeMessage, decodeValue, decodeStruct, decodeListValue, varint, lenDelim, pstr, normalizeEndpoints };
