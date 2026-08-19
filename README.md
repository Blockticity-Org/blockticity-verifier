# blockticity-verifier

Verify a Certificate of Authenticity **without trusting the issuer, the storage network, or any live service.**

Zero dependencies. Runs offline by default.

```bash
git clone https://github.com/Blockticity-Org/blockticity-verifier
cd blockticity-verifier
node src/cli.mjs verify examples/example-bundle.json
```

```
  ✅ VERIFIED

  certificate   PHASE1-PROOF-0001
  mode          offline  (no network calls)
  sha-256       39f0656c7e824b2a1f8c20ad0852ad0f5893a29fd7e68063150e39eb2b4d4827

  ANCHORS
    ✓ walrus/mainnet       walrus-blob
        commitment 39f0656c…4827
        checked    offline  (asserted by the bundle, not observed)

  SEAL
    gated            ✓
    policy package   0x44c8cb3b…5601
    contents exposed ✗  — verification never decrypts
```

## What this proves

**That the certificate has not changed since it was anchored.** The bytes hash to the
digest committed on-chain, and — for gated certificates — the ciphertext is genuinely
bound to the access policy it claims.

## What this does not prove

**That the certificate is telling the truth.**

If a laboratory issues a certificate saying a shipment is 99.9% pure, this tool confirms
that nobody altered that certificate afterwards. It does not confirm the purity, and it
cannot. The issuer is the source of truth. We make their record tamper-evident.

That distinction is the whole point of publishing this. A verifier that blurred it would
be worse than no verifier, because it would launder an unverifiable claim into a
verifiable-looking one.

There is a second, narrower limit worth stating plainly. **Offline, the on-chain
commitment is an assertion inside the bundle.** The tool proves the bytes match that
commitment; it has not itself watched the chain. Every anchor is labelled `offline`
(asserted) or `online` (observed), and the verdict text says which. Run `--online`, or
check the anchor references yourself, to close it.

## Two modes

**Offline** — the default. Takes a self-contained proof bundle, returns a verdict, makes
zero network calls. Works with no internet, no storage network reachable, no RPC
endpoint, and inside an isolated boundary.

**Online** — `--online`. Fetches the certificate from storage and reads each anchor from
its chain, then hands those observations to the same offline core. Online can never be
more permissive than offline; it only upgrades assertions into observations.

Why the offline path is the important one: a proof that requires calling a live service
is only as durable as that service. When AWS retired its verifiable-ledger product in
2025, every proof that depended on its endpoint became uncheckable — the data was fine,
the verifier was gone. A bundle you can check on a laptop with the wifi off does not have
that failure mode, and it is what a federal reviewer or a court actually needs.

## Install

Clone and run — there is nothing to build:

```bash
git clone https://github.com/Blockticity-Org/blockticity-verifier
cd blockticity-verifier
node src/cli.mjs verify examples/example-bundle.json
```

An npm package (`npx @blockticity/verifier`) is planned; until it is published, use the
clone above.

Requires Node 20+. No dependencies — `node:crypto`, `fetch` and `node:http2` only.
Deliberate: a verifier nobody can audit is not doing its job, and a small dependency tree
is a small supply-chain surface.

### How the online path talks to each chain

| Chain | Transport | Why |
|---|---|---|
| Walrus | HTTP aggregator | Public read, no client library needed |
| EVM (Avalanche, Ethereum, Polygon) | JSON-RPC `eth_call` | One `tokenURI` read; ~20 lines of ABI encoding |
| Sui | **gRPC**, falling back to **GraphQL** | Sui Foundation disabled JSON-RPC on mainnet full nodes in July 2026 and removes it from the node software in mid-October 2026 |

The Sui adapter (`src/sui.mjs`) speaks gRPC directly over `node:http2` with a hand-rolled
protobuf codec, because the entire requirement is one `GetObject` call to read the Seal
allowlist. Roughly 200 lines against an SDK's transitive dependency tree, which matters
when the point of the tool is that a stranger can audit it.

GraphQL sits behind gRPC as a fallback, and the distinction is the design: a list of
*hosts* survives one operator going away, but only a second *protocol* survives a method
being withdrawn. The verdict records which transport was used
(`seal.observedAllowlist.via`) so any result can be reproduced.

## Usage

`btverify` is the installed command name. Until the npm package is published, run it from
a clone as `node src/cli.mjs` — the arguments are identical.

```bash
# verify offline (default)
btverify verify bundle.json

# verify and confirm every anchor against its chain
btverify verify bundle.json --online

# machine-readable, for CI
btverify verify bundle.json --json

# build a self-contained bundle others can verify offline
btverify bundle --blob <walrusBlobId> --id <certificateId> -o bundle.json

# quilted content MUST be fetched by patch id
btverify bundle --patch <quiltPatchId> --id <certificateId> -o bundle.json

# also anchor against an ERC-721 token on any EVM chain
btverify bundle --blob <blobId> \
  --evm-contract 0x7D1955F814f25Ec2065C01B9bFc0AcC29B3f2926 \
  --evm-token <tokenId> --evm-chain 28530 -o bundle.json
```

Exit codes: `0` verified · `1` verification failed · `2` usage or runtime error.

## Library

```js
import { verifyBundle } from '@blockticity/verifier';          // offline, pure
import { verifyOnline, buildBundle } from '@blockticity/verifier/online';

const verdict = verifyBundle(JSON.parse(readFileSync('bundle.json', 'utf8')));
if (!verdict.ok) console.error(verdict.errors);
```

`verifyBundle()` is a pure function: no I/O, no clock, no randomness. Same bundle, same
verdict, forever.

## Multi-chain

Anchors are a list, and a certificate may carry several. Verification requires **all** of
them to agree.

| Chain | Anchor kind | What is read |
|---|---|---|
| Walrus / Sui | `walrus-blob` | stored bytes, hashed |
| Sui | Seal policy | policy package + allowlist membership |
| Avalanche, Ethereum, Polygon, any EVM | `erc721-tokenuri` | `tokenURI(tokenId)` |

Adding a chain means writing an adapter that returns an observed digest. The offline core
does not change.

**One honesty rule in the EVM adapter:** a `data:` URI carries the certificate inline, so
the chain genuinely commits to bytes and we hash them. Any other scheme (`ipfs://`,
`https://`) means the chain commits to a *location*. Resolving it would prove only what is
being served at that address today, which is a much weaker claim, so the tool refuses to
present it as a commitment and says why.

## Gated certificates

Certificates holding commercially sensitive data are encrypted with
[Seal](https://seal-docs.wal.app/), with decryption gated by an on-chain policy.

This verifier **never decrypts and never holds a key.** It reads the policy id from the
ciphertext header, confirms it matches the policy the bundle declares, and reports which
addresses are authorized. Public verifiability and private contents at the same time —
which is why a bundle for a gated certificate is safe to publish.

## Standards

Built to support [ASTM D8558-25](https://www.astm.org/d8558-25.html), *Standard Guide for
Supply Chain Traceability, Authentication, Verification, Validation, and Oversight Using
Emerging Technologies Including Blockchain*.

An open verifier is what lets a standard be adopted without adopting a vendor. Anyone can
check conformance with their own copy of this tool; nothing routes through us.

## Format

The proof bundle format is specified in [SPEC.md](./SPEC.md) and versioned. Bundles from
any issuer using the format verify with this tool.

## Tests

```bash
npm test
```

Runs fully offline. Covers tamper detection, anchor mismatch, a bundle that misrepresents
what the chain says, Seal policy binding, and the refusal to treat pointer URIs as
commitments.

## Contributing

Issues and pull requests welcome. Two rules:

1. **No dependencies** in `src/core.mjs`. Ever.
2. **Do not widen what the verdict claims.** If a change makes the tool assert something
   it has not actually checked, it will be rejected regardless of how convenient it is.

## License

[Apache-2.0](./LICENSE). Copyright 2026 POF Lucky Holdings Inc. (Blockticity).
