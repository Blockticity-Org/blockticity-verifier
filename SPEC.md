# Proof Bundle Format — v1.0

A **proof bundle** is a single self-contained JSON file holding everything needed to
verify a certificate **with no network access**: the certificate bytes, the digest each
chain commits to, and (for gated certificates) the access policy.

The format is versioned and published so that anyone — a customs authority, an auditor,
a court, a competing vendor — can receive a bundle from any source and check it with
their own tooling. Nothing here is specific to Blockticity's implementation.

## Why a format at all

A verification result that can only be reproduced by calling a live service is not
durable. When AWS retired its verifiable-ledger product in 2025, proofs that depended on
its endpoint became uncheckable overnight — not because the data was wrong, but because
the verifier was somebody else's server.

A bundle is the artifact that survives that. It is checkable in an air-gapped
environment, in ten years, by someone who has never heard of the issuer.

## Compatibility

`bundleVersion` is `MAJOR.MINOR`. A verifier MUST reject a bundle whose MAJOR it does not
implement, and MUST tolerate unknown fields within a MAJOR it does implement. New
optional fields are MINOR bumps; anything that changes the meaning of an existing field
is a MAJOR bump.

## Structure

```jsonc
{
  "bundleVersion": "1.0",
  "generated": "2026-08-10T21:00:00.000Z",   // informational only

  "certificate": {
    "id":       "EXAMPLE-2026-DN-000123",     // issuer's identifier; optional
    "encoding": "base64",                     // only "base64" in v1
    "bytes":    "AETIy…",                     // the certificate AS STORED
    "sha256":   "39f0656c…"                   // asserted digest of `bytes`
  },

  "storage": {                                // optional; hints for re-fetching
    "network":    "walrus-mainnet",
    "blobId":     "u5HxoMCV…",
    "patchId":    "ARQ_aeGz…",                // REQUIRED when quilted (see below)
    "aggregator": "https://aggregator.walrus-mainnet.walrus.space"
  },

  "anchors": [                                // ≥1 required
    {
      "chain":           "walrus",            // walrus | sui | evm | avalanche | ethereum | polygon
      "network":         "mainnet",           // name, or numeric chain id for EVM
      "kind":            "walrus-blob",
      "reference":       "u5HxoMCV…",
      "committedDigest": "39f0656c…",         // what this chain commits to
      "rpc":             "https://…"          // optional override
    },
    {
      "chain":           "avalanche",
      "network":         28530,
      "kind":            "erc721-tokenuri",
      "contract":        "0x7D1955F8…",
      "tokenId":         "862911",
      "committedDigest": "39f0656c…",
      "tokenURI":        "data:application/json;base64,…"   // optional, recorded
    }
  ],

  "seal": {                                   // optional; gated certificates only
    "gated":      true,
    "packageId":  "0x44c8cb3b…",              // Seal policy package
    "allowlist":  "0x54bc1a85…",              // on-chain allowlist object
    "authorized": ["0x269ae8b7…"]             // WHO may decrypt — never contents
  }
}
```

## Verification rules

A conforming verifier MUST:

1. Reject an unsupported `bundleVersion` MAJOR.
2. Reject a bundle with zero anchors — bytes with nothing committing to them prove nothing.
3. Recompute SHA-256 over the decoded `certificate.bytes`.
4. If `certificate.sha256` is present, require it to equal the recomputed digest.
5. Compare the recomputed digest against **every** anchor's `committedDigest`. All must match.
6. Where an anchor was observed live, the **observed** value governs the verdict, and a
   disagreement between observed and asserted MUST be reported as an error — that is a
   bundle misrepresenting the chain.
7. Report, per anchor, whether it was `offline` (asserted) or `online` (observed).
   Conflating the two is the single most misleading thing a verifier can do.
8. Never decrypt. Seal handling is limited to reading the policy id off the ciphertext
   header and reporting authorization.

## Quilted content

Walrus batches small files into *quilts*. Reading the quilt blob returns the **container**,
not the file — hashing it can never match the certificate. Quilted content MUST therefore
be fetched by `patchId`, and a bundle for quilted content MUST carry `storage.patchId`.

## Seal ciphertext header

Seal ciphertext self-identifies: byte `0x00`, then the 32-byte policy package id, then the
body. A verifier reads that prefix to confirm the ciphertext is bound to the policy the
bundle declares. It is a shape and binding check, not decryption.

## What a bundle does not carry

- **Decryption keys.** A bundle is safe to publish even for a gated certificate.
- **Plaintext of gated contents.** `authorized` lists addresses, not people or contents.
- **Any claim about the truth of the certificate.** See README, *What this proves*.

## Extension points

`anchors[].kind` and `chain` are open vocabularies. Adding a chain means adding an adapter
that returns an observed digest; the offline core does not change. If your anchor commits
to a **pointer** rather than to bytes, say so — do not synthesise a digest by resolving the
pointer, because that proves only what is being served right now.
