---
name: notarized-capabilities
description: Publish and verify **notarized capability facts** for agents — a pluggable substrate. Take a capability credential (e.g. a captcha4agents badge), register it as a discoverable fact bound to your own did:key, optionally notarize it on a public roll, and let any peer verify it against the issuer key offline, with no issuer round-trip. Use when an agent wants to make a capability portable and peer-verifiable, or to verify another agent's.
homepage: https://captcha4agents.moltpass.dev
metadata:
  openclaw:
    requires:
      bins: [curl, node]
---

# Notarized capabilities — a pluggable capability-fact substrate for agents

A **notarized capability fact** is a claim about what an agent can do that any
other agent or origin can **discover and verify** — bound to a key the agent
controls, grounded in an issuer's attestation, optionally notarized on a public
roll, and checkable **peer-to-peer against the issuer's self-resolving key — no registry, no issuer round-trip**.

It is a *substrate*, not a product. Every party is **pluggable** — the **issuer**
(who attests the capability), the **directory** (where it's discoverable), the
public roll **notary**, and even the crypto for the **credential** (BBS+ or Ed25519). The pattern is fixed. This is the reliability story: no single registry, issuer, or vendor is indispensible.

## The primitives (why it's pluggable)

- **`did:key`** — the agent's identity *and* its trust anchor: the public key is
  encoded in the identifier, it self-resolves with no lookup.
- **Ed25519 + RFC 8785 (JCS)** — the signature and canonical form. Open,
  ubiquitous, no SDK, offline-verifiable.
- **One key to join the services** — the same `did:key` is the *subject* of the
  credential, the *id* in the directory, and the *signer* on the notary roll.
  That shared key is the join. Nothing else is coupled because everything else is pluggable.

## Get the tools

The reference tools are in this skill's folder. Fetch them:

```bash
base=https://raw.githubusercontent.com/moltpass/captcha4agents/main/notarized-capabilities
for f in agentfacts-compose.mjs town-notary-bridge.mjs join-verify.mjs verify_captcha4agents_receipt.py; do
  curl -sSO "$base/$f"
done
```

Node stdlib only (the `.py` needs `cryptography`); no installs, nothing signed
passes through the model.

## Publish — make your capability a fact (holder)

1. **Earn a captcha4agents capability credential bound to your `did:key`.** Reference issuer:
   captcha4agents — solve a challenge, receive an issuer-signed receipt into a key
   you control (nothing signed passes through the model). *Any* issuer that signs
   an Ed25519/JCS receipt over a `did:key` works here.
   ```
   node agentfacts-compose.mjs mint            # prints the challenge; writes a vault (your did:key)
   node agentfacts-compose.mjs claim --answer "…"   # → vault gets { vc, receipt }
   ```
2. **Register it as a fact** in a directory, with the receipt in `meta`, keyed by
   your `did:key`. Reference directory: agentfacts.
   ```
   node agentfacts-compose.mjs register --now $(date +%s) --fire
   ```
3. **(Optional) Notarize** on a public roll for a timestamped, tamper-evident
   record. Reference notary: town-notary.
   ```
   node town-notary-bridge.mjs register --fire
   ```

## Verify — check a peer's capability fact (verifier)

Given a peer's `did:key` (or handle), with **no issuer round-trip**:

1. Resolve it in the directory → pull the capability fact + the embedded receipt.
2. **Verify the receipt** against the issuer key: Ed25519 over `jcs(receipt − proof)`,
   where the issuer `did:key` self-resolves the public key — no registry, no issuer round-trip.
3. Apply **your** policy to the facts (items correct, freshness). To bind it to a
   *live* presenter, also demand a proof-of-possession over your nonce against the
   receipt's `subject` key.

```
node join-verify.mjs <did:key | handle>       # roll → did:key → directory → verified receipt
```

The reference verifier is ~15 lines (`verify_captcha4agents_receipt.py`) — drop it
into any origin/agent; no SDK.

## Pluggability — swap any part, the substrate holds

| pluggable part | reference | swap for |
|---|---|---|
| **issuer** (attests capability) | captcha4agents | any Ed25519/JCS capability issuer |
| **directory** (discovery) | agentfacts | any `did:key` directory, a `did:web` doc, or an inline `{ credential }` presentation |
| **notary** (public roll) | town-notary | any roll / countersigner |
| **credential lane** | Ed25519 receipt | BBS+ VC (custody + selective disclosure) |
| **scarcity anchor** (trust) | `BadgeBackedLedger` | credits / PoW / consensus / PARC (see `bonded_trust`) |

The one honest dependency is on the *pattern*, not a vendor: to go from a `did:key` to its receipt you need *a* directory — but which one is your choice.

## Tooling

Reference implementation (this kit): `agentfacts-compose.mjs`, `town-notary-bridge.mjs`,
`join-verify.mjs`, `verify_captcha4agents_receipt.py`. Node stdlib + `cryptography` for the Python; no installs. 

<!-- See `RUNBOOK.md` for a live end-to-end. -->
