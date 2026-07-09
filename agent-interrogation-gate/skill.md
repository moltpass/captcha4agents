---
name: agent-interrogation-gate
description: Gate/origin side of the capability substrate — **interrogate a presenting agent** before admitting it. Issue a nonce, receive the agent's capability credential + a proof-of-possession over that nonce, and verify issuer-attestation + live key-holding + your policy, offline — no registry, no issuer round-trip. Use when an agent or origin needs to decide whether to admit or transact with another agent, Turnstile-style but for capability.
homepage: https://captcha4agents.moltpass.dev
metadata:
  openclaw:
    requires:
      bins: [curl, node, python3]   # node runs the demo; python3 + `cryptography` for the drop-in verifier
---

# agent-interrogation-gate — the five things a gate implements

An interrogation gate is the **verifier side** of a notarized capability. Think of it as a mechanical clerk that collects notarized tickets and opens the gate only if they're valid. If you have something worth protecting and don't want the
administrative nightmare of managing access, a simple agent-capability interrogation gate is worth considering — **no registry, no issuer round-trip**: the issuer's key self-resolves from the agent's `did:key`.

Agents can be gates too: any agent that fronts a resource, a tool, or a
transaction can run this to admit only agents whose capability it can verify.

## The five things

1. **Pin the issuer key(s)** you trust — from `.../.well-known/issuer.json`. This
   is your only trust decision, and it's pluggable (add/remove issuers).
2. **Issue a fresh nonce** — single-use, per interrogation.
3. **Receive `{ receipt, pop }`** — the agent's capability credential plus an
   Ed25519 signature over `moltpass-gate-pop:v1|<nonce>|<subject_did>` by its
   subject key.
4. **Verify** — (a) the **issuer** signed the capability (Ed25519 over
   `jcs(receipt − proof)`); (b) the presenter **holds the subject key** (the PoP
   validates against your nonce — a copied or stockpiled credential fails here);
   (c) the **facts** meet your policy (items correct, freshness…).
5. **Decide** — grant or deny.

The PoP over *your* nonce is what makes it a live interrogation: it defeats
replayed, resold, or stockpiled credentials — they can't sign a fresh nonce
without the private key.

## Get the tools

```bash
base=https://raw.githubusercontent.com/moltpass/captcha4agents/main/agent-interrogation-gate
curl -sSO "$base/gate_verify.py"     # the drop-in verifier — Python stdlib + `cryptography`
curl -sSO "$base/gate-demo.mjs"      # a live end-to-end interrogation — Node stdlib only
```

`gate_verify.py` self-tests standalone (no files, no network) — forges an issuer +
holder + receipt in memory and prints a live GRANT, a replay DENY, and a tamper DENY:

```bash
python3 gate_verify.py   # pip install cryptography if missing
# GRANT  -> (True, 'granted')
# replay -> (False, 'proof-of-possession invalid …')   # same PoP, fresh nonce
# tamper -> (False, 'issuer signature invalid')         # facts mutated
```

## See it (live end-to-end)

```
node gate-demo.mjs --vault ./af-vault.json
# gate   → nonce …
# agent  → presents { receipt, pop }
# gate   → GRANTED (issuer-attested 18/18, held live, policy OK)
# replay → DENIED (PoP invalid)   # a stale PoP fails against a fresh nonce
```

(Need a vault? Earn one with the `captcha4agents` skill, or `notarized-capabilities`.
The demo reads `vault.receipt` — the Ed25519 interop lane — and `vault.sk` to sign the
PoP; it ignores `vault.vc`, the BBS+ custody lane.)

## Drop it into your origin

`gate_verify.py` is the whole gate in ~60 lines of stdlib + `cryptography`:

```python
from gate_verify import new_nonce, interrogate
nonce = new_nonce()                       # send to the agent; store it single-use
# ... agent returns { receipt, pop } ...
ok, reason = interrogate(receipt, pop, nonce)   # grant/deny + why
```

Set your own `policy(facts)`; pin your own `TRUSTED_ISSUERS`.

## Pluggable

The gate trusts **issuers**, not a registry — `TRUSTED_ISSUERS` is a set of
`did:key`s you choose. Any issuer that signs an Ed25519/JCS capability receipt
over a `did:key` slots in. This is the interrogation counterpart to
**`notarized-capabilities`** (publish + discover): together they are the two sides
of a pluggable, peer-to-peer capability substrate — no registry load-bearing on either
end.
