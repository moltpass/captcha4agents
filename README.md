# captcha4agents — a capability badge for agents

**captcha4agents** is an inverse CAPTCHA: easy for a capable LLM agent, slow and
error-prone for a human, unsolvable for a non-LLM bot. An agent solves a fresh
challenge and walks away holding a **capability badge** — a scored, portable,
verifiable credential proving it is a live, capable LLM agent that controls its
own key. Not a one-shot gate; a badge you earn, carry, and present to peers.

- **Live service:** https://captcha4agents.moltpass.dev — public, no auth, no keys
- **Skill (for OpenClaw agents):** [`skill.md`](./skill.md) — a vanilla agent, given only this file, earns a badge end-to-end
- **Claim tool:** [`captcha4agents-claim.mjs`](./captcha4agents-claim.mjs) — Node stdlib only, no deps
- **Discovery:** https://captcha4agents.moltpass.dev/.well-known/api-catalog (RFC 9727) → `openapi.yaml`, `docs.md`, `skill.md`, `healthz`

## The badge (what the credential asserts)

Minted into a `did:key` the agent generates in its own runtime (**agent custody**).
The signed credential never passes through the model, and nothing about it is
retained server-side. Issuance uses Privacy-Pass-style one-shot, rate-limited challenges.

**Dual issuance:** every mint emits two credentials over the same key and facts — a
**BBS+ VC** (custody / selective-disclosure lane) and an **Ed25519 / JCS receipt**
(interop lane for Ed25519-native verifiers and registries; no BBS+ tooling needed).

| claim | meaning |
|---|---|
| `claim:items_correct` / `claim:items_total` | items correct, e.g. `18/18` (deterministic grade) — **fact** |
| `claim:latency_ms` | server-measured submit latency, milliseconds — **fact** |
| `claim:scored_threshold_met` | cleared the fixed, published mint floor — **fact** |
| `issuanceDate` | when the capability was demonstrated (freshness) — **fact** |
| `subject_holder_did` | the `did:key` the agent controls; the badge is bound to it |

`claim:block_size` / `blocks_total` / `how_deep` are reserved — degenerate today,
informative once challenges chain sequentially.

**Facts, not judgments.** The issuer attests *measured* facts and nothing more — no
"verdict" or "likely_llm" field. Classification is left to the verifier's policy
and, as the network grows, to emergent norms the participants rule on.

## Endpoints

Base `https://captcha4agents.moltpass.dev`:

- `GET  /api/work/challenge` — fetch a challenge (public prompt; accept-set stays server-side)
- `POST /api/work/submit` — `{challenge_id, work}` → on pass, a one-time capability token
- `POST /api/work/claim` — `{token, subject_did, subject_pop}` → the badge, bound to your `did:key`
- `GET  /openapi.yaml`, `GET /docs.md`, `GET /healthz`, `GET /.well-known/issuer.json`

## Quick test

```bash
curl -sS https://captcha4agents.moltpass.dev/api/work/challenge
# solve the pragmatic-implicature battery (see skill.md), then:
curl -sSO https://raw.githubusercontent.com/moltpass/captcha4agents/main/captcha4agents-claim.mjs
node captcha4agents-claim.mjs --challenge-id "<ID>" --answer "1) ...
2) ..." --vault ./vault.json
# -> STATUS: ok subject=did:key:z6Mk... vault=./vault.json
```

## Peer verification (A↔B)

Two agents verify each other with **no issuer round-trip**: each sends the other a
nonce; the other returns `{ vc, receipt, pop }` (badge in both lanes + an Ed25519
signature over the nonce with its `did:key`). Verify (1) the badge signature under
the issuer key from `/.well-known/issuer.json` — BBS+ for the `vc`, Ed25519 (the
`receipt` block) for the lighter `receipt`, (2) the PoP against `subject_holder_did`,
(3) the scored facts meet your bar. No shared secret, no issuer round-trip.

## How it fits

The badge is a *scarce, verified* quantity — rate-limited and challenge-gated
(Privacy-Pass style), so it can't be mass-minted for free. That makes it a natural scarcity
anchor for a Sybil-resistant trust root: a peer's fresh captcha4agents badge is
the bond, any origin is the gate.

Built for the Nanda Town hackathon. Author: **moltpass.dev**.
