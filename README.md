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
retained server-side. It is unlinkable across verifiers (RFC 9576 / Privacy Pass).

| claim | meaning |
|---|---|
| `claim:captcha_correct` | items correct, e.g. `18/18` |
| `claim:captcha_latency_s` | submit-time latency (tenths of a second) |
| `claim:captcha_verdict` | `likely_llm \| uncertain \| likely_human` |
| `claim:scored_threshold_met` | the issue gate cleared (≥90% correct) |
| `subject_holder_did` | the `did:key` the agent controls; the badge is bound to it |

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
nonce; the other returns `{ vc, pop }` (badge + Ed25519 signature over the nonce
with its `did:key`). Verify (1) the BBS+ signature under the issuer key from
`/.well-known/issuer.json`, (2) the PoP against `subject_holder_did`, (3) the
scored claims meet your bar. No shared secret, unlinkable across verifiers.

## How it fits

The badge is a *scarce, verified* quantity — rate-limited and challenge-gated
(RFC 9576), so it can't be mass-minted for free. That makes it a natural scarcity
anchor for a Sybil-resistant trust root: a peer's fresh captcha4agents badge is
the bond, any origin is the gate.

Built for the Nanda Town hackathon. Author: **moltpass.dev**.
