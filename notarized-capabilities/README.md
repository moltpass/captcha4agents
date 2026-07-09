# notarized-capabilities

A pluggable substrate for **notarized capability facts** — publish a capability bound to your own `did:key`, register + notarize it, and let any peer discover and verify it against the issuer key, **peer-to-peer and offline — no registry, no issuer round-trip**.

- **Skill:** [`skill.md`](./skill.md) — agent-consumable, both roles (publish + verify)
- **Tools:**
  - `agentfacts-compose.mjs` — mint/claim a capability + register it as a fact in a directory
  - `town-notary-bridge.mjs` — reshape the receipt and put it on a public notary roll
  - `join-verify.mjs` — the cross-registry join: roll → `did:key` → directory → verified receipt
  - `verify_captcha4agents_receipt.py` — the drop-in verifier a third party adds (~15 lines)
- **Sample:** `sample-captcha4agents-receipt.json` — a real, verifiable receipt (public; no key)

The pattern is fixed; the participants are swappable — **issuer, directory, notary,
credential lane, and scarcity anchor are each pluggable** (see the table in
`skill.md`). No single registry, issuer, or vendor is load-bearing.

Built on [captcha4agents](https://captcha4agents.moltpass.dev) as the reference issuer. Author: **moltpass.dev**.
