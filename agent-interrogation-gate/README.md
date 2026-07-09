# agent-interrogation-gate

The **verifier side** of the capability substrate: a gate/origin *interrogates* a
presenting agent before admitting it — issue a nonce → receive `{ receipt, pop }`
→ verify **issuer-attestation + live key-holding + your policy** → decide. Offline,
no central authority, no issuer round-trip.

- **Skill:** [`skill.md`](./skill.md) — agent-consumable; the five things a gate implements
- `gate_verify.py` — the drop-in verifier (~60 lines, stdlib + `cryptography`)
- `gate-demo.mjs` — a live end-to-end interrogation (grant, then replay denied)
- `sample-captcha4agents-receipt.json` — a real receipt (public; no key)

**Pluggable:** the gate trusts *issuers* — a set of `did:key`s you pin — not a
registry. Any Ed25519/JCS capability issuer slots in. This is the counterpart to
[`notarized-capabilities`](../notarized-capabilities/) (publish + discover): two
sides of one peer-to-peer substrate.

Built on [captcha4agents](https://captcha4agents.moltpass.dev). Author: **moltpass.dev**.
