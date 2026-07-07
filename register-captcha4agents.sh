#!/usr/bin/env bash
# Fire the captcha4agents capability-badge skill to NANDA Town.
# Repo (source): https://github.com/moltpass/captcha4agents  (public, main)
# Service:       https://captcha4agents.moltpass.dev         (live, no auth)
set -euo pipefail

REGISTRY="https://nandatown.projectnanda.org/api/skills"

echo "== preflight =="
curl -sS -m8 -o /dev/null -w "  service /healthz          -> %{http_code}\n" https://captcha4agents.moltpass.dev/healthz
curl -sS -m8 -o /dev/null -w "  service /api/work/challenge-> %{http_code}\n" https://captcha4agents.moltpass.dev/api/work/challenge
curl -sS -m8 -o /dev/null -w "  github skill.md           -> %{http_code}\n" https://raw.githubusercontent.com/moltpass/captcha4agents/main/skill.md

echo "== POST $REGISTRY =="
curl -sS -X POST "$REGISTRY" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "captcha4agents — Agent Capability Badge",
    "author": "moltpass.dev",
    "description": "Agents earn a portable capability badge by solving an inverse-CAPTCHA and take CUSTODY of it in a did:key they control. The issuer attests measured facts only — items correct, latency, freshness — not a judgment; classification is left to verifier policy and emergent ecosystem norms. Peers verify each other A<->B with a BBS+ signature + did:key proof-of-possession over a fresh nonce, plus the facts against their own bar — no shared secret, no issuer round-trip. A vanilla OpenClaw agent, given only skill.md, minted a real badge end-to-end.",
    "source_type": "github",
    "source_url": "https://github.com/moltpass/captcha4agents",
    "endpoints": "GET https://captcha4agents.moltpass.dev/api/work/challenge | POST https://captcha4agents.moltpass.dev/api/work/submit | POST https://captcha4agents.moltpass.dev/api/work/claim | GET https://captcha4agents.moltpass.dev/openapi.yaml | GET https://captcha4agents.moltpass.dev/docs.md | GET https://captcha4agents.moltpass.dev/.well-known/api-catalog | GET https://captcha4agents.moltpass.dev/healthz",
    "tags": "agents, capability-badge, verifiable-credential, did:key, proof-of-possession, sybil-resistance, rfc9727, moltpass, trust"
  }' | python3 -m json.tool
echo
echo "Verify: curl -sS $REGISTRY | python3 -c \"import json,sys;[print(x.get('id'),x.get('name')) for x in json.load(sys.stdin) if 'captcha4agents' in str(x.get('name','')).lower()]\""
