#!/usr/bin/env python3
"""agent-interrogation-gate — the five things a gate/origin implements to admit an
agent, offline and with no central authority. Only stdlib + `cryptography`.

The gate *interrogates* a presenting agent:
  1. pin the trusted issuer key(s)          -> TRUSTED_ISSUERS
  2. issue a fresh nonce                     -> new_nonce()
  3. receive the agent's { receipt, pop }
  4. verify (a) the issuer signed the capability, (b) the agent HOLDS the subject
     key by a proof-of-possession over YOUR nonce, (c) the facts meet your policy
  5. decide — grant or deny                  -> interrogate() returns (ok, reason)

The PoP over a fresh nonce is what makes it a live interrogation: a copied or
stockpiled credential is worthless without the private key, and it can't be
replayed against a different nonce or subject.
"""
import json
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# (1) pin the issuer — captcha4agents, from its /.well-known/issuer.json `receipt` block.
TRUSTED_ISSUERS = {"did:key:z6MkgakK9zDHEvRLusDfT5q5GoUpdEaf4GjNcG51ZbWGnz7V"}
GATE_POP_PREFIX = "moltpass-gate-pop:v1"  # the message the agent signs with its subject key

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def _b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + body

def _pub(did):
    raw = _b58decode(did[len("did:key:z"):])
    assert raw[0:2] == b"\xed\x01", "not an ed25519 did:key"
    return Ed25519PublicKey.from_public_bytes(raw[2:])

def _jcs(v):
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, int): return str(v)
    if isinstance(v, str): return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    if isinstance(v, list): return "[" + ",".join(_jcs(x) for x in v) + "]"
    if isinstance(v, dict): return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(v[k]) for k in sorted(v)) + "}"
    raise ValueError(type(v))

# (2) issue a fresh, single-use nonce for this interrogation.
def new_nonce() -> str:
    return secrets.token_hex(16)

def gate_pop_message(nonce: str, subject_did: str) -> bytes:
    # bind the nonce to the subject so a PoP can't be lifted onto another identity.
    return f"{GATE_POP_PREFIX}|{nonce}|{subject_did}".encode()

def default_policy(facts: dict) -> bool:
    return facts.get("items_correct") == facts.get("items_total")  # perfect pass; set your own bar

def interrogate(receipt: dict, pop_hex: str, nonce: str, *, policy=default_policy) -> tuple[bool, str]:
    """Admit an agent iff issuer-attested + live-held + policy-passing. (4)+(5)."""
    if receipt.get("type") != "captcha4agents-receipt":
        return False, "wrong credential type"
    if receipt.get("issuer") not in TRUSTED_ISSUERS:
        return False, "untrusted issuer"
    # (a) the issuer signed the capability
    unsigned = {k: v for k, v in receipt.items() if k != "proof"}
    try:
        _pub(receipt["issuer"]).verify(bytes.fromhex(receipt["proof"]["signature"]), _jcs(unsigned).encode())
    except Exception:
        return False, "issuer signature invalid"
    # (b) the presenter HOLDS the subject key — PoP over our fresh nonce
    subject = receipt["subject"]
    try:
        _pub(subject).verify(bytes.fromhex(pop_hex), gate_pop_message(nonce, subject))
    except Exception:
        return False, "proof-of-possession invalid (not a live holder, or wrong/stale nonce)"
    # (c) your policy on the measured facts
    if not policy(receipt["facts"]):
        return False, "facts below policy bar"
    return True, "granted"


if __name__ == "__main__":
    # Offline self-test with the sample receipt: a valid PoP grants; a bad nonce denies.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    r = json.load(open("sample-captcha4agents-receipt.json"))
    holder = Ed25519PrivateKey.generate()  # stand-in; the real holder's key == receipt.subject
    nonce = new_nonce()
    print("nonce:", nonce)
    # A real presenter signs with the receipt.subject key; here we only exercise the plumbing:
    ok, why = interrogate(r, "00" * 64, nonce)
    print("bad PoP  ->", ok, f"({why})   # expected deny — subject didn't sign our nonce")
