#!/usr/bin/env python3
"""Verify a captcha4agents receipt — the handful of lines town-notary would add
to recognize an *issuer-attested* capability as a grounded badge tier.

Only stdlib + `cryptography` (which town-notary already uses for Ed25519). If you
already have an RFC 8785 (JCS) canonicalizer for PARC countersign, drop it in for
`_jcs` below — the receipt is signed over the same canonical form.

Run:  python3 verify_captcha4agents_receipt.py sample-captcha4agents-receipt.json
"""
import json
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Trust decision (the only "registry" — your own allowlist). The captcha4agents
# issuer key, taken from the `receipt` block of:
#   https://captcha4agents.moltpass.dev/.well-known/issuer.json
# The did:key self-resolves the public key, so verification needs no network;
# this set just declares *whose* attestations you honor.
TRUSTED_ISSUERS = {"did:key:z6MkgakK9zDHEvRLusDfT5q5GoUpdEaf4GjNcG51ZbWGnz7V"}

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + body


def ed25519_pub_from_didkey(did: str) -> Ed25519PublicKey:
    """did:key:z6Mk… -> Ed25519 public key (multicodec 0xed01 + 32 raw bytes)."""
    raw = _b58decode(did[len("did:key:z"):])
    assert raw[0:2] == b"\xed\x01", "not an ed25519 did:key"
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def _jcs(v) -> str:
    """RFC 8785 canonical JSON for str/int/bool/list/dict (a receipt has no floats)."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    if isinstance(v, list):
        return "[" + ",".join(_jcs(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(v[k]) for k in sorted(v)) + "}"
    raise ValueError(f"unsupported JSON type: {type(v)}")


def verify_captcha4agents_receipt(r: dict) -> tuple[bool, str]:
    """True iff the receipt is a well-formed, trusted-issuer-signed attestation.

    This is the *grounding* the self-signed conformance badge lacks: the signature
    is by the issuer that graded the challenge, not by the subject claiming it.
    """
    if r.get("type") != "captcha4agents-receipt":
        return False, "wrong type"
    if r.get("issuer") not in TRUSTED_ISSUERS:
        return False, "untrusted issuer"
    proof = r.get("proof", {})
    if proof.get("canon") != "jcs":
        return False, "unexpected canonicalization"
    unsigned = {k: v for k, v in r.items() if k != "proof"}  # sign is over receipt sans proof
    try:
        ed25519_pub_from_didkey(r["issuer"]).verify(bytes.fromhex(proof["signature"]), _jcs(unsigned).encode())
    except Exception as e:  # InvalidSignature or malformed
        return False, f"bad signature: {e}"
    return True, "ok"


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "sample-captcha4agents-receipt.json"
    r = json.load(open(path))
    ok, reason = verify_captcha4agents_receipt(r)
    print(f"verified: {ok}  ({reason})")
    if ok:
        f = r["facts"]
        print(f"  subject : {r['subject']}")
        print(f"  items   : {f['items_correct']}/{f['items_total']}    latency_ms: {f['latency_ms']}")
        print(f"  issued  : {r['issued_at']}")
        # Your policy layer, on top of a valid signature:
        #   - gate on facts (items_correct/items_total), freshness (issued_at)
        #   - to bind to a LIVE presenter, also demand a PoP: an Ed25519 signature
        #     over your fresh nonce by r["subject"] (the holder's did:key).
