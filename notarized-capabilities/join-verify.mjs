#!/usr/bin/env node
// The composition, realized entirely on our side — no changes to town-notary:
//   town-notary public roll → the entry's did:key → agentfacts directory →
//   the issuer-signed receipt → verified against the issuer key.
// "The five things a verifier does," across two registries. The self-signed
// notary entry is grounded by the SAME did:key resolving to a real attestation.
//
//   node join-verify.mjs [runtime-name | did:key]
import { createPublicKey, verify } from 'node:crypto';

const NOTARY = 'https://town-notary-production.up.railway.app';
const AGENTFACTS = 'https://agentfacts-registry.onrender.com';
const TRUSTED_ISSUERS = new Set(['did:key:z6MkgakK9zDHEvRLusDfT5q5GoUpdEaf4GjNcG51ZbWGnz7V']); // captcha4agents

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58decode(s) { let bytes = [0]; for (const ch of s) { let c = B58.indexOf(ch); if (c < 0) throw new Error('bad b58'); for (let j = 0; j < bytes.length; j++) { c += bytes[j] * 58; bytes[j] = c & 0xff; c >>= 8; } while (c > 0) { bytes.push(c & 0xff); c >>= 8; } } for (let k = 0; k < s.length && s[k] === '1'; k++) bytes.push(0); return Uint8Array.from(bytes.reverse()); }
function ed25519Pub(did) { const d = b58decode(did.slice('did:key:z'.length)); if (d[0] !== 0xed || d[1] !== 0x01) throw new Error('not ed25519 did:key'); const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(d.slice(2))]); return createPublicKey({ key: der, format: 'der', type: 'spki' }); }
const jcs = (v) => Array.isArray(v) ? '[' + v.map(jcs).join(',') + ']' : (v && typeof v === 'object') ? '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}' : JSON.stringify(v);

function verifyReceipt(r) {
  if (r?.type !== 'captcha4agents-receipt') return [false, 'wrong type'];
  if (!TRUSTED_ISSUERS.has(r.issuer)) return [false, 'untrusted issuer'];
  const { proof, ...unsigned } = r;
  try { const ok = verify(null, Buffer.from(jcs(unsigned)), ed25519Pub(r.issuer), Buffer.from(proof.signature, 'hex')); return [ok, ok ? 'ok' : 'bad signature']; }
  catch (e) { return [false, 'error: ' + e.message]; }
}
const j = async (u) => (await fetch(u)).json();

const ref = process.argv[2] ?? 'captcha4agents-4bee9db080ce';
const isDid = ref.startsWith('did:key:');

// ① town-notary roll → the entry (public presence + notary certification)
const tn = await j(`${NOTARY}/inspect?${isDid ? 'did=' + encodeURIComponent(ref) : 'runtime=' + encodeURIComponent(ref)}`);
const did = tn.signer_did ?? (isDid ? ref : null);
console.log(`① town-notary   : ${tn.certified ? 'certified' : '?'}  runtime=${tn.runtime}  →  did ${String(did).slice(0, 22)}…`);

// ② the SAME did:key → agentfacts directory → the badge's receipt
const af = await j(`${AGENTFACTS}/agents/${did}`);
const receipt = af?.facts?.meta?.captcha4agents_badge?.receipt;
console.log(`② agentfacts    : ${af?.verified ? 'verified record' : '?'}  capability=${JSON.stringify(af?.facts?.capabilities)}  →  receipt ${receipt ? 'found' : 'MISSING'}`);

// ③ verify the issuer-signed receipt (self-resolving issuer did:key)
const [ok, reason] = verifyReceipt(receipt);
console.log(`③ receipt       : ${ok ? 'VERIFIED against the captcha4agents issuer key' : 'FAILED'}  (${reason})`);
if (ok) { const f = receipt.facts; console.log(`   grounded facts : items ${f.items_correct}/${f.items_total}, latency_ms ${f.latency_ms}, issued ${receipt.issued_at}`); }

console.log('\n=> ' + (ok
  ? 'JOINED. A self-signed public-roll entry, grounded by the SAME did:key resolving to an issuer-attested receipt. Zero notary changes.'
  : 'Join incomplete — see the step that failed.'));
