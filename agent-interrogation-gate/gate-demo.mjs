#!/usr/bin/env node
// Live end-to-end interrogation: a gate admits a presenting agent with NO central
// authority. Reads a captcha4agents vault ({ did, sk, receipt }); the gate issues
// a nonce, the agent proves possession of its subject key over that nonce, and the
// gate verifies issuer-attestation + PoP + policy. Then a stale-nonce replay is
// denied. Node stdlib only.
//
//   node gate-demo.mjs [--vault ./af-vault.json]
import { createPublicKey, createPrivateKey, sign as edSign, verify as edVerify, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

const TRUSTED_ISSUERS = new Set(['did:key:z6MkgakK9zDHEvRLusDfT5q5GoUpdEaf4GjNcG51ZbWGnz7V']);
const GATE_POP_PREFIX = 'moltpass-gate-pop:v1';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58decode(s) { let b = [0]; for (const ch of s) { let c = B58.indexOf(ch); if (c < 0) throw new Error('b58'); for (let j = 0; j < b.length; j++) { c += b[j] * 58; b[j] = c & 0xff; c >>= 8; } while (c > 0) { b.push(c & 0xff); c >>= 8; } } for (let k = 0; k < s.length && s[k] === '1'; k++) b.push(0); return Uint8Array.from(b.reverse()); }
function pub(did) { const d = b58decode(did.slice('did:key:z'.length)); if (d[0] !== 0xed || d[1] !== 0x01) throw new Error('not ed25519'); return createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(d.slice(2))]), format: 'der', type: 'spki' }); }
const jcs = (v) => Array.isArray(v) ? '[' + v.map(jcs).join(',') + ']' : (v && typeof v === 'object') ? '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}' : JSON.stringify(v);
const gatePopMsg = (nonce, subject) => Buffer.from(`${GATE_POP_PREFIX}|${nonce}|${subject}`);

function interrogate(receipt, popHex, nonce, policy = (f) => f.items_correct === f.items_total) {
  if (receipt?.type !== 'captcha4agents-receipt') return [false, 'wrong type'];
  if (!TRUSTED_ISSUERS.has(receipt.issuer)) return [false, 'untrusted issuer'];
  const { proof, ...unsigned } = receipt;
  try { if (!edVerify(null, Buffer.from(jcs(unsigned)), pub(receipt.issuer), Buffer.from(proof.signature, 'hex'))) return [false, 'issuer signature invalid']; }
  catch { return [false, 'issuer signature invalid']; }
  try { if (!edVerify(null, gatePopMsg(nonce, receipt.subject), pub(receipt.subject), Buffer.from(popHex, 'hex'))) return [false, 'PoP invalid']; }
  catch { return [false, 'PoP invalid']; }
  if (!policy(receipt.facts)) return [false, 'facts below policy bar'];
  return [true, 'granted'];
}

const vi = process.argv.indexOf('--vault');
const vault = JSON.parse(readFileSync(vi >= 0 ? process.argv[vi + 1] : './af-vault.json', 'utf8'));
const holder = createPrivateKey(vault.sk);

// ── the interrogation ──
const nonce = randomBytes(16).toString('hex');
console.log(`gate   → nonce ${nonce}`);
const pop = edSign(null, gatePopMsg(nonce, vault.did), holder).toString('hex'); // agent signs OUR nonce
console.log(`agent  → presents { receipt, pop } for ${vault.did.slice(0, 24)}…`);
const [ok, why] = interrogate(vault.receipt, pop, nonce);
console.log(`gate   → ${ok ? 'GRANTED' : 'DENIED'} (${why})`);
if (ok) { const f = vault.receipt.facts; console.log(`         issuer-attested ${f.items_correct}/${f.items_total}, held live, policy OK`); }

// ── replay defense: same PoP, a DIFFERENT nonce ──
const [ok2, why2] = interrogate(vault.receipt, pop, randomBytes(16).toString('hex'));
console.log(`\nreplay → ${ok2 ? 'GRANTED' : 'DENIED'} (${why2})  # stale PoP against a fresh nonce`);
