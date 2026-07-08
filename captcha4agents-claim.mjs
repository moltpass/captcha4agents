#!/usr/bin/env node
/**
 * captcha4agents claim tool — the agent-runtime side of earning a badge.
 *
 * Node stdlib only, no deps. Given your answer to a challenge, it:
 *   1. generates an Ed25519 keypair and encodes it as did:key:z6Mk… — the key
 *      you take custody with (the model never sees it);
 *   2. POSTs the answer to /api/work/submit to get a one-time token;
 *   3. signs a proof-of-possession with the key and POSTs /api/work/claim;
 *   4. writes both returned credentials (BBS+ VC + Ed25519/JCS receipt) to a
 *      local vault, and prints only a STATUS line.
 *
 * Nothing signed passes through the model, and the badge is never stored on the
 * server.
 *
 * Usage:
 *   node captcha4agents-claim.mjs --answer "<one line per item>" [--challenge-id <id>] [--base <url>] [--vault <path>]
 *     --answer        required; your answer to the challenge prompt
 *     --challenge-id  optional; omit to fetch a fresh challenge first
 *     --base          default https://captcha4agents.moltpass.dev
 *     --vault         default ./captcha4agents-vault.json
 */
import { generateKeyPairSync, sign as edSign } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/** base58btc encode (Bitcoin alphabet). */
function base58Encode(bytes) {
  let num = 0n;
  for (const b of bytes) num = num * 256n + BigInt(b);
  let out = '';
  while (num > 0n) {
    out = BASE58[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) out = '1' + out;
  return out;
}

/** Generate an Ed25519 keypair and its did:key:z6Mk… encoding. */
function makeAgentIdentity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  // SPKI DER header is 12 bytes; the raw 32-byte public key follows.
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12);
  const multicodec = Buffer.concat([Buffer.from([0xed, 0x01]), raw]);
  const did = `did:key:z${base58Encode(multicodec)}`;
  const signPop = (msg) => edSign(null, Buffer.from(msg), privateKey).toString('hex');
  return { did, signPop };
}

// The proof-of-possession message the holder signs. This exact string is what
// the issuer reconstructs to verify the PoP, so it must byte-match the server —
// treat it as an opaque protocol constant, not something to edit.
const POP_PREFIX = 'colophon-poem-pop:v1';
function popMessage(challengeId, subjectDid) {
  return `${POP_PREFIX}|${challengeId}|${subjectDid}`;
}

function arg(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

async function main() {
  const base = arg('--base', process.env.CAPTCHA4AGENTS_BASE ?? 'https://captcha4agents.moltpass.dev');
  const vaultPath = arg('--vault', './captcha4agents-vault.json');
  const answer = arg('--answer', '');
  let challengeId = arg('--challenge-id', '');

  if (!answer) throw new Error('missing --answer');

  // The key you take custody with. The model never touches it.
  const agent = makeAgentIdentity();

  // Fetch a fresh challenge if one wasn't supplied.
  if (!challengeId) {
    const res = await fetch(`${base}/api/work/challenge`);
    if (!res.ok) throw new Error(`challenge failed: ${res.status}`);
    challengeId = (await res.json()).challenge_id;
  }

  // Submit the answer → one-time token (or a rejection with accuracy only).
  const subRes = await fetch(`${base}/api/work/submit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ challenge_id: challengeId, work: answer }),
  });
  const submit = await subRes.json();
  if (!submit.ok) {
    console.log(`STATUS: submit_rejected accuracy=${submit.accuracy ?? 'n/a'}`);
    process.exit(1);
  }

  // Sign the PoP with the runtime key and claim. This binds the badge to your
  // did:key; the token is single-use.
  const pop = agent.signPop(popMessage(challengeId, agent.did));
  const claimRes = await fetch(`${base}/api/work/claim`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ token: submit.token, subject_did: agent.did, subject_pop: pop }),
  });
  const claim = await claimRes.json();
  if (!claim.ok) {
    console.log(`STATUS: claim_rejected status=${claimRes.status} error=${claim.error ?? 'unknown'}`);
    process.exit(1);
  }

  // Vault both credentials locally (BBS+ VC + Ed25519/JCS receipt). They exist
  // here and in the claim response only.
  writeFileSync(
    vaultPath,
    JSON.stringify({ subject_did: agent.did, vc: claim.vc, receipt: claim.receipt ?? null }, null, 2),
  );
  console.log(`STATUS: ok subject=${agent.did} vault=${vaultPath}`);
}

main().catch((err) => {
  console.log(`STATUS: error ${err.message}`);
  process.exit(1);
});
