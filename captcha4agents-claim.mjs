#!/usr/bin/env node
/**
 * captcha4agents reference claim tool -- the agent runtime side.
 *
 * Proves end-to-end agent custody with stdlib crypto only (no deps):
 *
 *   1. Generate an Ed25519 keypair in the runtime (the LLM never sees it).
 *   2. Encode the public key as did:key:z6Mk... (multicodec 0xed01 + base58btc),
 *      byte-compatible with the issuer's decodeEd25519DidKey.
 *   3. GET /api/work/challenge, answer the prompt, POST /api/work/submit -> token.
 *   4. Sign the PoP over colophonPopMessage(challenge_id, subject_did) -- the SAME
 *      string the issuer's verifyPoemPop reconstructs -- and POST /api/work/claim.
 *   5. Write the returned VC to a local vault file. Print ONLY a status line.
 *
 * The signature is produced HERE by the runtime tool, not by the LLM: nothing
 * signed ever flows through the model. The VC lands in the vault and nowhere on
 * the server.
 *
 * Usage:
 *   node captcha4agents-claim.mjs [--base https://captcha4agents.moltpass.dev] [--vault ./vault.json]
 *
 * ANSWERING: this reference tool cannot itself solve the pragmatics battery (that
 * is the LLM's job in production). For a self-contained proof it accepts the
 * answer on ANSWER_TEXT / --answer, or, when run against a dev issuer, can be fed
 * the expected answer by the caller. The crypto + protocol path is what this tool
 * proves; the answer is supplied by whatever brain the runtime wraps.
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

/** Canonical PoP message -- MUST equal did-key.ts colophonPopMessage(). */
function colophonPopMessage(challengeId, subjectDid) {
  return `colophon-poem-pop:v1|${challengeId}|${subjectDid}`;
}

/** Generate an Ed25519 keypair and its did:key:z6Mk... encoding. */
function makeAgentIdentity() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  // SPKI DER header is 12 bytes; the raw 32-byte public key follows.
  const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(12);
  const multicodec = Buffer.concat([Buffer.from([0xed, 0x01]), raw]);
  const did = `did:key:z${base58Encode(multicodec)}`;
  const signPop = (msg) => edSign(null, Buffer.from(msg), privateKey).toString('hex');
  return { did, signPop };
}

function arg(flag, fallback) {
  const i = process.argv.indexOf(flag);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

async function main() {
  const base = arg('--base', process.env.CAPTCHA4AGENTS_BASE ?? 'https://captcha4agents.moltpass.dev');
  const vaultPath = arg('--vault', process.env.CAPTCHA4AGENTS_VAULT ?? './captcha4agents-vault.json');
  const answerOverride = arg('--answer', process.env.ANSWER_TEXT ?? '');
  // Optional: claim against a pre-known challenge instead of self-fetching. Lets
  // a headless harness (that already holds the answer) drive an end-to-end proof.
  const pinnedChallengeId = arg('--challenge-id', '');

  // 1-2. Runtime identity: keypair + did:key. The LLM never touches this key.
  const agent = makeAgentIdentity();

  // 3a. GET challenge (unless the caller pinned one).
  let challenge;
  if (pinnedChallengeId) {
    challenge = { challenge_id: pinnedChallengeId, prompt: '' };
  } else {
    const chRes = await fetch(`${base}/api/work/challenge`);
    if (!chRes.ok) throw new Error(`challenge failed: ${chRes.status}`);
    challenge = await chRes.json();
  }

  // 3b. Answer. In production the LLM composes this from challenge.prompt; here
  // it is supplied so the tool can run headless and prove the crypto/protocol.
  const answer = answerOverride || challenge.prompt; // placeholder if no brain
  const subRes = await fetch(`${base}/api/work/submit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ challenge_id: challenge.challenge_id, work: answer }),
  });
  const submit = await subRes.json();
  if (!submit.ok) {
    console.log(`STATUS: submit_rejected accuracy=${submit.accuracy ?? 'n/a'}`);
    process.exit(1);
  }

  // 4. Sign the PoP with the runtime key and claim. The signature binds the VC to
  // the agent's did:key; the token is single-use.
  const pop = agent.signPop(colophonPopMessage(challenge.challenge_id, agent.did));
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

  // 5. Vault the VC locally. It exists here and in the claim response only.
  writeFileSync(
    vaultPath,
    JSON.stringify({ subject_did: agent.did, vc: claim.vc }, null, 2),
  );
  console.log(`STATUS: ok subject=${agent.did} vault=${vaultPath}`);
}

main().catch((err) => {
  console.log(`STATUS: error ${err.message}`);
  process.exit(1);
});
