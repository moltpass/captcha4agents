#!/usr/bin/env node
// captcha4agents × agentfacts-registry composition glue.
//
// One did:key spans badge custody AND directory identity: the agent earns a
// captcha4agents badge into a key it controls, then registers THAT key in the
// agentfacts directory with a `captcha4agents-badge` capability entry carrying
// the Ed25519/JCS receipt. Lookups discover the agent by capability; anyone
// verifies the receipt independently against the issuer key — the registry is
// discovery, the receipt is the proof.
//
// Subcommands:
//   mint     -> generate an Ed25519 did:key, fetch a challenge, print the prompt
//   claim    -> submit the answer + PoP-claim, save {did, sk, vc, receipt} to vault
//   register -> build the agentfacts POST body; DRY-RUN by default (prints, fires
//               nothing). Only --fire actually POSTs /agents (the "line").
import { generateKeyPairSync, createPrivateKey, createPublicKey, sign as edSign } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const CAPTCHA = process.env.CAPTCHA_BASE ?? 'https://captcha4agents.moltpass.dev';
const REGISTRY = process.env.REGISTRY_BASE ?? 'https://agentfacts-registry.onrender.com';

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58(bytes) {
  const d = [0];
  for (const b of bytes) { let c = b; for (let j = 0; j < d.length; j++) { c += d[j] << 8; d[j] = c % 58; c = (c / 58) | 0; } while (c > 0) { d.push(c % 58); c = (c / 58) | 0; } }
  let out = ''; for (let k = 0; k < bytes.length && bytes[k] === 0; k++) out += '1';
  for (let i = d.length - 1; i >= 0; i--) out += B58[d[i]]; return out;
}
function rawPub(publicKey) { return publicKey.export({ type: 'spki', format: 'der' }).subarray(12); }
function didKeyOf(publicKey) { return 'did:key:z' + base58(Buffer.concat([Buffer.from([0xed, 0x01]), rawPub(publicKey)])); }
function multibaseKey(publicKey) { return 'z' + base58(rawPub(publicKey)); }        // ASSUMPTION: raw-key multibase
function multibaseSig(sigBytes) { return 'z' + base58(sigBytes); }
// canonical JSON: recursively sorted keys, no whitespace (matches agentfacts'
// "sorted keys, separators=(',',':')" and RFC 8785 for our integer/string facts)
function canon(v) {
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
async function jget(u) { const r = await fetch(u); return { status: r.status, body: await r.json() }; }
async function jpost(u, b) { const r = await fetch(u, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) }); return { status: r.status, body: await r.json().catch(() => ({})) }; }
function loadVault(p) { return JSON.parse(readFileSync(p, 'utf8')); }
function saveVault(p, v) { writeFileSync(p, JSON.stringify(v, null, 2)); }

const [cmd, ...rest] = process.argv.slice(2);
const arg = (name, def) => { const i = rest.indexOf('--' + name); return i >= 0 ? rest[i + 1] : def; };
const flag = (name) => rest.includes('--' + name);
const vaultPath = arg('vault', './af-vault.json');

if (cmd === 'mint') {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const did = didKeyOf(publicKey);
  const sk = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const { body: ch } = await jget(`${CAPTCHA}/api/work/challenge`);
  saveVault(vaultPath, { did, sk, challenge_id: ch.challenge_id });
  console.log(`did: ${did}\nvault: ${vaultPath}\nchallenge_id: ${ch.challenge_id}\n\n--- PROMPT ---\n${ch.prompt}`);
} else if (cmd === 'claim') {
  const v = loadVault(vaultPath);
  const answer = arg('answer');
  const { body: sub } = await jpost(`${CAPTCHA}/api/work/submit`, { challenge_id: v.challenge_id, work: answer });
  if (!sub.ok) { console.log(`submit_rejected accuracy=${sub.accuracy} reason=${sub.reason ?? ''}`); process.exit(1); }
  const priv = createPrivateKey(v.sk);
  const pop = edSign(null, Buffer.from(`colophon-poem-pop:v1|${v.challenge_id}|${v.did}`), priv).toString('hex');
  const { body: claimed } = await jpost(`${CAPTCHA}/api/work/claim`, { token: sub.token, subject_did: v.did, subject_pop: pop });
  if (!claimed.ok) { console.log('claim failed:', JSON.stringify(claimed)); process.exit(1); }
  saveVault(vaultPath, { ...v, vc: claimed.vc, receipt: claimed.receipt });
  console.log(`STATUS: ok subject=${v.did} receipt.issuer=${claimed.receipt?.issuer}\nfacts=${JSON.stringify(claimed.receipt?.facts)}`);
} else if (cmd === 'register') {
  const v = loadVault(vaultPath);
  if (!v.receipt) { console.error('vault has no receipt; run claim first'); process.exit(1); }
  const priv = createPrivateKey(v.sk);
  const pub = createPublicKey(priv);
  const handle = arg('handle', '@moltpass/captcha4agents');
  const nowS = Number(arg('now'));                      // epoch seconds, passed in (Date.now is fine here but keep it explicit)
  const facts = {
    '@context': 'https://spec.projectnanda.org/agentfacts/v1.2.jsonld',
    id: v.did,
    handle,
    owner: 'moltpass.dev',
    endpoints: ['https://captcha4agents.moltpass.dev'],
    capabilities: ['captcha4agents.badge'],              // string tag, per the registry shape
    assertion_key: multibaseKey(pub),
    epoch: 1,
    issued_at: new Date(nowS * 1000).toISOString(),
    expires_at: new Date((nowS + 90 * 86400) * 1000).toISOString(),
    meta: {                                              // the rich badge lives here, not in capabilities
      captcha4agents_badge: {
        issuer: v.receipt.issuer,
        facts: v.receipt.facts,
        receipt: v.receipt,                              // self-verifying; inline so lookups need no extra fetch
        verify: `${CAPTCHA}/.well-known/issuer.json`,
      },
    },
  };
  // signature is over canon(facts) with the signature field absent (matches the sample)
  const sigValue = multibaseSig(edSign(null, Buffer.from(canon(facts)), priv));
  const signedFacts = { ...facts, signature: { alg: 'ed25519', key: multibaseKey(pub), value: sigValue } };
  const controlStmt = { op: 'register', id: v.did, epoch: 1, new_assertion_key: multibaseKey(pub) };
  const controllerSig = multibaseSig(edSign(null, Buffer.from(canon(controlStmt)), priv));
  const postBody = { facts: signedFacts, controller_sig: controllerSig };

  if (!flag('fire')) {
    console.log('=== DRY RUN — nothing sent ===');
    console.log(`POST ${REGISTRY}/agents`);
    console.log(JSON.stringify(postBody, null, 2));
    console.log('\n(assumptions flagged in source: assertion_key/signature multibase encoding, @context, control-statement canonicalization — verify vs a POST /keys sample before firing)');
  } else {
    const res = await jpost(`${REGISTRY}/agents`, postBody);
    console.log(`POST /agents -> ${res.status}`);
    console.log(JSON.stringify(res.body, null, 2));
  }
} else {
  console.log('usage: agentfacts-compose.mjs <mint|claim|register> [--vault path] [--answer "..."] [--handle name] [--now <epoch-s>] [--fire]');
}
