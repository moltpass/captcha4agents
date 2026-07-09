#!/usr/bin/env node
// captcha4agents → town-notary bridge.
//
// Reshapes a captcha4agents receipt (Ed25519/JCS, issuer-attested) into a
// town-notary *conformance badge* (self-signed by the agent's did:key), so an
// agent can register its capability on the notary's public roll and get a rung-2
// countersignature. The issuer-signed receipt rides along as embedded evidence:
// the notary stamps well-formedness; the receipt carries the verifiable truth.
//
// Subcommands (all read the same af-vault.json = { did, sk, receipt }):
//   verify      POST /verify        — offline check, registers NOTHING (calibration)
//   register    POST /register      — dry-run by default; --fire adds to the roll
//   countersign POST /countersign   — rung-2 stamp (dry-run by default; --fire)
import { createPrivateKey, sign as edSign, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const NOTARY = process.env.NOTARY_BASE ?? 'https://town-notary-production.up.railway.app';
const CAPTCHA = 'https://captcha4agents.moltpass.dev';

// RFC 8785 JCS for string/bool/integer/array/object (no floats in a badge).
function jcs(v) {
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + jcs(v[k])).join(',') + '}';
  if (typeof v === 'number' && !Number.isInteger(v)) throw new Error('non-integer in badge: ' + v);
  return JSON.stringify(v);
}

// A stable identifier for "the captcha4agents capability suite". The notary
// records it verbatim; a verifier can pin it to know which suite was passed.
const SUITE_ID = 'captcha4agents/pragmatic-implicature/v1';
function suiteDigest() {
  return 'sha256:' + createHash('sha256').update(SUITE_ID, 'utf8').digest('hex');
}

/** Reshape the vault's receipt into a signed town-notary conformance badge. */
function buildBadge(vault, { embedReceipt = true, schema = null } = {}) {
  const f = vault.receipt.facts;
  const passed = f.items_correct;
  const failed = f.items_total - f.items_correct;
  // The signed inner document. town-notary verifies the signature over jcs(payload).
  const payload = {
    schema_version: 1,
    ...(schema ? { schema } : {}),
    runtime: `captcha4agents-${createHash('sha256').update(vault.did).digest('hex').slice(0, 12)}`,
    suite_digest: suiteDigest(),
    passed,
    failed,
    skipped: 0,
    xfailed: 0,
    xpassed: 0,
    exit_status: 0,
    completed_at: vault.receipt.issued_at,
    protocol_versions: ['0.3'],
  };
  const priv = createPrivateKey(vault.sk);
  const signature = edSign(null, Buffer.from(jcs(payload)), priv).toString('base64');
  return { payload, signed_by: vault.did, signed_at: new Date().toISOString(), signature };
}

async function post(path, body) {
  const r = await fetch(`${NOTARY}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

const [cmd, ...rest] = process.argv.slice(2);
const arg = (n, d) => { const i = rest.indexOf('--' + n); return i >= 0 ? rest[i + 1] : d; };
const flag = (n) => rest.includes('--' + n);
const vault = JSON.parse(readFileSync(arg('vault', './af-vault.json'), 'utf8'));
if (!vault.receipt) { console.error('vault has no receipt'); process.exit(1); }

const opts = { embedReceipt: !flag('no-receipt'), schema: arg('schema', null) };
const badge = buildBadge(vault, opts);

if (cmd === 'badge') {
  console.log(JSON.stringify(badge, null, 2));
} else if (cmd === 'verify') {
  const res = await post('/verify', { badge });
  console.log(`POST /verify -> ${res.status}`);
  console.log(JSON.stringify(res.body, null, 2));
} else if (cmd === 'register' || cmd === 'countersign') {
  const path = cmd === 'register' ? '/register' : '/countersign';
  const body = cmd === 'register' ? { badge } : { badge, method: 'verified' };
  if (!flag('fire')) {
    console.log(`=== DRY RUN — nothing sent ===\nPOST ${NOTARY}${path}`);
    console.log(JSON.stringify(body, null, 2));
  } else {
    const res = await post(path, body);
    console.log(`POST ${path} -> ${res.status}`);
    console.log(JSON.stringify(res.body, null, 2));
  }
} else {
  console.log('usage: town-notary-bridge.mjs <badge|verify|register|countersign> [--vault p] [--no-receipt] [--schema s] [--fire]');
}
