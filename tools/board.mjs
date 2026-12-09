#!/usr/bin/env node
// Encrypt / decrypt the board data.
//   node tools/board.mjs encrypt <password>   data/board.json  ->  data.enc.json
//   node tools/board.mjs decrypt <password>   data.enc.json    ->  data/board.json
// data/board.json is the readable copy and is never committed (.gitignore).
// AES-256-GCM, key from PBKDF2-SHA256 (same settings as index.html).
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const ENC = join(ROOT, 'data.enc.json');
const PLAIN = join(ROOT, 'data', 'board.json');
const ITER = 250000;
const b64 = u => Buffer.from(u).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));

async function key(pw, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const [cmd, pw] = process.argv.slice(2);
if (!pw || !['encrypt', 'decrypt'].includes(cmd)) {
  console.error('usage: node tools/board.mjs encrypt|decrypt <password>');
  process.exit(1);
}

if (cmd === 'encrypt') {
  const data = JSON.parse(readFileSync(PLAIN, 'utf8'));   // validates JSON
  data.updatedAt = new Date().toISOString();
  // keep the same salt while the password stays the same, so remembered devices stay logged in
  let salt = crypto.getRandomValues(new Uint8Array(16));
  if (existsSync(ENC)) {
    try {
      const old = JSON.parse(readFileSync(ENC, 'utf8'));
      const s = unb64(old.salt), k = await key(pw, s);
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(old.iv) }, k, unb64(old.data));
      salt = s;
    } catch { /* new password -> new salt */ }
  }
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const k = await key(pw, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(JSON.stringify(data)));
  writeFileSync(ENC, JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), data: b64(new Uint8Array(ct)) }));
  console.log('encrypted ->', ENC);
} else {
  const f = JSON.parse(readFileSync(ENC, 'utf8'));
  const k = await key(pw, unb64(f.salt));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(f.iv) }, k, unb64(f.data));
  mkdirSync(dirname(PLAIN), { recursive: true });
  writeFileSync(PLAIN, JSON.stringify(JSON.parse(new TextDecoder().decode(pt)), null, 1));
  console.log('decrypted ->', PLAIN);
}
