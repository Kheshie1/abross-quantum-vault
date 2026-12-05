/*! Quantum Vault core — byte-compatible with deanmlittle/solana-winternitz-vault
 *  (solana-winternitz v0.1.1: 32 chains x 28-byte Keccak hashes, 256 steps, no checksum).
 *  MIT licence. Devnet use only until independently reviewed.
 *  Works in browsers and Node 20+ (uses WebCrypto for Ed25519 fee-payer signatures). */
(function (root) {
'use strict';

/* ---------- bytes ---------- */
const enc = s => new TextEncoder().encode(s);
const cat = (...a) => { const t = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let o = 0; for (const x of a) { t.set(x, o); o += x.length; } return t; };
const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
const unhex = s => { s = s.trim().toLowerCase(); if (!/^([0-9a-f]{2})*$/.test(s)) throw new Error('bad hex'); return new Uint8Array(s.match(/../g)?.map(h => parseInt(h, 16)) || []); };
const u64le = n => { const b = new Uint8Array(8); let v = BigInt(n); for (let i = 0; i < 8; i++) { b[i] = Number(v & 255n); v >>= 8n; } return b; };
const u32le = n => new Uint8Array([n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255]);
const eqBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/* ---------- keccak-256 (Ethereum/Solana flavour, pad 0x01) ---------- */
const RC = [1,0,32898,0,32906,2147483648,2147516416,2147483648,32907,0,2147483649,0,2147516545,2147483648,32777,2147483648,138,0,136,0,2147516425,0,2147483658,0,2147516555,0,139,2147483648,32905,2147483648,32771,2147483648,32770,2147483648,128,2147483648,32778,0,2147483658,2147483648,2147516545,2147483648,32896,2147483648,2147483649,0,2147516424,2147483648];
const ROT = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14];
const _C = new Uint32Array(10), _B = new Uint32Array(50);
function keccakF(s) {
  const C = _C, B = _B;
  for (let r = 0; r < 24; r++) {
    for (let x = 0; x < 5; x++) { let lo = 0, hi = 0; for (let y = 0; y < 5; y++) { lo ^= s[2*(x+5*y)]; hi ^= s[2*(x+5*y)+1]; } C[2*x] = lo; C[2*x+1] = hi; }
    for (let x = 0; x < 5; x++) {
      const a = (x + 4) % 5, b = (x + 1) % 5, bl = C[2*b], bh = C[2*b+1];
      const dl = C[2*a] ^ ((bl << 1) | (bh >>> 31)), dh = C[2*a+1] ^ ((bh << 1) | (bl >>> 31));
      for (let y = 0; y < 5; y++) { s[2*(x+5*y)] ^= dl; s[2*(x+5*y)+1] ^= dh; }
    }
    for (let x = 0; x < 5; x++) for (let y = 0; y < 5; y++) {
      const i = x + 5*y; let lo = s[2*i], hi = s[2*i+1], n = ROT[i];
      if (n >= 32) { const t = lo; lo = hi; hi = t; n -= 32; }
      if (n) { const l2 = (lo << n) | (hi >>> (32 - n)), h2 = (hi << n) | (lo >>> (32 - n)); lo = l2; hi = h2; }
      const d = y + 5 * ((2*x + 3*y) % 5); B[2*d] = lo; B[2*d+1] = hi;
    }
    for (let y = 0; y < 5; y++) for (let x = 0; x < 5; x++) {
      const i = x + 5*y, j = (x+1)%5 + 5*y, k = (x+2)%5 + 5*y;
      s[2*i] = B[2*i] ^ (~B[2*j] & B[2*k]); s[2*i+1] = B[2*i+1] ^ (~B[2*j+1] & B[2*k+1]);
    }
    s[0] ^= RC[2*r]; s[1] ^= RC[2*r+1];
  }
}
function sponge(msg, padByte) {
  const rate = 136, len = msg.length, p = new Uint8Array(len + rate - (len % rate));
  p.set(msg); p[len] ^= padByte; p[p.length - 1] ^= 0x80;
  const s = new Uint32Array(50);
  for (let o = 0; o < p.length; o += rate) {
    for (let j = 0; j < rate; j += 4) s[j >> 2] ^= p[o+j] | (p[o+j+1] << 8) | (p[o+j+2] << 16) | (p[o+j+3] << 24);
    keccakF(s);
  }
  const out = new Uint8Array(32); for (let j = 0; j < 32; j++) out[j] = (s[j >> 2] >>> (8 * (j & 3))) & 255; return out;
}
const keccak256 = m => sponge(m, 0x01);
const sha3_256 = m => sponge(m, 0x06); // only used by tests to cross-check the permutation

/* ---------- sha-256 (for PDA derivation) ---------- */
const K256 = new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
function sha256(msg) {
  const l = msg.length, nb = ((l + 9 + 63) >> 6) << 6, p = new Uint8Array(nb);
  p.set(msg); p[l] = 0x80; const bits = l * 8; const dv = new DataView(p.buffer);
  dv.setUint32(nb - 4, bits >>> 0); dv.setUint32(nb - 8, Math.floor(bits / 2 ** 32));
  const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]), w = new Uint32Array(64);
  const rr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < nb; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + 4*i);
    for (let i = 16; i < 64; i++) { const a = w[i-15], b = w[i-2]; w[i] = (w[i-16] + (rr(a,7)^rr(a,18)^(a>>>3)) + w[i-7] + (rr(b,17)^rr(b,19)^(b>>>10))) >>> 0; }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rr(e,6)^rr(e,11)^rr(e,25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) >>> 0;
      const t2 = ((rr(a,2)^rr(a,13)^rr(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0]+=a; H[1]+=b; H[2]+=c; H[3]+=d; H[4]+=e; H[5]+=f; H[6]+=g; H[7]+=h;
  }
  const out = new Uint8Array(32); const ov = new DataView(out.buffer); H.forEach((v, i) => ov.setUint32(4*i, v)); return out;
}

/* ---------- base58 ---------- */
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function b58encode(b) { let n = 0n; for (const x of b) n = n * 256n + BigInt(x); let s = ''; while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; } for (const x of b) { if (x) break; s = '1' + s; } return s; }
function b58decode(s) {
  s = String(s).trim(); let n = 0n;
  for (const ch of s) { const i = B58.indexOf(ch); if (i < 0) throw new Error('not base58: ' + ch); n = n * 58n + BigInt(i); }
  const out = []; while (n > 0n) { out.unshift(Number(n & 255n)); n >>= 8n; }
  for (const ch of s) { if (ch !== '1') break; out.unshift(0); }
  return new Uint8Array(out);
}
function pubkey(s) { const b = typeof s === 'string' ? b58decode(s) : s; if (b.length !== 32) throw new Error('A Solana address must be 32 bytes'); return b; }

/* ---------- ed25519 "is this point on the curve?" (Solana PDAs must NOT be) ---------- */
const P = 2n ** 255n - 19n;
const mod = a => { a %= P; return a < 0n ? a + P : a; };
const pw = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = r * b % P; b = b * b % P; e >>= 1n; } return r; };
const Dc = mod(-121665n * pw(121666n, P - 2n));
const SQRTM1 = pw(2n, (P - 1n) / 4n);
function isOnCurve(bytes) {
  let y = 0n; for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(i === 31 ? bytes[i] & 0x7f : bytes[i]);
  const y2 = y * y % P, u = mod(y2 - 1n), v = mod(Dc * y2 + 1n);
  const v3 = v * v % P * v % P, v7 = v3 * v3 % P * v % P;
  let x = u * v3 % P * pw(u * v7 % P, (P - 5n) / 8n) % P;
  const vx2 = v * x % P * x % P;
  return vx2 === u || vx2 === mod(-u);
}
function findProgramAddress(seeds, programId) {
  const pid = pubkey(programId);
  for (let bump = 255; bump >= 0; bump--) {
    const h = sha256(cat(...seeds, new Uint8Array([bump]), pid, enc('ProgramDerivedAddress')));
    if (!isOnCurve(h)) return { address: h, bump };
  }
  throw new Error('no viable bump');
}

/* ---------- Winternitz v0.1.1 ---------- */
const HASH_LENGTH = 28, CHAINS = 32;
const h28 = x => keccak256(x).subarray(0, HASH_LENGTH);
const chain = (x, n) => { for (let i = 0; i < n; i++) x = h28(x); return x; };

/** Our own deterministic derivation so ONE backup restores every vault.
 *  (The reference crate uses random keys; the on-chain program doesn't care how keys are made.) */
// v1 and v2 keys come from different domains, so no one-time key is ever used under both programs.
function deriveWotsPrivkey(master, index, version = 1) {
  const sk = [], dom = enc(`abross-qvault/wots/v${version}`);
  for (let i = 0; i < CHAINS; i++) sk.push(keccak256(cat(dom, master, u32le(index), new Uint8Array([i]))).slice(0, HASH_LENGTH));
  return sk;
}
const wotsPubkey = sk => sk.map(x => chain(x, 256));
function wotsSign(sk, message) {
  const d = keccak256(message);
  return { digest: d, sig: sk.map((x, i) => chain(x, 256 - d[i])) };
}
function wotsRecover(sig, message) { const d = keccak256(message); return sig.map((x, i) => chain(x, d[i])); }
function merklize(pk) {
  let lv = pk; while (lv.length > 1) { const n = []; for (let i = 0; i < lv.length; i += 2) n.push(keccak256(cat(lv[i], lv[i+1]))); lv = n; }
  return lv[0];
}
const sigBytes = sig => cat(...sig); // 896 bytes

/* ---------- program instructions ---------- */
const PROGRAM_V1 = '3BJALk81QS64d2fokk3FBx4QQ2is6W5xANiyzPYghacm'; // final devnet deploy, original scheme (no checksum)
const PROGRAM_V2 = 'AAgtGYqhccHHz2uBLYogooUtuSwHvbReKJQaM4RfY9YJ'; // final devnet deploy, WOTS+C fixed digest sum
const DEFAULT_PROGRAM_ID = PROGRAM_V2;
const programVersion = pid => pid === PROGRAM_V1 ? 1 : 2;
const ORIGINAL_PROGRAM_ID = 'wntrRTssxbf1rz9RPJ4xNBbpXxfsidQJT177NN3MXhB'; // Dean Little's, not on devnet
const SYSTEM_PROGRAM = '11111111111111111111111111111111';
const LAMPORTS = 1e9;

function vaultFromMaster(master, index, programId = DEFAULT_PROGRAM_ID, version = 1) {
  const sk = deriveWotsPrivkey(master, index, version), pk = wotsPubkey(sk), root = merklize(pk);
  const { address, bump } = findProgramAddress([root], programId);
  return { index, version, sk, root, bump, address, addressB58: b58encode(address) };
}

/* ---------- v2: WOTS+C fixed digest sum ---------- */
const TARGET_SUM = 4080;
const digestSum = m => keccak256(m).reduce((a, b) => a + b, 0);
/** Append the first 4-byte counter that makes the digest bytes sum to TARGET_SUM (~1,000 tries). */
function grind(base) {
  for (let n = 0; n < 1 << 24; n++) { const m = cat(base, u32le(n)); if (digestSum(m) === TARGET_SUM) return { message: m, nonce: n }; }
  throw new Error('no counter found');
}
const splitMessageV2 = (lamports, split, refund) => grind(splitMessage(lamports, split, refund)); // 76 bytes
const closeMessageV2 = refund => grind(closeMessage(refund));                                    // 36 bytes
/** What the v2 program checks, mirrored for tests and self-checks. */
const verifyV2 = (sig, message, root) => digestSum(message) === TARGET_SUM && eqBytes(merklize(wotsRecover(sig, message)), root);
function ixSplitVaultV2(programId, vault, sig, lamports, split, refund, nonce) {
  return { programId: pubkey(programId), keys: [
      { pubkey: vault.address, isSigner: false, isWritable: true },
      { pubkey: pubkey(split), isSigner: false, isWritable: true },
      { pubkey: pubkey(refund), isSigner: false, isWritable: true }],
    data: cat(new Uint8Array([1]), sigBytes(sig), u64le(lamports), u32le(nonce), new Uint8Array([vault.bump])) };
}
function ixCloseVaultV2(programId, vault, sig, refund, nonce) {
  return { programId: pubkey(programId), keys: [
      { pubkey: vault.address, isSigner: false, isWritable: true },
      { pubkey: pubkey(refund), isSigner: false, isWritable: true }],
    data: cat(new Uint8Array([2]), sigBytes(sig), u32le(nonce), new Uint8Array([vault.bump])) };
}
const splitMessage = (lamports, split, refund) => cat(u64le(lamports), pubkey(split), pubkey(refund)); // 72 bytes
const closeMessage = refund => pubkey(refund).slice(); // 32 bytes

function ixOpenVault(programId, payer, vault) {
  return { programId: pubkey(programId), keys: [
      { pubkey: pubkey(payer), isSigner: true, isWritable: true },
      { pubkey: vault.address, isSigner: false, isWritable: true },
      { pubkey: pubkey(SYSTEM_PROGRAM), isSigner: false, isWritable: false }],
    data: cat(new Uint8Array([0]), vault.root, new Uint8Array([vault.bump])) };
}
function ixSplitVault(programId, vault, sig, lamports, split, refund) {
  return { programId: pubkey(programId), keys: [
      { pubkey: vault.address, isSigner: false, isWritable: true },
      { pubkey: pubkey(split), isSigner: false, isWritable: true },
      { pubkey: pubkey(refund), isSigner: false, isWritable: true }],
    data: cat(new Uint8Array([1]), sigBytes(sig), u64le(lamports), new Uint8Array([vault.bump])) };
}
function ixCloseVault(programId, vault, sig, refund) {
  return { programId: pubkey(programId), keys: [
      { pubkey: vault.address, isSigner: false, isWritable: true },
      { pubkey: pubkey(refund), isSigner: false, isWritable: true }],
    data: cat(new Uint8Array([2]), sigBytes(sig), new Uint8Array([vault.bump])) };
}
// Winternitz verification costs thousands of keccak syscalls: ask for Solana's max per-transaction budget.
const COMPUTE_BUDGET_PROGRAM = 'ComputeBudget111111111111111111111111111111';
const ixComputeLimit = (units = 1400000) => ({ programId: pubkey(COMPUTE_BUDGET_PROGRAM), keys: [], data: cat(new Uint8Array([2]), u32le(units)) });
function ixTransfer(from, to, lamports) {
  return { programId: pubkey(SYSTEM_PROGRAM), keys: [
      { pubkey: pubkey(from), isSigner: true, isWritable: true },
      { pubkey: pubkey(to), isSigner: false, isWritable: true }],
    data: cat(u32le(2), u64le(lamports)) };
}

/* ---------- legacy transaction ---------- */
function shortvec(n) { const o = []; do { let b = n & 0x7f; n >>= 7; if (n) b |= 0x80; o.push(b); } while (n); return new Uint8Array(o); }
function compileMessage(feePayer, ixs, recentBlockhash) {
  const metas = new Map(); const fp = b58encode(pubkey(feePayer));
  const add = (k, s, w) => { const id = b58encode(k); const m = metas.get(id) || { key: k, s: false, w: false }; m.s ||= s; m.w ||= w; metas.set(id, m); };
  add(pubkey(feePayer), true, true);
  for (const ix of ixs) { for (const k of ix.keys) add(k.pubkey, k.isSigner, k.isWritable); add(ix.programId, false, false); }
  const all = [...metas.entries()];
  const rank = ([id, m]) => id === fp ? -1 : (m.s ? (m.w ? 0 : 1) : (m.w ? 2 : 3));
  all.sort((a, b) => rank(a) - rank(b));
  const keys = all.map(([id]) => id), keyBytes = all.map(([, m]) => m.key);
  const nSig = all.filter(([, m]) => m.s).length, roSig = all.filter(([, m]) => m.s && !m.w).length, roUn = all.filter(([, m]) => !m.s && !m.w).length;
  const ixBytes = ixs.map(ix => cat(new Uint8Array([keys.indexOf(b58encode(ix.programId))]), shortvec(ix.keys.length),
    new Uint8Array(ix.keys.map(k => keys.indexOf(b58encode(k.pubkey)))), shortvec(ix.data.length), ix.data));
  return { bytes: cat(new Uint8Array([nSig, roSig, roUn]), shortvec(keyBytes.length), ...keyBytes, pubkey(recentBlockhash), shortvec(ixs.length), ...ixBytes), nSig };
}
const TX_LIMIT = 1232;

/* ---------- Ed25519 fee payer (WebCrypto) ---------- */
const PKCS8_PREFIX = unhex('302e020100300506032b657004220420');
const b64u = s => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); return Uint8Array.from(bin, c => c.charCodeAt(0)); };
async function feePayerFromMaster(master) {
  const seed = keccak256(cat(enc('abross-qvault/fee-payer/v1'), master));
  const key = await crypto.subtle.importKey('pkcs8', cat(PKCS8_PREFIX, seed), { name: 'Ed25519' }, true, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', key);
  const pub = b64u(jwk.x);
  return { publicKey: pub, address: b58encode(pub), sign: async m => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, m)),
    keypairJson: () => JSON.stringify([...seed, ...pub]) }; // Solana CLI keypair format (devnet fee payer only)
}
async function buildTx(feePayer, ixs, recentBlockhash) {
  const msg = compileMessage(feePayer.publicKey, ixs, recentBlockhash);
  if (msg.nSig !== 1) throw new Error('only the fee payer may sign');
  const tx = cat(shortvec(1), await feePayer.sign(msg.bytes), msg.bytes);
  if (tx.length > TX_LIMIT) throw new Error(`transaction is ${tx.length} bytes, over Solana's ${TX_LIMIT}`);
  return tx;
}
const toBase64 = b => { let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(s); };


/* ---------- 24-word backup (BIP-39 wordlist + checksum; the 32-byte master IS the entropy) ---------- */
function wordlist() { const w = (typeof window !== 'undefined' ? window : globalThis).BIP39_EN; if (!w || w.length !== 2048) throw new Error('wordlist missing'); return w; }
function masterToWords(master) {
  if (master.length !== 32) throw new Error('master must be 32 bytes');
  const W = wordlist(), cs = sha256(master)[0];
  let bits = ''; for (const b of master) bits += b.toString(2).padStart(8, '0'); bits += cs.toString(2).padStart(8, '0');
  const out = []; for (let i = 0; i < 264; i += 11) out.push(W[parseInt(bits.slice(i, i + 11), 2)]); return out;
}
function wordsToMaster(text) {
  const W = wordlist(), words = String(text).toLowerCase().trim().split(/\s+/);
  if (words.length !== 24) throw new Error('Enter all 24 words');
  let bits = ''; for (const w of words) { const i = W.indexOf(w); if (i < 0) throw new Error('Not a backup word: ' + w); bits += i.toString(2).padStart(11, '0'); }
  const m = new Uint8Array(32); for (let i = 0; i < 32; i++) m[i] = parseInt(bits.slice(8 * i, 8 * i + 8), 2);
  if (parseInt(bits.slice(256), 2) !== sha256(m)[0]) throw new Error('Those words do not check out. Look for a typo.');
  return m;
}
/** ML-DSA-65 key seed for the hybrid demo (needs window.MLDSA). */
const mldsaSeed = master => keccak256(cat(enc('abross-qvault/ml-dsa-65/v1'), master));

/* ---------- where is my current vault? (works on any device, from the chain alone) ----------
 * A vault is SPENT once a split or close from it has succeeded. Being open is not enough: a spent vault's
 * root is public (it was in the open instruction), so anyone can re-open that address. Signing again from a
 * re-opened vault would reuse a one-time key, so spent-ness is read from the vault's own history. */
async function vaultSpent(net, address, programId) {
  const sigs = await net.call('getSignaturesForAddress', [address, { limit: 25 }]);
  for (const s of sigs) {
    if (s.err) continue;
    const tx = await net.call('getTransaction', [s.signature, { encoding: 'json', maxSupportedTransactionVersion: 0, commitment: 'confirmed' }]);
    if (!tx || (tx.meta && tx.meta.err)) continue;
    const keys = tx.transaction.message.accountKeys.map(k => typeof k === 'string' ? k : k.pubkey);
    for (const ix of tx.transaction.message.instructions) {
      if (keys[ix.programIdIndex] !== programId || keys[ix.accounts[0]] !== address) continue;
      const d = b58decode(ix.data); if (d[0] === 1 || d[0] === 2) return true;
    }
  }
  return { used: sigs.length > 0 };
}
/** First vault that is not spent. `knownSpent` = indices this device already saw spend (skipped without RPC). */
async function scanVaults(net, master, programId, max = 64, version = 1, knownSpent = {}) {
  for (let i = 0; i < max; i++) {
    const v = vaultFromMaster(master, i, programId, version);
    if (knownSpent[i]) continue;
    const r = await vaultSpent(net, v.addressB58, programId);
    if (r === true) continue;
    const acc = await net.account(v.addressB58);
    if (acc && acc.owner !== programId) throw new Error(`Vault #${i + 1} address holds an account not owned by the vault program`);
    return { index: i, vault: v, account: acc && acc.owner === programId ? acc : null };
  }
  throw new Error('Scanned too many vaults');
}
async function solPriceZar() {
  const r = await fetch('https://api.coingecko.com/api/v3/simple/price?ids=solana&vs_currencies=zar');
  const j = await r.json(); const p = j?.solana?.zar; if (!(p > 0)) throw new Error('no price'); return p;
}

/* ---------- JSON-RPC ---------- */
function rpc(url) {
  let id = 0;
  const call = async (method, params = []) => {
    const r = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }) });
    const j = await r.json(); if (j.error) { const e = new Error(j.error.message || 'RPC error'); e.data = j.error.data; throw e; } return j.result;
  };
  return {
    call,
    balance: async a => (await call('getBalance', [a, { commitment: 'confirmed' }])).value,
    account: async a => (await call('getAccountInfo', [a, { encoding: 'base64', commitment: 'confirmed', dataSlice: { offset: 0, length: 0 } }])).value,
    blockhash: async () => (await call('getLatestBlockhash', [{ commitment: 'confirmed' }])).value,
    rentExempt: async n => call('getMinimumBalanceForRentExemption', [n]),
    airdrop: async (a, lamports) => call('requestAirdrop', [a, lamports]),
    send: async tx => call('sendTransaction', [toBase64(tx), { encoding: 'base64', preflightCommitment: 'confirmed' }]),
    status: async sig => (await call('getSignatureStatuses', [[sig]])).value[0],
  };
}

const api = { enc, cat, hex, unhex, u64le, u32le, eqBytes, keccak256, sha3_256, sha256, b58encode, b58decode, pubkey, isOnCurve, findProgramAddress,
  HASH_LENGTH, CHAINS, deriveWotsPrivkey, wotsPubkey, wotsSign, wotsRecover, merklize, sigBytes, chain,
  DEFAULT_PROGRAM_ID, ORIGINAL_PROGRAM_ID, PROGRAM_V1, PROGRAM_V2, programVersion, SYSTEM_PROGRAM, LAMPORTS, vaultFromMaster, splitMessage, closeMessage,
  TARGET_SUM, digestSum, grind, splitMessageV2, closeMessageV2, verifyV2, vaultSpent, ixSplitVaultV2, ixCloseVaultV2, masterToWords, wordsToMaster, mldsaSeed, scanVaults, solPriceZar, ixOpenVault, ixSplitVault, ixCloseVault, ixTransfer, ixComputeLimit, compileMessage, shortvec, TX_LIMIT, feePayerFromMaster, buildTx, toBase64, rpc };
if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.QV = api;
})(typeof window !== 'undefined' ? window : globalThis);
