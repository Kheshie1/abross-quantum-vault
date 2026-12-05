// Run: node test.js
require('./bip39-en.js');
const QV = require('./qvault-core.js');
const nc = require('crypto');
let pass = 0, fail = 0;
const ok = (c, m) => { if (c) pass++; else { fail++; console.log('FAIL', m); } };
const { enc, cat, hex } = QV;

// 1. Keccak: known vectors + SHA3 cross-check (same permutation, different pad)
ok(hex(QV.keccak256(new Uint8Array())) === 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470', 'keccak empty');
ok(hex(QV.keccak256(enc('abc'))) === '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45', 'keccak abc');
for (const n of [0, 1, 55, 135, 136, 137, 271, 272, 273, 600, 1000]) {
  const m = nc.randomBytes(n);
  ok(hex(QV.sha3_256(m)) === nc.createHash('sha3-256').update(m).digest('hex'), 'sha3 len ' + n);
  ok(hex(QV.sha256(m)) === nc.createHash('sha256').update(m).digest('hex'), 'sha256 len ' + n);
}

// 2. Base58 + program id bytes from lib.rs
const ID = [0x0e,0x09,0x41,0x96,0x88,0xf6,0x50,0xcd,0xb0,0x5d,0x81,0x14,0x81,0xe4,0x9a,0x03,0x4a,0xd6,0xb9,0x89,0x00,0x31,0x23,0x65,0x90,0xb0,0xef,0x63,0x98,0x19,0x46,0xf2];
ok(hex(QV.b58decode(QV.ORIGINAL_PROGRAM_ID)) === hex(new Uint8Array(ID)), 'program id bytes');
ok(QV.b58encode(new Uint8Array(32)) === QV.SYSTEM_PROGRAM, 'system program b58');

// 3. On-curve: every real Ed25519 public key is on the curve; random bytes ~50%
let onc = 0;
for (let i = 0; i < 200; i++) {
  const { publicKey } = nc.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
  if (QV.isOnCurve(raw)) onc++;
}
ok(onc === 200, 'real keys on curve ' + onc);
let rnd = 0; for (let i = 0; i < 400; i++) if (QV.isOnCurve(nc.randomBytes(32))) rnd++;
ok(rnd > 150 && rnd < 250, 'random on-curve rate ' + rnd);

// 4. create_program_address vectors from the Solana SDK's own tests
const cpa = (seeds, pid) => { const h = QV.sha256(cat(...seeds, QV.pubkey(pid), enc('ProgramDerivedAddress'))); return QV.isOnCurve(h) ? null : QV.b58encode(h); };
const UP = 'BPFLoaderUpgradeab1e11111111111111111111111';
ok(cpa([enc(''), new Uint8Array([1])], UP) === 'BwqrghZA2htAcqq8dzP1WDAhTXYTYWj7CHxF5j7TDBAe', 'pda vec 1');
ok(cpa([enc('☉'), new Uint8Array([0])], UP) === '13yWmRpaTR4r5nAktwLqMpRNr28tnVUZw26rTvPSSB19', 'pda vec 2');
ok(cpa([enc('Talking'), enc('Squirrels')], UP) === '2fnQrngrQT4SeLcdToJAD96phoEjNL2man2kfRLCASVk', 'pda vec 3');
ok(cpa([QV.pubkey('SeedPubey1111111111111111111111111111111111'), new Uint8Array([1])], UP) === '976ymqVnfE32QFe6NfGDctSvVa36LWnvYxhU6G2232YL', 'pda vec 4');

// 5. Winternitz v0.1.1 behaviour
const master = new Uint8Array(32).fill(9);
let t = Date.now(); const v0 = QV.vaultFromMaster(master, 0); const keygenMs = Date.now() - t;
const v1 = QV.vaultFromMaster(master, 1);
ok(v0.root.length === 32 && v0.sk.every(x => x.length === 28), 'shapes');
ok(QV.vaultFromMaster(master, 0).addressB58 === v0.addressB58, 'deterministic');
ok(v0.addressB58 !== v1.addressB58, 'distinct vaults');
const dest = QV.b58encode(nc.randomBytes(32));
const msg = QV.splitMessage(1337n, dest, v1.address);
ok(msg.length === 72, 'split msg 72');
const { sig } = QV.wotsSign(v0.sk, msg);
ok(QV.sigBytes(sig).length === 896, 'sig 896');
ok(QV.eqBytes(QV.merklize(QV.wotsRecover(sig, msg)), v0.root), 'recover ok');
ok(!QV.eqBytes(QV.merklize(QV.wotsRecover(sig, QV.splitMessage(1338n, dest, v1.address))), v0.root), 'tamper fails');
ok(QV.eqBytes(QV.sigBytes(QV.wotsSign(v0.sk, msg).sig), QV.sigBytes(sig)), 're-sign same message = identical sig');

// 5b. 24-word backup: BIP-39 vectors for 256-bit entropy, round trip, checksum
const W = s => s.split(' ');
ok(QV.masterToWords(new Uint8Array(32)).join(' ') === 'abandon '.repeat(23) + 'art', 'bip39 zeros');
ok(QV.masterToWords(new Uint8Array(32).fill(0x7f)).join(' ') === 'legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title', 'bip39 7f');
ok(QV.masterToWords(new Uint8Array(32).fill(0xff)).join(' ') === 'zoo '.repeat(23) + 'vote', 'bip39 ff');
for (let i = 0; i < 20; i++) { const m = nc.randomBytes(32); ok(QV.eqBytes(QV.wordsToMaster(QV.masterToWords(m).join(' ')), m), 'words roundtrip'); }
const ws = QV.masterToWords(master); const bad = [...ws]; bad[3] = bad[3] === 'zoo' ? 'zone' : 'zoo';
let threw = false; try { QV.wordsToMaster(bad.join(' ')); } catch { threw = true; } ok(threw, 'checksum catches typo');

// 5c. v2 (WOTS+C): fixed sum, the one-signature forgery no longer works, sizes
{
  const v2 = QV.vaultFromMaster(master, 0, QV.DEFAULT_PROGRAM_ID, 2);
  ok(!QV.eqBytes(v2.root, v0.root), 'v2 keys differ from v1');
  const dst = QV.b58encode(nc.randomBytes(32)), v2n = QV.vaultFromMaster(master, 1, QV.DEFAULT_PROGRAM_ID, 2);
  const t0 = Date.now(), g = QV.splitMessageV2(5000n, dst, v2n.address), gms = Date.now() - t0;
  ok(g.message.length === 76 && QV.digestSum(g.message) === QV.TARGET_SUM, 'grind hits target sum');
  ok(QV.eqBytes(QV.splitMessageV2(5000n, dst, v2n.address).message, g.message), 'grind deterministic (safe re-send)');
  const { sig: s2 } = QV.wotsSign(v2.sk, g.message);
  ok(QV.verifyV2(s2, g.message, v2.root), 'v2 verifies');
  // the v1 attack needs a message whose digest bytes are all <= the signed ones (2^45 work to find).
  // Under v2, any such digest other than the original sums to less than 4080, so the program rejects it.
  const d0 = QV.keccak256(g.message); let below = 0;
  for (let t = 0; t < 10000; t++) { const d = d0.map(b => b - Math.floor(Math.random() * (b + 1) * (Math.random() < 0.1)));
    if (d.some((b, i) => b !== d0[i])) { const sum = d.reduce((x, y) => x + y, 0); if (sum < QV.TARGET_SUM) below++; } else below++; }
  ok(below === 10000, 'every lowered digest misses the target sum');
  console.log(`v2 grind ${gms} ms`);
}

// 6. Instruction + tx sizes
(async () => {
  const fp = await QV.feePayerFromMaster(master);
  const bh = QV.b58encode(nc.randomBytes(32));
  const open = await QV.buildTx(fp, [QV.ixOpenVault(QV.ORIGINAL_PROGRAM_ID, fp.address, v1)], bh);
  const split = await QV.buildTx(fp, [QV.ixComputeLimit(), QV.ixSplitVault(QV.DEFAULT_PROGRAM_ID, v0, sig, 1337n, dest, v1.address)], bh);
  const closeSig = QV.wotsSign(v0.sk, QV.closeMessage(fp.address)).sig;
  const close = await QV.buildTx(fp, [QV.ixComputeLimit(), QV.ixCloseVault(QV.DEFAULT_PROGRAM_ID, v0, closeSig, fp.address)], bh);
  ok(split.length <= QV.TX_LIMIT, 'split fits ' + split.length);
  { const v2 = QV.vaultFromMaster(master, 0, QV.DEFAULT_PROGRAM_ID, 2), g = QV.splitMessageV2(1337n, dest, v1.address);
    const tx2 = await QV.buildTx(fp, [QV.ixComputeLimit(), QV.ixSplitVaultV2(QV.DEFAULT_PROGRAM_ID, v2, QV.wotsSign(v2.sk, g.message).sig, 1337n, dest, v1.address, g.nonce)], bh);
    ok(tx2.length <= QV.TX_LIMIT, 'v2 split fits ' + tx2.length); console.log('v2 split tx', tx2.length, 'B'); }
  // fee payer signature verifies with Node's own Ed25519
  const pubDer = cat(QV.unhex('302a300506032b6570032100'), fp.publicKey);
  const key = nc.createPublicKey({ key: Buffer.from(pubDer), format: 'der', type: 'spki' });
  ok(nc.verify(null, split.subarray(65), key, split.subarray(1, 65)), 'fee payer sig verifies');
  // message layout: header says 1 signer, 0 ro signers; split ix data = 906 bytes
  const m = split.subarray(65); ok(m[0] === 1 && m[1] === 0, 'header');
  ok(QV.b58encode(QV.pubkey('ComputeBudget111111111111111111111111111111')).length > 0, 'cb id');
  // keypair JSON = seed ‖ pubkey, and the seed really yields that pubkey
  const kp = JSON.parse(fp.keypairJson()); ok(kp.length === 64, 'keypair len');
  const priv = nc.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(kp.slice(0, 32))]), format: 'der', type: 'pkcs8' });
  ok(nc.createPublicKey(priv).export({ format: 'der', type: 'spki' }).subarray(12).equals(Buffer.from(kp.slice(32))), 'keypair pub matches');
  console.log(`sizes: open ${open.length} B, split ${split.length} B, close ${close.length} B, keygen ${keygenMs} ms`);
  // 7. How hard is forging from ONE leaked signature (no checksum)? log2 of expected tries
  let tot = 0, n = 2000, worst = 0;
  for (let i = 0; i < n; i++) { const d = QV.keccak256(nc.randomBytes(40)); let l = 0; for (const b of d) l += Math.log2(256 / (b + 1)); tot += l; worst = Math.max(worst, -l); }
  console.log(`forgery from one leaked signature: ~2^${(tot / n).toFixed(1)} tries on average`);
  console.log(`${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
})();
