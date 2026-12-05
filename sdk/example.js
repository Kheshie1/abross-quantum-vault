// node example.js : builds a v2 vault spend offline (no network) and checks it the way the program will.
const QV = require('./index.js');
(async () => {
  const master = crypto.getRandomValues(new Uint8Array(32));          // keep this secret; show the user QV.masterToWords(master)
  const vault = QV.vaultFromMaster(master, 0, QV.PROGRAM_V2, 2);      // vault #1
  const next = QV.vaultFromMaster(master, 1, QV.PROGRAM_V2, 2);       // where the change goes
  const fee = await QV.feePayerFromMaster(master);                    // ordinary Ed25519 key that pays fees
  console.log('backup words :', QV.masterToWords(master).slice(0, 3).join(' '), '…');
  console.log('vault #1     :', vault.addressB58);

  // the ONE message this vault will ever sign: 0.1 SOL to the fee payer, change to vault #2
  const { message, nonce } = QV.splitMessageV2(100_000_000n, fee.address, next.address);
  const { sig } = QV.wotsSign(vault.sk, message);
  console.log('WOTS+C check :', QV.verifyV2(sig, message, vault.root), `(digest sum ${QV.digestSum(message)}, counter ${nonce})`);

  const blockhash = QV.b58encode(crypto.getRandomValues(new Uint8Array(32)));   // use net.blockhash() for real
  const tx = await QV.buildTx(fee, [QV.ixComputeLimit(), QV.ixSplitVaultV2(QV.PROGRAM_V2, vault, sig, 100_000_000n, fee.address, next.address, nonce)], blockhash);
  console.log('split tx     :', tx.length, 'bytes (limit', QV.TX_LIMIT + ')');
  // to send on devnet: const net = QV.rpc('https://api.devnet.solana.com'); open both vaults with QV.ixOpenVault first, then net.send(tx)
})();
