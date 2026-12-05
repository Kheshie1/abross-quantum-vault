# qvault-core

Quantum-safe Solana vaults in one dependency-free JavaScript file. Funds sit at a program address derived from a hash-based one-time (Winternitz) key, so no elliptic-curve key guards them.

**Devnet only until the independent review is published. Not audited.**

```
npm install qvault-core
```

Works in Node 20+ and modern browsers (it uses WebCrypto for the Ed25519 fee payer). In a browser without a bundler, load `bip39-en.js` and `qvault-core.js` with script tags and use `window.QV`.

## Programs

| Version | Program ID (devnet, final, no upgrade key) | Scheme |
| --- | --- | --- |
| v2 (default) | `AAgtGYqhccHHz2uBLYogooUtuSwHvbReKJQaM4RfY9YJ` | Winternitz + WOTS+C: message digest bytes must sum to 4,080 |
| v1 | `3BJALk81QS64d2fokk3FBx4QQ2is6W5xANiyzPYghacm` | Original solana-winternitz v0.1.1, no checksum. Use only to move funds out. |

## Spend from a vault

```js
const QV = require('qvault-core');
const net = QV.rpc('https://api.devnet.solana.com');
const master = QV.wordsToMaster(userWords);                 // 24 words
const fee = await QV.feePayerFromMaster(master);            // pays fees
const { index } = await QV.scanVaults(net, master, QV.PROGRAM_V2, 64, 2, knownSpent);
const vault = QV.vaultFromMaster(master, index, QV.PROGRAM_V2, 2);
const next = QV.vaultFromMaster(master, index + 1, QV.PROGRAM_V2, 2);

// 1. open the next vault first, so the change has somewhere to land
// 2. build the ONE message this vault will ever sign, and store it before signing
const { message, nonce } = QV.splitMessageV2(amount, recipient, next.address);
saveSomewhereDurable(index, message, nonce);
// 3. sign and send
const { sig } = QV.wotsSign(vault.sk, message);
const { blockhash } = await net.blockhash();
const tx = await QV.buildTx(fee, [QV.ixComputeLimit(), QV.ixSplitVaultV2(QV.PROGRAM_V2, vault, sig, amount, recipient, next.address, nonce)], blockhash);
await net.send(tx);
```

Run `node example.js` for a complete offline example.

## Rules a wallet must follow

1. **One message per vault, ever.** Store the message before signing. If a send fails, re-send the identical message (signing it again gives the identical signature). Never sign a different one.
2. **Decide "current vault" with `scanVaults`**, which skips any vault with a successful split or close in its history. A spent vault's root is public, so anyone can re-open its address; being open does not mean unused.
3. **Open the next vault before the split**, so the change lands in a program-owned account.
4. **Request compute** with `ixComputeLimit()`: verifying a signature runs 4,080 Keccak hashes.
5. **Keep v1 and v2 keys apart.** `vaultFromMaster(..., version)` derives them from different domains; never sign v2 messages with v1 keys or the reverse.

## Formats

- Private key: 32 chains × 28 bytes. Public key: each chain hashed 256 times (Keccak-256 truncated to 28 bytes). Vault seed: Keccak Merkle root of the 32 public chains.
- v2 split message: `amount u64 LE ‖ split 32 ‖ refund 32 ‖ counter u32 LE` (76 bytes), with `sum(keccak(message)) == 4080`. Close: `refund 32 ‖ counter u32 LE`.
- Instruction data: open `[0] root bump`; split `[1] sig(896) amount counter bump` (910 bytes); close `[2] sig counter bump`.
- Backup: 24 BIP-39 words that encode the 32-byte master directly, with the BIP-39 checksum.

MIT licence. Source and tests: https://github.com/Kheshie1/abross-quantum-vault
