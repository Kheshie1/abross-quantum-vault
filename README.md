# AbrossMask Quantum Vault — Phase 2 (devnet)

A phone-first web wallet for the [Solana Winternitz Vault](https://github.com/deanmlittle/solana-winternitz-vault) program. Funds sit at a program address derived from a hash-based (Winternitz) public key, so no elliptic-curve key guards them.

**Devnet only. Nothing here is audited. Do not use with real money.**

## What's in here

| File | What it is |
|---|---|
| `index.html` | The whole app in one file (open it from GitHub Pages) |
| `qvault-core.js` | The crypto + Solana library, byte-compatible with `solana-winternitz` v0.1.1 |
| `index.src.html` | App source; `index.html` = this with `qvault-core.js` pasted in |
| `test.js` | `node test.js` — 45 checks |
| `program/` | The vault program (Rust), plus `set_program_id.py` |
| `.github/workflows/deploy-devnet.yml` | Builds and deploys the program to devnet |

## Put it online from your phone (GitHub Pages)

1. On github.com, create a new **public** repository, e.g. `abross-quantum-vault`.
2. **Add file → Upload files**, and upload everything from this zip.
3. **Settings → Pages → Build and deployment → Deploy from a branch → `main` / root → Save**.
4. After a minute, open `https://<your-username>.github.io/abross-quantum-vault/`.

## Our devnet program

Deployed and final (no upgrade authority): `3BJALk81QS64d2fokk3FBx4QQ2is6W5xANiyzPYghacm`, built as SBPF v3. It's the wallet's default program ID.

Devnet now only accepts SBPF v3 programs, which call syscalls by hash. `program/patches/` holds copies of `solana-nostd-sha256` and `solana-nostd-keccak` 0.1.3 with that one change; the vault code itself is unchanged apart from its program ID.

## Deploy another copy (optional)

The original program isn't deployed on devnet, so `program/` holds a copy of [deanmlittle/solana-winternitz-vault](https://github.com/deanmlittle/solana-winternitz-vault) (MIT, unchanged except its program ID). A GitHub Action builds it and deploys a fresh copy with `--final`, so **nobody can ever upgrade it**, which also removes the upgrade-key risk.

1. On the wallet page, fund the fee payer with about **2 devnet SOL** (airdrop button or faucet.solana.com).
2. Open **Fee payer → Deploy the vault program with this wallet → Copy fee-payer key for GitHub**.
3. In a browser, go to the repo's **Settings → Secrets and variables → Actions → New repository secret**. Name it `DEVNET_DEPLOYER`, paste, and save.
4. Go to **Actions → Deploy vault program to devnet → Run workflow**.
5. When it goes green, open the run: the summary shows the new **program ID**. Paste it into the wallet page's **Vault program ID** box and tap **Check program**.

## Using it

1. **Create new wallet** and write down the 64-character backup. It rebuilds every vault key and the fee-payer key.
2. **Check program.** If it says *Program not found*, the vault program isn't deployed on devnet; tell Claude and we'll deploy our own copy with GitHub Actions.
3. **Get 1 devnet SOL** for the fee payer (or use faucet.solana.com).
4. **Open this vault**, then **Deposit**.
5. **Sign once and send.** The app opens the next vault, records the one message this vault will ever sign, then signs and sends. The change lands in the next vault and the old vault closes.

## How it matches the on-chain program

- Private key: 32 chains × 28 bytes. Public key: each chain hashed 256 times with Keccak-256 truncated to 28 bytes.
- Signing: digest = Keccak-256(message); chain *i* is hashed `256 − digest[i]` times. Verifying hashes it `digest[i]` more times.
- Vault ID: Keccak Merkle root of the 32 public chains (pairs hashed as `keccak(a‖b)`), used as the only PDA seed.
- Instructions: `0` open `[root, bump]`, `1` split `[sig 896 B, amount u64 LE, bump]` over message `amount ‖ split ‖ refund` (72 B), `2` close `[sig, bump]` over message `refund` (32 B).
- Key derivation is ours: `keccak("abross-qvault/wots/v1" ‖ master ‖ index ‖ chain)`. The program doesn't care how keys are made.

Tested: Keccak against SHA3 (same permutation), SHA-256 against Node, PDAs against the Solana SDK's own test vectors, Ed25519 fee-payer signatures against Node, sign/recover round trips, transaction sizes (split 1,143–1,175 B, under the 1,232 B limit), and the full open → fail → refuse → re-send → split flow in headless Chrome with a mocked RPC. Not yet tested against the live program; that's the first devnet run.

## Security notes

- **One signature per vault, ever.** The app saves the message before signing and refuses to sign anything different for that vault. Re-signing the identical message gives an identical signature, so a failed send can safely be re-sent unchanged.
- **No checksum in v0.1.1.** Standard Winternitz adds checksum chains; this version doesn't. Anyone holding one signature can forge a message whose digest bytes are all ≤ the signed ones: about 2^45.6 tries on average. Normally the vault closes in the same transaction, but a signature that leaks without confirming (dropped or failed transaction) opens that window. Worth raising with the author.
- A program with an ordinary upgrade key is only as quantum-safe as that key.
- The backup is stored in this browser's localStorage (fine for devnet, not for real funds).

MIT licence.
