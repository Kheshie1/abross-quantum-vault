// Types for qvault-core. Byte arrays are Uint8Array; addresses may be base58 strings or 32 raw bytes.
export type Bytes = Uint8Array;
export type Address = string | Bytes;

export interface Vault {
  index: number;
  version: 1 | 2;
  /** 32 one-time secret chains of 28 bytes. Never sign two different messages with one vault. */
  sk: Bytes[];
  /** Keccak Merkle root of the public chains: the only PDA seed. */
  root: Bytes;
  bump: number;
  address: Bytes;
  addressB58: string;
}
export interface Instruction { programId: Bytes; keys: { pubkey: Bytes; isSigner: boolean; isWritable: boolean }[]; data: Bytes }
export interface FeePayer { publicKey: Bytes; address: string; sign(message: Bytes): Promise<Bytes>; keypairJson(): string }
export interface GroundMessage { message: Bytes; nonce: number }
export interface Rpc {
  call<T = any>(method: string, params?: unknown[]): Promise<T>;
  balance(address: string): Promise<number>;
  account(address: string): Promise<{ lamports: number; owner: string; executable: boolean } | null>;
  blockhash(): Promise<{ blockhash: string; lastValidBlockHeight: number }>;
  rentExempt(bytes: number): Promise<number>;
  airdrop(address: string, lamports: number): Promise<string>;
  send(tx: Bytes): Promise<string>;
  status(signature: string): Promise<{ confirmationStatus?: string; err: unknown } | null>;
}

/* bytes and hashing */
export function enc(s: string): Bytes;
export function cat(...parts: Bytes[]): Bytes;
export function hex(b: Bytes): string;
export function unhex(s: string): Bytes;
export function u64le(n: bigint | number): Bytes;
export function u32le(n: number): Bytes;
export function eqBytes(a: Bytes, b: Bytes): boolean;
export function keccak256(m: Bytes): Bytes;
export function sha256(m: Bytes): Bytes;
export function b58encode(b: Bytes): string;
export function b58decode(s: string): Bytes;
export function pubkey(a: Address): Bytes;
export function isOnCurve(b: Bytes): boolean;
export function findProgramAddress(seeds: Bytes[], programId: Address): { address: Bytes; bump: number };

/* programs */
export const PROGRAM_V1: string;
export const PROGRAM_V2: string;
export const DEFAULT_PROGRAM_ID: string;
export function programVersion(programId: string): 1 | 2;
export const TX_LIMIT: number;
export const TARGET_SUM: number;

/* keys and backup */
export function masterToWords(master: Bytes): string[];
export function wordsToMaster(words: string): Bytes;
export function deriveWotsPrivkey(master: Bytes, index: number, version?: 1 | 2): Bytes[];
export function vaultFromMaster(master: Bytes, index: number, programId?: string, version?: 1 | 2): Vault;
export function feePayerFromMaster(master: Bytes): Promise<FeePayer>;
export function mldsaSeed(master: Bytes): Bytes;

/* Winternitz */
export function wotsPubkey(sk: Bytes[]): Bytes[];
export function wotsSign(sk: Bytes[], message: Bytes): { digest: Bytes; sig: Bytes[] };
export function wotsRecover(sig: Bytes[], message: Bytes): Bytes[];
export function merklize(pk: Bytes[]): Bytes;
export function sigBytes(sig: Bytes[]): Bytes;
export function digestSum(message: Bytes): number;
export function grind(base: Bytes): GroundMessage;
export function verifyV2(sig: Bytes[], message: Bytes, root: Bytes): boolean;

/* messages and instructions */
export function splitMessage(lamports: bigint, split: Address, refund: Address): Bytes;
export function closeMessage(refund: Address): Bytes;
export function splitMessageV2(lamports: bigint, split: Address, refund: Address): GroundMessage;
export function closeMessageV2(refund: Address): GroundMessage;
export function ixOpenVault(programId: Address, payer: Address, vault: Vault): Instruction;
export function ixSplitVault(programId: Address, vault: Vault, sig: Bytes[], lamports: bigint, split: Address, refund: Address): Instruction;
export function ixCloseVault(programId: Address, vault: Vault, sig: Bytes[], refund: Address): Instruction;
export function ixSplitVaultV2(programId: Address, vault: Vault, sig: Bytes[], lamports: bigint, split: Address, refund: Address, nonce: number): Instruction;
export function ixCloseVaultV2(programId: Address, vault: Vault, sig: Bytes[], refund: Address, nonce: number): Instruction;
export function ixTransfer(from: Address, to: Address, lamports: bigint): Instruction;
export function ixComputeLimit(units?: number): Instruction;
export function compileMessage(feePayer: Address, ixs: Instruction[], recentBlockhash: Address): { bytes: Bytes; nSig: number };
export function buildTx(feePayer: FeePayer, ixs: Instruction[], recentBlockhash: Address): Promise<Bytes>;
export function toBase64(b: Bytes): string;

/* chain */
export function rpc(url: string): Rpc;
/** true if a split/close from this vault ever succeeded. */
export function vaultSpent(net: Rpc, address: string, programId: string): Promise<true | { used: boolean }>;
/** First vault that is not spent; safe against spent vaults re-opened by others. */
export function scanVaults(net: Rpc, master: Bytes, programId: string, max?: number, version?: 1 | 2, knownSpent?: Record<number, unknown>): Promise<{ index: number; vault: Vault; account: { lamports: number; owner: string } | null }>;
export function solPriceZar(): Promise<number>;
