pub mod instructions;
use instructions::*;

#[cfg(test)]
pub mod tests;

use pinocchio::{
    account_info::AccountInfo, entrypoint, program_error::ProgramError, pubkey::Pubkey,
    ProgramResult,
};

// wntrRTssxbf1rz9RPJ4xNBbpXxfsidQJT177NN3MXhB
pub const ID: Pubkey = [
    0x0e, 0x09, 0x41, 0x96, 0x88, 0xf6, 0x50, 0xcd, 0xb0, 0x5d, 0x81, 0x14, 0x81, 0xe4, 0x9a, 0x03,
    0x4a, 0xd6, 0xb9, 0x89, 0x00, 0x31, 0x23, 0x65, 0x90, 0xb0, 0xef, 0x63, 0x98, 0x19, 0x46, 0xf2,
];

/// WOTS+C (Kudinov et al., "SPHINCS+C", 2022): the signer grinds a 4-byte counter in the
/// message until the 32 digest bytes sum to exactly TARGET_SUM. One leaked signature then
/// cannot be stretched into a different message: a forger may only lower digest bytes,
/// and with the total fixed no byte can be lowered without raising another.
pub const TARGET_SUM: u32 = 4080; // 32 * 127.5, the most likely sum

#[inline(always)]
pub fn check_target_sum(message: &[u8]) -> Result<(), ProgramError> {
    let digest = solana_nostd_keccak::hash(message);
    let mut sum: u32 = 0;
    for b in digest.iter() {
        sum += *b as u32;
    }
    if sum != TARGET_SUM {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(())
}

entrypoint!(process_instruction);

fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let (discriminator, data) = instruction_data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match VaultInstructions::try_from(discriminator)? {
        VaultInstructions::SplitVault => SplitVault::deserialize(data)?.process(accounts),
        VaultInstructions::OpenVault => OpenVault::deserialize(data)?.process(accounts),
        VaultInstructions::CloseVault => CloseVault::deserialize(data)?.process(accounts),
    }
}
