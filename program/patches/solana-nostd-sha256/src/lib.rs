use core::mem::MaybeUninit;

#[cfg(not(target_os = "solana"))]
use sha2::{Digest, Sha256};

pub const HASH_LENGTH: usize = 32;

// Patched for SBPF v3 (Abross Quantum Vault): v3 programs call syscalls by
// murmur3 hash ("static syscalls") instead of by linked symbol name.
#[cfg(all(target_os = "solana", not(target_feature = "static-syscalls")))]
extern "C" {
    fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64;
}

#[cfg(all(target_os = "solana", target_feature = "static-syscalls"))]
#[inline(always)]
unsafe fn sol_sha256(vals: *const u8, val_len: u64, hash_result: *mut u8) -> u64 {
    // murmur3_32(b"sol_sha256", 0)
    let syscall: extern "C" fn(*const u8, u64, *mut u8) -> u64 = core::mem::transmute(0x11f49d86usize);
    syscall(vals, val_len, hash_result)
}

#[cfg_attr(target_os = "solana", inline(always))]
pub fn hash(data: &[u8]) -> [u8;HASH_LENGTH] {
    hashv(&[data])
}

#[inline(always)]
pub fn hash_ref<T: AsRef<[u8]>>(data: T) -> [u8;HASH_LENGTH] {
    hashv(&[data.as_ref()])
}

#[cfg(not(target_os = "solana"))]
pub fn hashv(data: &[&[u8]]) -> [u8; HASH_LENGTH] {
    let mut out = MaybeUninit::<[u8; HASH_LENGTH]>::uninit();
    unsafe {
        hash_into(data, out.assume_init_mut());
        out.assume_init()
    }
}

#[cfg(target_os = "solana")]
#[inline(always)]
pub fn hashv(data: &[&[u8]]) -> [u8; HASH_LENGTH] {
    let mut out = MaybeUninit::<[u8; HASH_LENGTH]>::uninit();
    unsafe {
        hash_into(data, out.as_mut_ptr());
        out.assume_init()
    }
}

#[cfg(not(target_os = "solana"))]
pub fn hash_into(data: &[&[u8]], out: &mut [u8; HASH_LENGTH]) {
    let mut hasher = Sha256::new();
    for item in data {
        hasher.update(item);
    }
    hasher.finalize_into(out.into());
}

#[cfg(target_os = "solana")]
#[inline(always)]
pub fn hash_into(data: &[&[u8]], out: *mut [u8; 32]) {
    unsafe {
        sol_sha256(
            data as *const _ as *const u8,
            data.len() as u64,
            out as *mut u8,
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn test_hash() {
        let h = hash_ref("test");
        let h2 = hashv(&[b"test".as_ref()]);
        assert_eq!(h, h2);
        assert_eq!(h2, [0x9f, 0x86, 0xd0, 0x81, 0x88, 0x4c, 0x7d, 0x65, 0x9a, 0x2f, 0xea, 0xa0, 0xc5, 0x5a, 0xd0, 0x15, 0xa3, 0xbf, 0x4f, 0x1b, 0x2b, 0x0b, 0x82, 0x2c, 0xd1, 0x5d, 0x6c, 0x15, 0xb0, 0xf0, 0x0a, 0x08]);
    }
}