//! Exact implementation of PostgreSQL's SIMD-friendly FNV-1a 8KB data page checksum
//! (`src/include/storage/checksum_impl.h`: `pg_checksum_block` & `pg_checksum_page`).

use crate::BLCKSZ;

const FNV_PRIME: u32 = 16_777_619;
const N_SUMS: usize = 32;
const PD_CHECKSUM_OFFSET: usize = 8;

const DATA_BASE_OFFSETS: [u32; N_SUMS] = [
    0x5B1F_36E9,
    0xB852_5960,
    0x02AB_50AA,
    0x1DE6_6D2A,
    0x79FF_467A,
    0x9BB9_F8A3,
    0x217E_7CD2,
    0x83E1_3D2C,
    0xF8D4_474F,
    0xE39E_B970,
    0x42C6_AE16,
    0x9932_16FA,
    0x7B09_3B5D,
    0x98DA_FF3C,
    0xF718_902A,
    0x0B1C_9CDB,
    0xE58F_764B,
    0x1876_36BC,
    0x5D7B_3BB1,
    0xE73D_E7DE,
    0x92BE_C979,
    0xCCA6_C0B2,
    0x304A_0979,
    0x85AA_43D4,
    0x7831_25BB,
    0x6CA8_EAA2,
    0xE407_EAC6,
    0x4B5C_FC3E,
    0x9FBF_8C76,
    0x15CA_20BE,
    0xF2CA_9FD3,
    0x959B_D756,
];

#[inline]
fn fnv_step(checksum: u32, value: u32) -> u32 {
    let tmp = checksum ^ value;
    tmp.wrapping_mul(FNV_PRIME) ^ (tmp >> 17)
}

/// Exact port of PostgreSQL `pg_checksum_page` (`src/include/storage/checksum_impl.h`).
pub fn pg_checksum_page(page: &[u8], blkno: u32) -> u16 {
    debug_assert_eq!(page.len(), BLCKSZ);
    let mut buf = [0u8; BLCKSZ];
    buf.copy_from_slice(&page[..BLCKSZ]);
    buf[PD_CHECKSUM_OFFSET] = 0;
    buf[PD_CHECKSUM_OFFSET + 1] = 0;

    let mut sums = DATA_BASE_OFFSETS;

    for round in 0..(BLCKSZ / (4 * N_SUMS)) {
        let base = round * 4 * N_SUMS;
        for (j, sum_slot) in sums.iter_mut().enumerate() {
            let off = base + j * 4;
            let word = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            *sum_slot = fnv_step(*sum_slot, word);
        }
    }

    for _ in 0..2 {
        for sum_slot in &mut sums {
            *sum_slot = fnv_step(*sum_slot, 0);
        }
    }

    let mut checksum: u32 = 0;
    for &s in &sums {
        checksum ^= s;
    }
    checksum ^= blkno;

    ((checksum % 65535) + 1) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_changes_with_block_number_and_payload() {
        let mut page = [0u8; BLCKSZ];
        page[0] = 1;
        let c0 = pg_checksum_page(&page, 0);
        let c1 = pg_checksum_page(&page, 1);
        assert_ne!(c0, c1);
        assert_ne!(c0, 0);
    }
}
