//! Pure-Rust Castagnoli CRC-32C (`0x82F63B78` reflected polynomial) used by PostgreSQL 9.5+
//! `XLogRecord.xl_crc` (computed over bytes 24..xl_tot_len followed by header bytes 0..20).

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_table();

#[inline]
pub fn crc32c_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    crc
}

pub fn xlog_record_crc32c(record: &[u8]) -> u32 {
    if record.len() < 24 {
        return 0;
    }
    let mut crc = 0xFFFF_FFFFu32;
    if record.len() > 24 {
        crc = crc32c_update(crc, &record[24..]);
    }
    crc = crc32c_update(crc, &record[0..20]);
    !crc
}
