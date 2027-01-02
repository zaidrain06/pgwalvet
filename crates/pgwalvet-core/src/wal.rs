//! Binary parser for PostgreSQL WAL (`pg_wal`) 8KB pages and `XLogRecord` streams
//! (PostgreSQL 13-18 magic numbers, page continuation assembly, and CRC-32C validation).

use crate::crc32c::xlog_record_crc32c;
use crate::{Diagnostic, Severity, XLOG_BLCKSZ};
use serde::{Deserialize, Serialize};

const XLP_LONG_HEADER: u16 = 0x0002;
const XLP_FIRST_IS_CONTRECORD: u16 = 0x0001;
const SHORT_PAGE_HDR_LEN: usize = 24;
const LONG_PAGE_HDR_LEN: usize = 40;
const XLOG_RECORD_HDR_LEN: usize = 24;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalRecordSummary {
    pub lsn: String,
    pub lsn_offset: usize,
    pub tot_len: u32,
    pub xid: u32,
    pub prev_lsn: String,
    pub info: u8,
    pub rmgr_id: u8,
    pub rmgr_name: String,
    pub stored_crc32c: String,
    pub computed_crc32c: String,
    pub crc_valid: bool,
    pub spans_pages: bool,
    pub has_fpi_hint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalSegmentReport {
    pub magic: String,
    pub pg_version_hint: String,
    pub timeline_id: u32,
    pub segment_start_lsn: String,
    pub system_identifier: Option<String>,
    pub wal_seg_size_bytes: Option<u32>,
    pub pages_scanned: usize,
    pub records_decoded: usize,
    pub valid_crc_records: usize,
    pub invalid_crc_records: usize,
    pub fpi_records: usize,
    pub records: Vec<WalRecordSummary>,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
fn maxalign8(n: usize) -> usize {
    (n + 7) & !7
}

fn format_lsn(lsn: u64) -> String {
    format!(
        "{:X}/{:08X}",
        (lsn >> 32) as u32,
        (lsn & 0xFFFF_FFFF) as u32
    )
}

pub fn rmgr_name(id: u8) -> &'static str {
    match id {
        0 => "XLOG",
        1 => "Transaction",
        2 => "Storage",
        3 => "CLOG",
        4 => "Database",
        5 => "Tablespace",
        6 => "MultiXact",
        7 => "RelMap",
        8 => "Standby",
        9 => "Heap2",
        10 => "Heap",
        11 => "Btree",
        12 => "Hash",
        13 => "Gin",
        14 => "Gist",
        15 => "Sequence",
        16 => "SPGist",
        17 => "BRIN",
        18 => "CommitTs",
        19 => "ReplicationOrigin",
        20 => "Generic",
        21 => "LogicalMessage",
        _ => "CustomRmgr",
    }
}

pub fn magic_version_hint(magic: u16) -> Option<&'static str> {
    match magic {
        0xD106 => Some("PostgreSQL 13"),
        0xD10D => Some("PostgreSQL 14"),
        0xD110 => Some("PostgreSQL 15"),
        0xD113 => Some("PostgreSQL 16"),
        0xD116 => Some("PostgreSQL 17"),
        0xD118 | 0xD119 => Some("PostgreSQL 18"),
        _ => None,
    }
}

pub fn looks_like_wal(bytes: &[u8]) -> bool {
    if bytes.len() < LONG_PAGE_HDR_LEN {
        return false;
    }
    let magic = read_u16_le(bytes, 0);
    magic_version_hint(magic).is_some()
}

pub fn inspect_wal_segment(bytes: &[u8]) -> (WalSegmentReport, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let magic = read_u16_le(bytes, 0);
    let version_hint = magic_version_hint(magic).unwrap_or("Unknown WAL Magic");
    let first_info = read_u16_le(bytes, 2);
    let timeline_id = read_u32_le(bytes, 4);
    let seg_start_lsn = read_u64_le(bytes, 8);

    let (sys_id, seg_size) =
        if (first_info & XLP_LONG_HEADER) != 0 && bytes.len() >= LONG_PAGE_HDR_LEN {
            (
                Some(format!("0x{:016x}", read_u64_le(bytes, 24))),
                Some(read_u32_le(bytes, 32)),
            )
        } else {
            (None, None)
        };

    let page_count = bytes.len() / XLOG_BLCKSZ;
    let mut records = Vec::new();
    let mut valid_crc_records = 0usize;
    let mut invalid_crc_records = 0usize;
    let mut fpi_records = 0usize;

    let mut assembling: Option<(u64, usize, usize, Vec<u8>)> = None;
    let mut prev_record_lsn: Option<u64> = None;

    for page_idx in 0..page_count {
        let page_off = page_idx * XLOG_BLCKSZ;
        let page = &bytes[page_off..page_off + XLOG_BLCKSZ];
        let p_magic = read_u16_le(page, 0);
        if p_magic == 0 {
            break;
        }
        if p_magic != magic {
            diags.push(Diagnostic {
                rule_id: "WV101".to_string(),
                severity: Severity::High,
                message: format!(
                    "WAL page {}: Unexpected magic 0x{:04X} (expected 0x{:04X}); stopping stream scan at end of valid timeline",
                    page_idx, p_magic, magic
                ),
                offset: page_off,
                block_number: page_idx as u32,
            });
            break;
        }

        let p_info = read_u16_le(page, 2);
        let p_lsn = read_u64_le(page, 8);
        let expected_page_lsn = seg_start_lsn.saturating_add((page_idx * XLOG_BLCKSZ) as u64);
        if page_idx > 0 && p_lsn != expected_page_lsn {
            diags.push(Diagnostic {
                rule_id: "WV105".to_string(),
                severity: Severity::High,
                message: format!(
                    "WAL page {}: Page header xl_pageaddr {} does not match expected segment offset LSN {} (recycled/stale WAL page)",
                    page_idx,
                    format_lsn(p_lsn),
                    format_lsn(expected_page_lsn)
                ),
                offset: page_off + 8,
                block_number: page_idx as u32,
            });
            break;
        }
        let p_rem_len = read_u32_le(page, 16) as usize;
        let hdr_len = if (p_info & XLP_LONG_HEADER) != 0 {
            LONG_PAGE_HDR_LEN
        } else {
            SHORT_PAGE_HDR_LEN
        };

        let mut cursor = hdr_len;

        if (p_info & XLP_FIRST_IS_CONTRECORD) != 0 {
            if let Some((rec_lsn, rec_off, tot_len, mut buf)) = assembling.take() {
                let needed = tot_len.saturating_sub(buf.len());
                let avail = (XLOG_BLCKSZ - cursor).min(p_rem_len).min(needed);
                buf.extend_from_slice(&page[cursor..cursor + avail]);
                cursor = maxalign8(cursor + avail);
                if buf.len() == tot_len {
                    finalize_wal_record(
                        &buf,
                        rec_lsn,
                        rec_off,
                        page_idx as u32,
                        true,
                        &mut prev_record_lsn,
                        &mut valid_crc_records,
                        &mut invalid_crc_records,
                        &mut fpi_records,
                        &mut records,
                        &mut diags,
                    );
                } else {
                    assembling = Some((rec_lsn, rec_off, tot_len, buf));
                    continue;
                }
            } else {
                let skip = p_rem_len.min(XLOG_BLCKSZ - cursor);
                cursor = maxalign8(cursor + skip);
            }
        } else if assembling.is_some() {
            assembling = None;
        }

        while cursor + XLOG_RECORD_HDR_LEN <= XLOG_BLCKSZ {
            let tot_len = read_u32_le(page, cursor) as usize;
            if tot_len == 0 {
                break;
            }
            if !(XLOG_RECORD_HDR_LEN..=64 * 1024 * 1024).contains(&tot_len) {
                diags.push(Diagnostic {
                    rule_id: "WV102".to_string(),
                    severity: Severity::Critical,
                    message: format!(
                        "WAL page {} offset {}: Invalid xl_tot_len={} (< 24 bytes)",
                        page_idx, cursor, tot_len
                    ),
                    offset: page_off + cursor,
                    block_number: page_idx as u32,
                });
                break;
            }

            let rec_lsn = p_lsn + (cursor as u64);
            let avail = XLOG_BLCKSZ - cursor;
            if tot_len <= avail {
                let rec_bytes = &page[cursor..cursor + tot_len];
                finalize_wal_record(
                    rec_bytes,
                    rec_lsn,
                    page_off + cursor,
                    page_idx as u32,
                    false,
                    &mut prev_record_lsn,
                    &mut valid_crc_records,
                    &mut invalid_crc_records,
                    &mut fpi_records,
                    &mut records,
                    &mut diags,
                );
                cursor = maxalign8(cursor + tot_len);
            } else {
                let mut buf = Vec::with_capacity(tot_len);
                buf.extend_from_slice(&page[cursor..XLOG_BLCKSZ]);
                assembling = Some((rec_lsn, page_off + cursor, tot_len, buf));
                break;
            }
        }
    }

    (
        WalSegmentReport {
            magic: format!("0x{:04X}", magic),
            pg_version_hint: version_hint.to_string(),
            timeline_id,
            segment_start_lsn: format_lsn(seg_start_lsn),
            system_identifier: sys_id,
            wal_seg_size_bytes: seg_size,
            pages_scanned: page_count,
            records_decoded: valid_crc_records + invalid_crc_records,
            valid_crc_records,
            invalid_crc_records,
            fpi_records,
            records,
        },
        diags,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_wal_record(
    rec: &[u8],
    rec_lsn: u64,
    file_off: usize,
    page_no: u32,
    spans_pages: bool,
    prev_record_lsn: &mut Option<u64>,
    valid_crc: &mut usize,
    invalid_crc: &mut usize,
    fpi_count: &mut usize,
    out: &mut Vec<WalRecordSummary>,
    diags: &mut Vec<Diagnostic>,
) {
    let tot_len = read_u32_le(rec, 0);
    let xid = read_u32_le(rec, 4);
    let prev = read_u64_le(rec, 8);
    let info = rec[16];
    let rmgr = rec[17];
    let stored_crc = read_u32_le(rec, 20);
    let computed_crc = xlog_record_crc32c(rec);
    let crc_ok = stored_crc == computed_crc;

    if crc_ok {
        *valid_crc += 1;
    } else {
        *invalid_crc += 1;
        diags.push(Diagnostic {
            rule_id: "WV103".to_string(),
            severity: Severity::Critical,
            message: format!(
                "WAL record at LSN {} (offset {}): Castagnoli CRC-32C mismatch (stored 0x{:08x}, computed 0x{:08x})",
                format_lsn(rec_lsn),
                file_off,
                stored_crc,
                computed_crc
            ),
            offset: file_off + 20,
            block_number: page_no,
        });
    }

    if let Some(expected_prev) = *prev_record_lsn {
        if crc_ok && prev != 0 && prev != expected_prev {
            diags.push(Diagnostic {
                rule_id: "WV104".to_string(),
                severity: Severity::High,
                message: format!(
                    "WAL record at LSN {}: xl_prev chain discontinuity (points to {}, previous decoded record was {})",
                    format_lsn(rec_lsn),
                    format_lsn(prev),
                    format_lsn(expected_prev)
                ),
                offset: file_off + 8,
                block_number: page_no,
            });
        }
    }
    if crc_ok {
        *prev_record_lsn = Some(rec_lsn);
    }

    let has_fpi_hint = rec.len() > 26 && rec[24] <= 32 && (rec[25] & 0x10) != 0;
    if crc_ok && has_fpi_hint {
        *fpi_count += 1;
    }

    if out.len() < 256 {
        out.push(WalRecordSummary {
            lsn: format_lsn(rec_lsn),
            lsn_offset: file_off,
            tot_len,
            xid,
            prev_lsn: format_lsn(prev),
            info,
            rmgr_id: rmgr,
            rmgr_name: rmgr_name(rmgr).to_string(),
            stored_crc32c: format!("0x{:08x}", stored_crc),
            computed_crc32c: format!("0x{:08x}", computed_crc),
            crc_valid: crc_ok,
            spans_pages,
            has_fpi_hint,
        });
    }
}
