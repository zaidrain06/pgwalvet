//! Offline binary parser for PostgreSQL 8KB B-Tree Index Pages (`src/include/access/nbtree.h`:
//! `BTPageOpaqueData`, `BTMetaPageData`, `IndexTupleData`, `LP_DEAD` killed index entries, and fillfactor density).

use crate::checksum::pg_checksum_page;
use crate::{Diagnostic, Severity, BLCKSZ};
use serde::{Deserialize, Serialize};

pub const PAGE_HEADER_SIZE: usize = 24;
pub const BT_OPAQUE_SIZE: usize = 16;
pub const BTREE_MAGIC: u32 = 0x0005_3162; // PostgreSQL BTREE_MAGIC (340322)
pub const P_NONE: u32 = 0xFFFF_FFFF;

pub const BTP_LEAF: u16 = 1 << 0;
pub const BTP_ROOT: u16 = 1 << 1;
pub const BTP_DELETED: u16 = 1 << 2;
pub const BTP_META: u16 = 1 << 3;
pub const BTP_HALF_DEAD: u16 = 1 << 4;
pub const BTP_SPLIT_END: u16 = 1 << 5;
pub const BTP_HAS_GARBAGE: u16 = 1 << 6;
pub const BTP_INCOMPLETE_SPLIT: u16 = 1 << 7;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BTreePageReport {
    pub block_number: u32,
    pub lsn: String,
    pub stored_checksum: u16,
    pub computed_checksum: u16,
    pub checksum_valid: bool,
    pub page_kind: String,
    pub level: u32,
    pub btpo_prev: u32,
    pub btpo_next: u32,
    pub btpo_flags: u16,
    pub flag_names: Vec<String>,
    pub line_pointer_count: usize,
    pub live_keys: usize,
    pub dead_keys: usize,
    pub free_space_bytes: usize,
    pub used_key_bytes: usize,
    pub fill_density_pct: f64,
    pub meta_root_block: Option<u32>,
    pub meta_level: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BTreeIndexSummary {
    pub total_pages: usize,
    pub meta_pages: usize,
    pub root_pages: usize,
    pub internal_pages: usize,
    pub leaf_pages: usize,
    pub deleted_or_half_dead_pages: usize,
    pub incomplete_split_pages: usize,
    pub avg_leaf_density_pct: f64,
    pub pages: Vec<BTreePageReport>,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Returns true when the first non-zero 8KB block carries a PostgreSQL B-Tree special area
/// (`pd_special == 8176` with 16-byte `BTPageOpaqueData` and valid `BTMetaPageData` magic `0x053162` or valid `btpo_flags`).
pub fn looks_like_btree_relation(bytes: &[u8]) -> bool {
    if bytes.len() < BLCKSZ || !bytes.len().is_multiple_of(BLCKSZ) {
        return false;
    }
    for chunk in bytes.chunks_exact(BLCKSZ) {
        if chunk.iter().all(|&b| b == 0) {
            continue;
        }
        let pd_lower = read_u16_le(chunk, 12) as usize;
        let pd_upper = read_u16_le(chunk, 14) as usize;
        let pd_special = read_u16_le(chunk, 16) as usize;
        let pagesize_ver = read_u16_le(chunk, 18);
        if pd_special != BLCKSZ - BT_OPAQUE_SIZE
            || (pagesize_ver & 0xFF00) as usize != BLCKSZ
            || (pagesize_ver & 0x00FF) != 4
            || pd_lower < PAGE_HEADER_SIZE
            || pd_lower > pd_upper
            || pd_upper > pd_special
        {
            return false;
        }
        let btpo_flags = read_u16_le(chunk, pd_special + 12);
        if (btpo_flags & BTP_META) != 0 && chunk.len() >= PAGE_HEADER_SIZE + 16 {
            // MAXALIGN(24) = 24; BTMetaPageData starts at byte 24 with btm_magic == 0x053162
            let magic = read_u32_le(chunk, PAGE_HEADER_SIZE);
            return magic == BTREE_MAGIC;
        }
        return btpo_flags <= 0x03FF
            && (btpo_flags & (BTP_LEAF | BTP_ROOT | BTP_DELETED | BTP_HALF_DEAD)) != 0;
    }
    false
}

pub fn inspect_btree_relation(
    bytes: &[u8],
    start_block_no: u32,
) -> (BTreeIndexSummary, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let mut pages = Vec::with_capacity(bytes.len() / BLCKSZ);

    let mut meta_pages = 0usize;
    let mut root_pages = 0usize;
    let mut internal_pages = 0usize;
    let mut leaf_pages = 0usize;
    let mut deleted_pages = 0usize;
    let mut incomplete_splits = 0usize;
    let mut leaf_density_sum = 0.0f64;

    for (idx, page) in bytes.chunks_exact(BLCKSZ).enumerate() {
        let blkno = start_block_no.saturating_add(idx as u32);
        let base_off = idx * BLCKSZ;
        if page.iter().all(|&b| b == 0) {
            continue;
        }

        let lsn_hi = read_u32_le(page, 0);
        let lsn_lo = read_u32_le(page, 4);
        let lsn = format!("{:X}/{:08X}", lsn_hi, lsn_lo);

        let stored_checksum = read_u16_le(page, 8);
        let computed_checksum = pg_checksum_page(page, blkno);
        let checksum_valid = stored_checksum == 0 || stored_checksum == computed_checksum;
        if !checksum_valid {
            diags.push(Diagnostic {
                rule_id: "WV002".to_string(),
                severity: Severity::Critical,
                message: format!(
                    "B-Tree Block {}: FNV-1a checksum mismatch (stored 0x{:04x}, computed 0x{:04x})",
                    blkno, stored_checksum, computed_checksum
                ),
                offset: base_off + 8,
                block_number: blkno,
            });
        }

        let pd_lower = read_u16_le(page, 12) as usize;
        let pd_upper = read_u16_le(page, 14) as usize;
        let pd_special = read_u16_le(page, 16) as usize;
        if pd_special != BLCKSZ - BT_OPAQUE_SIZE
            || pd_lower < PAGE_HEADER_SIZE
            || pd_lower > pd_upper
            || pd_upper > pd_special
        {
            diags.push(Diagnostic {
                rule_id: "WV003".to_string(),
                severity: Severity::Critical,
                message: format!(
                    "B-Tree Block {}: Corrupt page geometry (lower={}, upper={}, special={})",
                    blkno, pd_lower, pd_upper, pd_special
                ),
                offset: base_off + 12,
                block_number: blkno,
            });
            continue;
        }

        let btpo_prev = read_u32_le(page, pd_special);
        let btpo_next = read_u32_le(page, pd_special + 4);
        let level = read_u32_le(page, pd_special + 8);
        let btpo_flags = read_u16_le(page, pd_special + 12);

        let mut flag_names = Vec::new();
        if (btpo_flags & BTP_META) != 0 {
            flag_names.push("BTP_META".to_string());
        }
        if (btpo_flags & BTP_ROOT) != 0 {
            flag_names.push("BTP_ROOT".to_string());
        }
        if (btpo_flags & BTP_LEAF) != 0 {
            flag_names.push("BTP_LEAF".to_string());
        }
        if (btpo_flags & BTP_DELETED) != 0 {
            flag_names.push("BTP_DELETED".to_string());
        }
        if (btpo_flags & BTP_HALF_DEAD) != 0 {
            flag_names.push("BTP_HALF_DEAD".to_string());
        }
        if (btpo_flags & BTP_SPLIT_END) != 0 {
            flag_names.push("BTP_SPLIT_END".to_string());
        }
        if (btpo_flags & BTP_HAS_GARBAGE) != 0 {
            flag_names.push("BTP_HAS_GARBAGE".to_string());
        }
        if (btpo_flags & BTP_INCOMPLETE_SPLIT) != 0 {
            flag_names.push("BTP_INCOMPLETE_SPLIT".to_string());
            incomplete_splits += 1;
        }

        let is_meta = (btpo_flags & BTP_META) != 0;
        let is_deleted = (btpo_flags & (BTP_DELETED | BTP_HALF_DEAD)) != 0;
        let is_leaf = (btpo_flags & BTP_LEAF) != 0;
        let is_root = (btpo_flags & BTP_ROOT) != 0;

        let page_kind = if is_meta {
            meta_pages += 1;
            "meta"
        } else if is_deleted {
            deleted_pages += 1;
            "deleted"
        } else if is_root && is_leaf {
            root_pages += 1;
            leaf_pages += 1;
            "root_leaf"
        } else if is_root {
            root_pages += 1;
            internal_pages += 1;
            "root_internal"
        } else if is_leaf {
            leaf_pages += 1;
            "leaf"
        } else {
            internal_pages += 1;
            "internal"
        };

        let (meta_root_block, meta_level) = if is_meta && pd_upper >= PAGE_HEADER_SIZE + 16 {
            (
                Some(read_u32_le(page, PAGE_HEADER_SIZE + 8)),
                Some(read_u32_le(page, PAGE_HEADER_SIZE + 12)),
            )
        } else {
            (None, None)
        };

        let lp_count = if is_meta {
            0
        } else {
            (pd_lower - PAGE_HEADER_SIZE) / 4
        };
        let mut live_keys = 0usize;
        let mut dead_keys = 0usize;
        let mut used_key_bytes = 0usize;

        for lp_i in 0..lp_count {
            let raw_item = read_u32_le(page, PAGE_HEADER_SIZE + lp_i * 4);
            let lp_flags = ((raw_item >> 15) & 0x03) as u8;
            let lp_len = ((raw_item >> 17) & 0x7FFF) as usize;
            match lp_flags {
                1 => {
                    live_keys += 1;
                    used_key_bytes += lp_len + 4;
                }
                3 => {
                    dead_keys += 1;
                }
                _ => {}
            }
        }

        let free_space_bytes = pd_upper.saturating_sub(pd_lower);
        let usable_space = (pd_special - PAGE_HEADER_SIZE) as f64;
        let fill_density_pct = if is_meta || usable_space <= 0.0 {
            100.0
        } else {
            (((used_key_bytes as f64) / usable_space) * 100.0).clamp(0.0, 100.0)
        };

        if is_leaf && !is_deleted {
            leaf_density_sum += fill_density_pct;
        }

        if (btpo_flags & BTP_INCOMPLETE_SPLIT) != 0 {
            diags.push(Diagnostic {
                rule_id: "WV008".to_string(),
                severity: Severity::High,
                message: format!(
                    "B-Tree Block {}: Page has BTP_INCOMPLETE_SPLIT set (interrupted crash/split leaving unlinked sibling {})",
                    blkno, btpo_next
                ),
                offset: base_off + pd_special + 12,
                block_number: blkno,
            });
        } else if is_deleted
            || (is_leaf && !is_root && fill_density_pct < 30.0 && (live_keys + dead_keys) > 0)
        {
            diags.push(Diagnostic {
                rule_id: "WV008".to_string(),
                severity: Severity::Medium,
                message: if is_deleted {
                    format!(
                        "B-Tree Block {}: Reclaimable BTP_DELETED / BTP_HALF_DEAD index page sitting in relation file",
                        blkno
                    )
                } else {
                    format!(
                        "B-Tree Block {}: Sparse leaf page density {:.1}% ({} live keys, {} LP_DEAD keys, {} B free) - candidate for REINDEX CONCURRENTLY",
                        blkno, fill_density_pct, live_keys, dead_keys, free_space_bytes
                    )
                },
                offset: base_off + pd_special,
                block_number: blkno,
            });
        }

        pages.push(BTreePageReport {
            block_number: blkno,
            lsn,
            stored_checksum,
            computed_checksum,
            checksum_valid,
            page_kind: page_kind.to_string(),
            level,
            btpo_prev,
            btpo_next,
            btpo_flags,
            flag_names,
            line_pointer_count: lp_count,
            live_keys,
            dead_keys,
            free_space_bytes,
            used_key_bytes,
            fill_density_pct: (fill_density_pct * 100.0).round() / 100.0,
            meta_root_block,
            meta_level,
        });
    }

    let avg_leaf_density_pct = if leaf_pages > 0 {
        ((leaf_density_sum / (leaf_pages as f64)) * 100.0).round() / 100.0
    } else {
        100.0
    };

    (
        BTreeIndexSummary {
            total_pages: pages.len(),
            meta_pages,
            root_pages,
            internal_pages,
            leaf_pages,
            deleted_or_half_dead_pages: deleted_pages,
            incomplete_split_pages: incomplete_splits,
            avg_leaf_density_pct,
            pages,
        },
        diags,
    )
}
