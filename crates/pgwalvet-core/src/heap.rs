//! Binary parser for PostgreSQL 8KB Heap Pages (`PageHeaderData`, `ItemIdData`, `HeapTupleHeaderData`).

use crate::checksum::pg_checksum_page;
use crate::{Diagnostic, Severity, BLCKSZ};
use serde::{Deserialize, Serialize};

pub const PAGE_HEADER_SIZE: usize = 24;

pub const HEAP_HASNULL: u16 = 0x0001;
pub const HEAP_HASVARWIDTH: u16 = 0x0002;
pub const HEAP_HASEXTERNAL: u16 = 0x0004;
pub const HEAP_XMAX_KEYSHR_LOCK: u16 = 0x0010;
pub const HEAP_XMAX_LOCK_ONLY: u16 = 0x0080;
pub const HEAP_XMIN_COMMITTED: u16 = 0x0100;
pub const HEAP_XMIN_INVALID: u16 = 0x0200;
pub const HEAP_XMAX_COMMITTED: u16 = 0x0400;
pub const HEAP_XMAX_INVALID: u16 = 0x0800;
pub const HEAP_UPDATED: u16 = 0x2000;

pub const HEAP_XMIN_FROZEN: u16 = 0x0300;
pub const FIRST_NORMAL_XID: u32 = 3;
pub const XID_WRAPAROUND_WARN_SPAN: u32 = 200_000_000;

pub const HEAP_NATTS_MASK: u16 = 0x07FF;
pub const HEAP_KEYS_UPDATED: u16 = 0x2000;
pub const HEAP_HOT_UPDATED: u16 = 0x4000;
pub const HEAP_ONLY_TUPLE: u16 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinePointerState {
    Unused,
    Normal,
    Redirect,
    Dead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TupleMvccStatus {
    Live,
    Dead,
    InFlightOrUnhinted,
    LockedOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TupleReport {
    pub item_number: u16,
    pub lp_state: LinePointerState,
    pub lp_off: u16,
    pub lp_len: u16,
    pub redirect_to: Option<u16>,
    pub xmin: Option<u32>,
    pub xmax: Option<u32>,
    pub cid_or_xvac: Option<u32>,
    pub ctid_block: Option<u32>,
    pub ctid_offset: Option<u16>,
    pub natts: Option<u16>,
    pub t_hoff: Option<u8>,
    pub infomask: Option<u16>,
    pub infomask2: Option<u16>,
    pub flags: Vec<String>,
    pub mvcc_status: Option<TupleMvccStatus>,
    pub hex_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySpan {
    pub kind: String,
    pub start: usize,
    pub end: usize,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeapPageReport {
    pub block_number: u32,
    pub is_all_zero: bool,
    pub lsn: String,
    pub lsn_raw: u64,
    pub stored_checksum: u16,
    pub computed_checksum: u16,
    pub checksum_enabled: bool,
    pub checksum_valid: bool,
    pub pd_flags: u16,
    pub pd_lower: u16,
    pub pd_upper: u16,
    pub pd_special: u16,
    pub page_size: u16,
    pub layout_version: u8,
    pub prune_xid: u32,
    pub line_pointer_count: usize,
    pub live_tuples: usize,
    pub dead_tuples: usize,
    pub redirect_items: usize,
    pub unused_items: usize,
    pub hot_updated_tuples: usize,
    pub heap_only_tuples: usize,
    pub free_space_bytes: usize,
    pub dead_tuple_bytes: usize,
    pub bloat_ratio_pct: f64,
    pub oldest_unfrozen_xmin: Option<u32>,
    pub newest_xid: Option<u32>,
    pub xid_age_span: u32,
    pub tuples: Vec<TupleReport>,
    pub memory_map: Vec<MemorySpan>,
}

fn read_u16_le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn hex_slice(bytes: &[u8], max_len: usize) -> String {
    let take = bytes.len().min(max_len);
    let mut out = String::with_capacity(take * 3);
    for (i, b) in bytes[..take].iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

pub fn inspect_heap_page(page: &[u8], blkno: u32) -> (HeapPageReport, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let is_all_zero = page.iter().all(|&b| b == 0);
    if is_all_zero {
        return (
            HeapPageReport {
                block_number: blkno,
                is_all_zero: true,
                lsn: "0/00000000".to_string(),
                lsn_raw: 0,
                stored_checksum: 0,
                computed_checksum: 0,
                checksum_enabled: false,
                checksum_valid: true,
                pd_flags: 0,
                pd_lower: 0,
                pd_upper: BLCKSZ as u16,
                pd_special: BLCKSZ as u16,
                page_size: BLCKSZ as u16,
                layout_version: 0,
                prune_xid: 0,
                line_pointer_count: 0,
                live_tuples: 0,
                dead_tuples: 0,
                redirect_items: 0,
                unused_items: 0,
                hot_updated_tuples: 0,
                heap_only_tuples: 0,
                free_space_bytes: BLCKSZ,
                dead_tuple_bytes: 0,
                bloat_ratio_pct: 0.0,
                oldest_unfrozen_xmin: None,
                newest_xid: None,
                xid_age_span: 0,
                tuples: Vec::new(),
                memory_map: vec![MemorySpan {
                    kind: "uninitialized".to_string(),
                    start: 0,
                    end: BLCKSZ,
                    label: "New / Zero-Initialized Page".to_string(),
                }],
            },
            diags,
        );
    }

    let lsn_hi = read_u32_le(page, 0);
    let lsn_lo = read_u32_le(page, 4);
    let lsn_raw = ((lsn_hi as u64) << 32) | (lsn_lo as u64);
    let lsn = format!("{:X}/{:08X}", lsn_hi, lsn_lo);

    let stored_checksum = read_u16_le(page, 8);
    let computed_checksum = pg_checksum_page(page, blkno);
    let checksum_enabled = stored_checksum != 0;
    let checksum_valid = !checksum_enabled || stored_checksum == computed_checksum;

    if !checksum_valid {
        diags.push(Diagnostic {
            rule_id: "WV002".to_string(),
            severity: Severity::Critical,
            message: format!(
                "Block {}: Data page FNV-1a checksum mismatch (stored 0x{:04x}, computed 0x{:04x}) - possible torn page or storage corruption",
                blkno, stored_checksum, computed_checksum
            ),
            offset: 8,
            block_number: blkno,
        });
    }

    let pd_flags = read_u16_le(page, 10);
    let pd_lower = read_u16_le(page, 12);
    let pd_upper = read_u16_le(page, 14);
    let pd_special = read_u16_le(page, 16);
    let pagesize_version = read_u16_le(page, 18);
    let page_size = pagesize_version & 0xFF00;
    let layout_version = (pagesize_version & 0x00FF) as u8;
    let prune_xid = read_u32_le(page, 20);

    let header_bounds_ok = (pd_lower as usize) >= PAGE_HEADER_SIZE
        && pd_lower <= pd_upper
        && pd_upper <= pd_special
        && (pd_special as usize) <= BLCKSZ
        && page_size as usize == BLCKSZ
        && layout_version == 4;

    if !header_bounds_ok {
        diags.push(Diagnostic {
            rule_id: "WV003".to_string(),
            severity: Severity::Critical,
            message: format!(
                "Block {}: Corrupt PageHeaderData geometry (lower={}, upper={}, special={}, pagesize={}, version={})",
                blkno, pd_lower, pd_upper, pd_special, page_size, layout_version
            ),
            offset: 12,
            block_number: blkno,
        });
    }

    let mut tuples = Vec::new();
    let mut memory_map = vec![MemorySpan {
        kind: "header".to_string(),
        start: 0,
        end: PAGE_HEADER_SIZE,
        label: format!("PageHeaderData (LSN {})", lsn),
    }];

    let lp_count = if (pd_lower as usize) >= PAGE_HEADER_SIZE && (pd_lower as usize) <= BLCKSZ {
        ((pd_lower as usize) - PAGE_HEADER_SIZE) / 4
    } else {
        0
    };

    if lp_count > 0 {
        memory_map.push(MemorySpan {
            kind: "line_pointers".to_string(),
            start: PAGE_HEADER_SIZE,
            end: PAGE_HEADER_SIZE + lp_count * 4,
            label: format!("ItemIdData[{}]", lp_count),
        });
    }

    if pd_upper > pd_lower && (pd_upper as usize) <= BLCKSZ {
        memory_map.push(MemorySpan {
            kind: "free_space".to_string(),
            start: pd_lower as usize,
            end: pd_upper as usize,
            label: format!("Free Space Hole ({} B)", pd_upper - pd_lower),
        });
    }

    let mut live_tuples = 0usize;
    let mut dead_tuples = 0usize;
    let mut redirect_items = 0usize;
    let mut unused_items = 0usize;
    let mut hot_updated_tuples = 0usize;
    let mut heap_only_tuples = 0usize;
    let mut dead_tuple_bytes = 0usize;

    let mut raw_lp_states = Vec::with_capacity(lp_count);
    for idx in 0..lp_count {
        let lp_pos = PAGE_HEADER_SIZE + idx * 4;
        let raw_item = read_u32_le(page, lp_pos);
        let lp_flags = ((raw_item >> 15) & 0x03) as u8;
        let st = match lp_flags {
            0 => LinePointerState::Unused,
            1 => LinePointerState::Normal,
            2 => LinePointerState::Redirect,
            _ => LinePointerState::Dead,
        };
        raw_lp_states.push(st);
    }

    let mut oldest_unfrozen_xmin: Option<u32> = None;
    let mut newest_xid: Option<u32> = None;
    if prune_xid >= FIRST_NORMAL_XID {
        newest_xid = Some(prune_xid);
    }

    for idx in 0..lp_count {
        let lp_pos = PAGE_HEADER_SIZE + idx * 4;
        let raw_item = read_u32_le(page, lp_pos);
        let lp_off = (raw_item & 0x7FFF) as u16;
        let lp_flags = ((raw_item >> 15) & 0x03) as u8;
        let lp_len = ((raw_item >> 17) & 0x7FFF) as u16;
        let item_number = (idx + 1) as u16;

        let lp_state = match lp_flags {
            0 => LinePointerState::Unused,
            1 => LinePointerState::Normal,
            2 => LinePointerState::Redirect,
            _ => LinePointerState::Dead,
        };

        match lp_state {
            LinePointerState::Unused => {
                unused_items += 1;
                tuples.push(TupleReport {
                    item_number,
                    lp_state,
                    lp_off,
                    lp_len,
                    redirect_to: None,
                    xmin: None,
                    xmax: None,
                    cid_or_xvac: None,
                    ctid_block: None,
                    ctid_offset: None,
                    natts: None,
                    t_hoff: None,
                    infomask: None,
                    infomask2: None,
                    flags: vec!["LP_UNUSED".to_string()],
                    mvcc_status: None,
                    hex_preview: String::new(),
                });
            }
            LinePointerState::Redirect => {
                redirect_items += 1;
                let target_idx = lp_off as usize;
                let valid_redirect = target_idx >= 1
                    && target_idx <= lp_count
                    && matches!(
                        raw_lp_states[target_idx - 1],
                        LinePointerState::Normal | LinePointerState::Dead
                    );
                if !valid_redirect {
                    diags.push(Diagnostic {
                        rule_id: "WV006".to_string(),
                        severity: Severity::High,
                        message: format!(
                            "Block {} item #{}: Broken LP_REDIRECT chain (points to item #{}, line_pointer_count={})",
                            blkno, item_number, lp_off, lp_count
                        ),
                        offset: lp_pos,
                        block_number: blkno,
                    });
                }
                tuples.push(TupleReport {
                    item_number,
                    lp_state,
                    lp_off,
                    lp_len,
                    redirect_to: Some(lp_off),
                    xmin: None,
                    xmax: None,
                    cid_or_xvac: None,
                    ctid_block: None,
                    ctid_offset: None,
                    natts: None,
                    t_hoff: None,
                    infomask: None,
                    infomask2: None,
                    flags: vec![format!("LP_REDIRECT -> item #{}", lp_off)],
                    mvcc_status: None,
                    hex_preview: String::new(),
                });
            }
            LinePointerState::Dead => {
                dead_tuples += 1;
                tuples.push(TupleReport {
                    item_number,
                    lp_state,
                    lp_off,
                    lp_len,
                    redirect_to: None,
                    xmin: None,
                    xmax: None,
                    cid_or_xvac: None,
                    ctid_block: None,
                    ctid_offset: None,
                    natts: None,
                    t_hoff: None,
                    infomask: None,
                    infomask2: None,
                    flags: vec!["LP_DEAD (pruned stub)".to_string()],
                    mvcc_status: Some(TupleMvccStatus::Dead),
                    hex_preview: String::new(),
                });
            }
            LinePointerState::Normal => {
                let start = lp_off as usize;
                let end = start.saturating_add(lp_len as usize);
                if (lp_len as usize) < 23
                    || start < (pd_upper as usize)
                    || end > (pd_special as usize)
                    || end > BLCKSZ
                {
                    diags.push(Diagnostic {
                        rule_id: "WV004".to_string(),
                        severity: Severity::Critical,
                        message: format!(
                            "Block {} item #{}: Out-of-bounds tuple pointer (off={}, len={}, upper={}, special={})",
                            blkno, item_number, lp_off, lp_len, pd_upper, pd_special
                        ),
                        offset: lp_pos,
                        block_number: blkno,
                    });
                    continue;
                }

                let tup = &page[start..end];
                let xmin = read_u32_le(tup, 0);
                let xmax = read_u32_le(tup, 4);
                let cid = read_u32_le(tup, 8);
                let bi_hi = read_u16_le(tup, 12);
                let bi_lo = read_u16_le(tup, 14);
                let ctid_block = ((bi_hi as u32) << 16) | (bi_lo as u32);
                let ctid_offset = read_u16_le(tup, 16);
                let infomask2 = read_u16_le(tup, 18);
                let infomask = read_u16_le(tup, 20);
                let t_hoff = tup[22];
                let natts = infomask2 & HEAP_NATTS_MASK;

                let mut flags = Vec::new();
                if (infomask & HEAP_HASNULL) != 0 {
                    flags.push("HEAP_HASNULL".to_string());
                }
                if (infomask & HEAP_HASVARWIDTH) != 0 {
                    flags.push("HEAP_HASVARWIDTH".to_string());
                }
                if (infomask & HEAP_HASEXTERNAL) != 0 {
                    flags.push("HEAP_HASEXTERNAL".to_string());
                }
                let is_frozen = (infomask & HEAP_XMIN_FROZEN) == HEAP_XMIN_FROZEN;
                if is_frozen {
                    flags.push("XMIN_FROZEN".to_string());
                } else {
                    if (infomask & HEAP_XMIN_COMMITTED) != 0 {
                        flags.push("XMIN_COMMITTED".to_string());
                    }
                    if (infomask & HEAP_XMIN_INVALID) != 0 {
                        flags.push("XMIN_INVALID".to_string());
                    }
                }
                if (infomask & HEAP_XMAX_COMMITTED) != 0 {
                    flags.push("XMAX_COMMITTED".to_string());
                }
                if (infomask & HEAP_XMAX_INVALID) != 0 {
                    flags.push("XMAX_INVALID".to_string());
                }
                if (infomask & HEAP_XMAX_LOCK_ONLY) != 0 {
                    flags.push("XMAX_LOCK_ONLY".to_string());
                }
                if (infomask & HEAP_XMAX_KEYSHR_LOCK) != 0 {
                    flags.push("XMAX_KEYSHR_LOCK".to_string());
                }
                if (infomask & HEAP_UPDATED) != 0 {
                    flags.push("HEAP_UPDATED".to_string());
                }
                if (infomask2 & HEAP_HOT_UPDATED) != 0 {
                    flags.push("HEAP_HOT_UPDATED".to_string());
                    hot_updated_tuples += 1;
                }
                if (infomask2 & HEAP_ONLY_TUPLE) != 0 {
                    flags.push("HEAP_ONLY_TUPLE".to_string());
                    heap_only_tuples += 1;
                }
                if (infomask2 & HEAP_KEYS_UPDATED) != 0 {
                    flags.push("HEAP_KEYS_UPDATED".to_string());
                }

                let lock_only = (infomask & HEAP_XMAX_LOCK_ONLY) != 0;
                let xmax_empty = xmax == 0 || (infomask & HEAP_XMAX_INVALID) != 0;
                let xmax_committed_delete = !lock_only
                    && xmax != 0
                    && ((infomask & HEAP_XMAX_COMMITTED) != 0
                        || ctid_offset != item_number
                        || (infomask2 & HEAP_HOT_UPDATED) != 0);

                let xmin_aborted = !is_frozen && (infomask & HEAP_XMIN_INVALID) != 0;
                if (infomask2 & HEAP_HOT_UPDATED) != 0 && ctid_block == blkno {
                    let hot_next = ctid_offset as usize;
                    if hot_next == 0
                        || hot_next > lp_count
                        || matches!(raw_lp_states[hot_next - 1], LinePointerState::Unused)
                    {
                        diags.push(Diagnostic {
                            rule_id: "WV006".to_string(),
                            severity: Severity::High,
                            message: format!(
                                "Block {} item #{}: Broken HEAP_HOT_UPDATED ctid link ({},{}) targets invalid/unused line pointer (max={})",
                                blkno, item_number, ctid_block, ctid_offset, lp_count
                            ),
                            offset: start + 12,
                            block_number: blkno,
                        });
                    }
                }

                if xmin >= FIRST_NORMAL_XID {
                    newest_xid = Some(newest_xid.map_or(xmin, |cur| cur.max(xmin)));
                }
                if xmax >= FIRST_NORMAL_XID {
                    newest_xid = Some(newest_xid.map_or(xmax, |cur| cur.max(xmax)));
                }

                let mvcc_status = if xmin_aborted || xmax_committed_delete {
                    dead_tuples += 1;
                    dead_tuple_bytes += lp_len as usize;
                    TupleMvccStatus::Dead
                } else if lock_only {
                    live_tuples += 1;
                    TupleMvccStatus::LockedOnly
                } else if xmax_empty {
                    live_tuples += 1;
                    TupleMvccStatus::Live
                } else {
                    live_tuples += 1;
                    TupleMvccStatus::InFlightOrUnhinted
                };

                if !matches!(mvcc_status, TupleMvccStatus::Dead)
                    && !is_frozen
                    && xmin >= FIRST_NORMAL_XID
                {
                    oldest_unfrozen_xmin =
                        Some(oldest_unfrozen_xmin.map_or(xmin, |cur| cur.min(xmin)));
                }

                let span_kind = match mvcc_status {
                    TupleMvccStatus::Dead => "dead_tuple",
                    TupleMvccStatus::LockedOnly => "locked_tuple",
                    _ if (infomask2 & HEAP_ONLY_TUPLE) != 0 => "hot_tuple",
                    _ => "live_tuple",
                };

                memory_map.push(MemorySpan {
                    kind: span_kind.to_string(),
                    start,
                    end,
                    label: format!(
                        "Tuple #{} (xmin={}, xmax={}, {}B)",
                        item_number, xmin, xmax, lp_len
                    ),
                });

                tuples.push(TupleReport {
                    item_number,
                    lp_state,
                    lp_off,
                    lp_len,
                    redirect_to: None,
                    xmin: Some(xmin),
                    xmax: Some(xmax),
                    cid_or_xvac: Some(cid),
                    ctid_block: Some(ctid_block),
                    ctid_offset: Some(ctid_offset),
                    natts: Some(natts),
                    t_hoff: Some(t_hoff),
                    infomask: Some(infomask),
                    infomask2: Some(infomask2),
                    flags,
                    mvcc_status: Some(mvcc_status),
                    hex_preview: hex_slice(tup, 32),
                });
            }
        }
    }

    if (pd_special as usize) < BLCKSZ {
        memory_map.push(MemorySpan {
            kind: "special".to_string(),
            start: pd_special as usize,
            end: BLCKSZ,
            label: format!("Special Space ({} B)", BLCKSZ - (pd_special as usize)),
        });
    }

    memory_map.sort_by_key(|s| s.start);

    let free_space_bytes = if pd_upper >= pd_lower {
        (pd_upper - pd_lower) as usize
    } else {
        0
    };
    let bloat_ratio_pct = ((dead_tuple_bytes as f64) / (BLCKSZ as f64)) * 100.0;

    if bloat_ratio_pct >= 35.0 {
        diags.push(Diagnostic {
            rule_id: "WV005".to_string(),
            severity: Severity::Medium,
            message: format!(
                "Block {}: High dead-tuple bloat ({:.1}%, {} bytes across {} dead items) - candidate for VACUUM / HOT pruning",
                blkno, bloat_ratio_pct, dead_tuple_bytes, dead_tuples
            ),
            offset: PAGE_HEADER_SIZE,
            block_number: blkno,
        });
    }

    let xid_age_span = match (oldest_unfrozen_xmin, newest_xid) {
        (Some(old_x), Some(new_x)) => {
            let diff = new_x.wrapping_sub(old_x);
            if diff < 0x8000_0000 {
                diff
            } else {
                0
            }
        }
        _ => 0,
    };

    if xid_age_span >= XID_WRAPAROUND_WARN_SPAN {
        let sev = if xid_age_span >= 1_000_000_000 {
            Severity::Critical
        } else {
            Severity::High
        };
        diags.push(Diagnostic {
            rule_id: "WV007".to_string(),
            severity: sev,
            message: format!(
                "Block {}: Unfrozen live tuple xmin={} lags page horizon xid={} by {} XIDs (autovacuum_freeze_max_age wraparound risk; run VACUUM FREEZE)",
                blkno,
                oldest_unfrozen_xmin.unwrap_or(0),
                newest_xid.unwrap_or(0),
                xid_age_span
            ),
            offset: PAGE_HEADER_SIZE,
            block_number: blkno,
        });
    }

    (
        HeapPageReport {
            block_number: blkno,
            is_all_zero: false,
            lsn,
            lsn_raw,
            stored_checksum,
            computed_checksum,
            checksum_enabled,
            checksum_valid,
            pd_flags,
            pd_lower,
            pd_upper,
            pd_special,
            page_size,
            layout_version,
            prune_xid,
            line_pointer_count: lp_count,
            live_tuples,
            dead_tuples,
            redirect_items,
            unused_items,
            hot_updated_tuples,
            heap_only_tuples,
            free_space_bytes,
            dead_tuple_bytes,
            bloat_ratio_pct: (bloat_ratio_pct * 100.0).round() / 100.0,
            oldest_unfrozen_xmin,
            newest_xid,
            xid_age_span,
            tuples,
            memory_map,
        },
        diags,
    )
}
