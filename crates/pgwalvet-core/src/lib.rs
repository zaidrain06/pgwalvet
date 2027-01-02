#![allow(clippy::chunks_exact_to_as_chunks)]
//! Zero-dependency binary PostgreSQL 8KB heap page (`PageHeaderData`, FNV-1a checksum,
//! `ItemIdData` line pointers, `HeapTupleHeaderData` MVCC flags) and WAL segment
//! (`XLogPageHeaderData`, `XLogRecord`, Castagnoli CRC-32C) inspector.

pub mod btree;
pub mod checksum;
pub mod crc32c;
pub mod heap;
pub mod sarif;
pub mod wal;

use serde::{Deserialize, Serialize};

pub const BLCKSZ: usize = 8192;
pub const XLOG_BLCKSZ: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    pub offset: usize,
    pub block_number: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    HeapRelation,
    BtreeIndex,
    WalSegment,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionReport {
    pub kind: ArtifactKind,
    pub total_bytes: usize,
    pub heap_pages: Vec<heap::HeapPageReport>,
    pub btree_index: Option<btree::BTreeIndexSummary>,
    pub wal_segment: Option<wal::WalSegmentReport>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Automatically detects whether `bytes` is a PostgreSQL WAL segment (`XLP_MAGIC`)
/// or an 8KB-aligned heap/index relation file and runs full binary inspection.
pub fn inspect_bytes(bytes: &[u8], start_block_no: u32) -> InspectionReport {
    if wal::looks_like_wal(bytes) {
        let (seg, diags) = wal::inspect_wal_segment(bytes);
        return InspectionReport {
            kind: ArtifactKind::WalSegment,
            total_bytes: bytes.len(),
            heap_pages: Vec::new(),
            btree_index: None,
            wal_segment: Some(seg),
            diagnostics: diags,
        };
    }

    if btree::looks_like_btree_relation(bytes) {
        let (bt, diags) = btree::inspect_btree_relation(bytes, start_block_no);
        return InspectionReport {
            kind: ArtifactKind::BtreeIndex,
            total_bytes: bytes.len(),
            heap_pages: Vec::new(),
            btree_index: Some(bt),
            wal_segment: None,
            diagnostics: diags,
        };
    }

    if bytes.is_empty() || !bytes.len().is_multiple_of(BLCKSZ) {
        return InspectionReport {
            kind: ArtifactKind::Unknown,
            total_bytes: bytes.len(),
            heap_pages: Vec::new(),
            btree_index: None,
            wal_segment: None,
            diagnostics: vec![Diagnostic {
                rule_id: "WV001".to_string(),
                severity: Severity::Critical,
                message: format!(
                    "Buffer size ({} bytes) is neither a valid WAL header nor a multiple of 8192-byte BLCKSZ",
                    bytes.len()
                ),
                offset: 0,
                block_number: start_block_no,
            }],
        };
    }

    let mut pages = Vec::with_capacity(bytes.len() / BLCKSZ);
    let mut diagnostics = Vec::new();

    for (idx, chunk) in bytes.chunks_exact(BLCKSZ).enumerate() {
        let blkno = start_block_no.saturating_add(idx as u32);
        let (rep, mut page_diags) = heap::inspect_heap_page(chunk, blkno);
        for d in &mut page_diags {
            d.offset = d.offset.saturating_add(idx * BLCKSZ);
        }
        pages.push(rep);
        diagnostics.extend(page_diags);
    }

    InspectionReport {
        kind: ArtifactKind::HeapRelation,
        total_bytes: bytes.len(),
        heap_pages: pages,
        btree_index: None,
        wal_segment: None,
        diagnostics,
    }
}
