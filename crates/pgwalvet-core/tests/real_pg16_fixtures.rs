use pgwalvet_core::{inspect_bytes, ArtifactKind};
use std::fs;
use std::path::Path;

#[test]
fn verifies_real_postgresql_16_heap_and_wal_fixtures() {
    let heap_path = Path::new("../../fixtures/pg16_orders_heap.page");
    let wal_path = Path::new("../../fixtures/pg16_wal_64k.wal");
    let torn_path = Path::new("../../fixtures/pg16_corrupted_torn.page");

    let heap_bytes = fs::read(heap_path).expect("missing real PG16 heap fixture");
    let heap_rep = inspect_bytes(&heap_bytes, 0);
    assert_eq!(heap_rep.kind, ArtifactKind::HeapRelation);
    assert_eq!(heap_rep.heap_pages.len(), 1);
    let p0 = &heap_rep.heap_pages[0];
    assert!(p0.checksum_enabled, "PG16 data checksums must be enabled");
    assert_eq!(
        p0.stored_checksum, p0.computed_checksum,
        "FNV-1a checksum must match real PG16 page byte-for-byte"
    );
    assert!(p0.checksum_valid);
    assert_eq!(p0.live_tuples, 21);
    assert_eq!(p0.dead_tuples, 22);
    assert_eq!(p0.heap_only_tuples, 8);
    assert!(
        heap_rep.diagnostics.is_empty(),
        "valid PG16 page had unexpected diagnostics: {:?}",
        heap_rep.diagnostics
    );

    let torn_bytes = fs::read(torn_path).expect("missing corrupted torn page fixture");
    let torn_rep = inspect_bytes(&torn_bytes, 0);
    assert!(!torn_rep.heap_pages[0].checksum_valid);
    assert!(torn_rep.diagnostics.iter().any(|d| d.rule_id == "WV002"));

    let wal_bytes = fs::read(wal_path).expect("missing real PG16 WAL fixture");
    let wal_rep = inspect_bytes(&wal_bytes, 0);
    assert_eq!(wal_rep.kind, ArtifactKind::WalSegment);
    let seg = wal_rep.wal_segment.expect("missing WAL segment report");
    assert_eq!(seg.magic, "0xD113");
    assert_eq!(seg.pg_version_hint, "PostgreSQL 16");
    assert!(
        seg.valid_crc_records >= 8,
        "expected real PG16 WAL records with valid Castagnoli CRC-32C, got {}",
        seg.valid_crc_records
    );
    assert_eq!(
        seg.invalid_crc_records, 0,
        "real PG16 WAL records had unexpected CRC mismatch"
    );
}

#[test]
fn detects_broken_lp_redirect_wv006_and_xid_wraparound_wv007() {
    use pgwalvet_core::checksum::pg_checksum_page;
    use pgwalvet_core::sarif::to_sarif;
    use pgwalvet_core::BLCKSZ;

    let mut page = [0u8; BLCKSZ];
    // LSN 1/00000100
    page[0..4].copy_from_slice(&1u32.to_le_bytes());
    page[4..8].copy_from_slice(&0x100u32.to_le_bytes());
    // pd_lower = 24 + 2 * 4 = 32 (2 line pointers), pd_upper = 8160, pd_special = 8192
    page[12..14].copy_from_slice(&32u16.to_le_bytes());
    page[14..16].copy_from_slice(&8160u16.to_le_bytes());
    page[16..18].copy_from_slice(&(BLCKSZ as u16).to_le_bytes());
    // pagesize=8192 | version=4 -> 0x2004
    page[18..20].copy_from_slice(&0x2004u16.to_le_bytes());
    // prune_xid = 350_000_000 (350M horizon)
    page[20..24].copy_from_slice(&350_000_000u32.to_le_bytes());

    // Item #1: LP_REDIRECT (flags=2) pointing to invalid item #99 -> triggers WV006
    let lp1: u32 = 99u32 | (2u32 << 15);
    page[24..28].copy_from_slice(&lp1.to_le_bytes());

    // Item #2: LP_NORMAL (flags=1) at offset 8160, len 32 -> unfrozen xmin=100 (lag = ~350M >= 200M) -> triggers WV007
    let lp2: u32 = 8160u32 | (1u32 << 15) | (32u32 << 17);
    page[28..32].copy_from_slice(&lp2.to_le_bytes());

    let tup = &mut page[8160..8192];
    tup[0..4].copy_from_slice(&100u32.to_le_bytes()); // xmin = 100 (unfrozen!)
    tup[4..8].copy_from_slice(&0u32.to_le_bytes()); // xmax = 0 (live)
    tup[16..18].copy_from_slice(&2u16.to_le_bytes()); // ctid offset = 2
    tup[18..20].copy_from_slice(&1u16.to_le_bytes()); // natts = 1
    tup[20..22].copy_from_slice(&0x0100u16.to_le_bytes()); // HEAP_XMIN_COMMITTED (not frozen 0x0300)
    tup[22] = 24; // t_hoff

    let csum = pg_checksum_page(&page, 7);
    page[8..10].copy_from_slice(&csum.to_le_bytes());

    let rep = inspect_bytes(&page, 7);
    assert!(rep.heap_pages[0].checksum_valid);
    let ids: Vec<&str> = rep.diagnostics.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains(&"WV006"),
        "expected WV006 broken redirect, got {ids:?}"
    );
    assert!(
        ids.contains(&"WV007"),
        "expected WV007 XID wraparound hazard, got {ids:?}"
    );

    let sarif = to_sarif(&rep, "synthetic.page");
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert_eq!(rules.len(), 12);
}

#[test]
fn detects_wal_page_lsn_stride_mismatch_wv105_and_crc_failure_wv103() {
    let wal_path = Path::new("../../fixtures/pg16_wal_64k.wal");
    let mut wal_bytes = fs::read(wal_path).expect("missing real PG16 WAL fixture");

    // Corrupt page 1 xl_pageaddr (offset 8192 + 8) to trigger WV105
    let mut bad_stride = wal_bytes.clone();
    bad_stride[8192 + 8] ^= 0xFF;
    let rep_stride = inspect_bytes(&bad_stride, 0);
    assert!(rep_stride.diagnostics.iter().any(|d| d.rule_id == "WV105"));

    // Flip 1 payload bit in first record to trigger WV103 CRC-32C failure
    wal_bytes[68] ^= 0x40;
    let rep_crc = inspect_bytes(&wal_bytes, 0);
    assert!(rep_crc.diagnostics.iter().any(|d| d.rule_id == "WV103"));
}
