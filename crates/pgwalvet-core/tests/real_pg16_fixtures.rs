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
