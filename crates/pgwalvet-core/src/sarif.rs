//! SARIF 2.1.0 report formatter for CI / GitHub Code Scanning integration.

use crate::{InspectionReport, Severity};
use serde_json::{json, Value};

pub fn to_sarif(report: &InspectionReport, artifact_uri: &str) -> Value {
    let rules = json!([
        {"id": "WV001", "name": "InvalidBlockAlignment", "shortDescription": {"text": "Artifact length is neither a valid WAL header nor an 8192-byte BLCKSZ multiple"}},
        {"id": "WV002", "name": "DataPageChecksumMismatch", "shortDescription": {"text": "8KB page 32-lane SIMD FNV-1a checksum mismatch (torn write or bit-rot)"}},
        {"id": "WV003", "name": "CorruptPageHeaderGeometry", "shortDescription": {"text": "Invalid PageHeaderData bounds (pd_lower, pd_upper, pd_special, or layout v4)"}},
        {"id": "WV004", "name": "OutOfBoundsTupleLinePointer", "shortDescription": {"text": "ItemIdData LP_NORMAL tuple offset/length falls outside page upper/special bounds"}},
        {"id": "WV005", "name": "HighMvccDeadTupleBloat", "shortDescription": {"text": "Dead tuple bytes consume >= 35% of the 8KB heap page"}},
        {"id": "WV006", "name": "BrokenHotOrRedirectChain", "shortDescription": {"text": "LP_REDIRECT or HEAP_HOT_UPDATED ctid points to an out-of-range or unused line pointer"}},
        {"id": "WV007", "name": "UnfrozenXidWraparoundHazard", "shortDescription": {"text": "Unfrozen live tuple xmin lags the page XID horizon by >= 200M transactions"}},
        {"id": "WV008", "name": "BTreeIndexBloatOrIncompleteSplit", "shortDescription": {"text": "B-Tree index page exhibits <30% leaf key density, BTP_DELETED bloat, or BTP_INCOMPLETE_SPLIT"}},
        {"id": "WV101", "name": "UnexpectedWalPageMagic", "shortDescription": {"text": "WAL page header magic diverges from segment timeline version"}},
        {"id": "WV102", "name": "InvalidWalRecordLength", "shortDescription": {"text": "XLogRecord xl_tot_len is smaller than 24-byte header or exceeds 64 MiB"}},
        {"id": "WV103", "name": "WalRecordCrc32cMismatch", "shortDescription": {"text": "XLogRecord Castagnoli CRC-32C mismatch"}},
        {"id": "WV104", "name": "WalPrevLsnDiscontinuity", "shortDescription": {"text": "XLogRecord xl_prev pointer breaks LSN chain continuity"}},
        {"id": "WV105", "name": "WalPageAddressMismatch", "shortDescription": {"text": "WAL page header xl_pageaddr does not match segment 8KB LSN stride"}}
    ]);

    let results: Vec<Value> = report
        .diagnostics
        .iter()
        .map(|d| {
            let level = match d.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            json!({
                "ruleId": d.rule_id,
                "level": level,
                "message": { "text": d.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": artifact_uri },
                        "region": { "byteOffset": d.offset }
                    }
                }]
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pgwalvet",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/zaidrain06/pgwalvet",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
