//! SARIF 2.1.0 report formatter for CI / GitHub Code Scanning integration.

use crate::{InspectionReport, Severity};
use serde_json::{json, Value};

pub fn to_sarif(report: &InspectionReport, artifact_uri: &str) -> Value {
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
                    "informationUri": "https://github.com/zaidrain06/pgwalvet"
                }
            },
            "results": results
        }]
    })
}
