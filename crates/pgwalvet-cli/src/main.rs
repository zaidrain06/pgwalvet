use pgwalvet_core::{inspect_bytes, sarif::to_sarif, ArtifactKind, Severity};
use std::env;
use std::fs;
use std::process;

fn print_usage() {
    eprintln!(
        "pgwalvet v{} - Binary PostgreSQL 8KB Heap Page, Checksum, MVCC & WAL CRC32C Inspector\n\
         Usage:\n  \
           pgwalvet inspect <file> [--format text|json|sarif] [--sarif-out <file>] [--start-block N] [--max-bytes N] [--strict]",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("pgwalvet {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args[0] != "inspect" || args.len() < 2 {
        print_usage();
        process::exit(2);
    }

    let path = &args[1];
    let mut format = "text".to_string();
    let mut start_block: u32 = 0;
    let mut max_bytes: Option<usize> = None;
    let mut strict = false;
    let mut sarif_out: Option<String> = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].clone();
                i += 2;
            }
            "--start-block" if i + 1 < args.len() => {
                start_block = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--max-bytes" if i + 1 < args.len() => {
                max_bytes = args[i + 1].parse().ok();
                i += 2;
            }
            "--sarif-out" if i + 1 < args.len() => {
                sarif_out = Some(args[i + 1].clone());
                i += 2;
            }
            "--strict" => {
                strict = true;
                i += 1;
            }
            other => {
                eprintln!("Unknown argument: {}", other);
                process::exit(2);
            }
        }
    }

    let mut raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read {}: {}", path, e);
            process::exit(1);
        }
    };
    if let Some(limit) = max_bytes {
        if raw.len() > limit {
            raw.truncate(limit);
        }
    }

    let report = inspect_bytes(&raw, start_block);

    match format.as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        "sarif" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&to_sarif(&report, path)).unwrap()
            );
        }
        _ => match report.kind {
            ArtifactKind::HeapRelation => {
                println!(
                    "pgwalvet: Heap Relation ({} bytes, {} pages)",
                    report.total_bytes,
                    report.heap_pages.len()
                );
                for p in &report.heap_pages {
                    println!(
                        "  [Block {}] LSN={} checksum=0x{:04x} (computed=0x{:04x}, valid={}) lower={} upper={} free={}B live={} dead={} hot={} bloat={:.2}%",
                        p.block_number,
                        p.lsn,
                        p.stored_checksum,
                        p.computed_checksum,
                        p.checksum_valid,
                        p.pd_lower,
                        p.pd_upper,
                        p.free_space_bytes,
                        p.live_tuples,
                        p.dead_tuples,
                        p.heap_only_tuples,
                        p.bloat_ratio_pct
                    );
                }
            }
            ArtifactKind::BtreeIndex => {
                if let Some(bt) = &report.btree_index {
                    println!(
                        "pgwalvet: B-Tree Index ({} bytes, {} pages: meta={} root={} internal={} leaf={} deleted={} avg_leaf_density={:.2}%)",
                        report.total_bytes,
                        bt.total_pages,
                        bt.meta_pages,
                        bt.root_pages,
                        bt.internal_pages,
                        bt.leaf_pages,
                        bt.deleted_or_half_dead_pages,
                        bt.avg_leaf_density_pct
                    );
                    for p in &bt.pages {
                        println!(
                            "  [Block {}] kind={} level={} LSN={} checksum=0x{:04x} (valid={}) live_keys={} dead_keys={} density={:.2}%",
                            p.block_number,
                            p.page_kind,
                            p.level,
                            p.lsn,
                            p.stored_checksum,
                            p.checksum_valid,
                            p.live_keys,
                            p.dead_keys,
                            p.fill_density_pct
                        );
                    }
                }
            }
            ArtifactKind::WalSegment => {
                if let Some(w) = &report.wal_segment {
                    println!(
                        "pgwalvet: WAL Segment ({} / magic={}, tli={}, start_lsn={}, pages={}, records={}, valid_crc={}, invalid_crc={})",
                        w.pg_version_hint,
                        w.magic,
                        w.timeline_id,
                        w.segment_start_lsn,
                        w.pages_scanned,
                        w.records_decoded,
                        w.valid_crc_records,
                        w.invalid_crc_records
                    );
                }
            }
            ArtifactKind::Unknown => {
                println!(
                    "pgwalvet: Unrecognized binary artifact ({} bytes)",
                    report.total_bytes
                );
            }
        },
    }

    if let Some(ref out_file) = sarif_out {
        let sarif_doc = serde_json::to_string_pretty(&to_sarif(&report, path)).unwrap();
        if let Err(e) = fs::write(out_file, format!("{sarif_doc}\n")) {
            eprintln!("Failed to write SARIF file {}: {}", out_file, e);
            process::exit(2);
        }
    }

    for d in &report.diagnostics {
        eprintln!(
            "[{:?}] {} (block {}, offset {}): {}",
            d.severity, d.rule_id, d.block_number, d.offset, d.message
        );
    }

    let has_critical = report
        .diagnostics
        .iter()
        .any(|d| matches!(d.severity, Severity::Critical | Severity::High));
    if has_critical || (strict && !report.diagnostics.is_empty()) {
        process::exit(1);
    }
}
