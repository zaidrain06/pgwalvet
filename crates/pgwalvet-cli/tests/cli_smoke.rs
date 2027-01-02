use std::process::Command;

#[test]
fn cli_inspects_valid_pg16_page_and_writes_sarif_sidecar() {
    let bin = env!("CARGO_BIN_EXE_pgwalvet");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let page = root.join("fixtures/pg16_orders_heap.page");
    let sarif_tmp = std::env::temp_dir().join("pgwalvet_cli_test.sarif");

    let out = Command::new(bin)
        .args([
            "inspect",
            page.to_str().unwrap(),
            "--sarif-out",
            sarif_tmp.to_str().unwrap(),
        ])
        .output()
        .expect("run pgwalvet");
    assert!(out.status.success());

    let sarif_raw = std::fs::read_to_string(&sarif_tmp).expect("sarif file");
    let _ = std::fs::remove_file(&sarif_tmp);
    assert!(sarif_raw.contains("\"WV007\""));
    assert!(sarif_raw.contains("\"WV105\""));
}

#[test]
fn cli_exits_nonzero_on_corrupted_torn_page() {
    let bin = env!("CARGO_BIN_EXE_pgwalvet");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let torn = root.join("fixtures/pg16_corrupted_torn.page");

    let out = Command::new(bin)
        .args(["inspect", torn.to_str().unwrap()])
        .output()
        .expect("run pgwalvet on torn page");
    assert_eq!(out.status.code(), Some(1));
}
