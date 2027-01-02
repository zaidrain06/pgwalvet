use pgwalvet_core::inspect_bytes;
use std::slice;
use std::sync::atomic::{AtomicUsize, Ordering};

static LAST_OUT_LEN: AtomicUsize = AtomicUsize::new(0);
static LAST_OUT_CAP: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// # Safety
/// Must only be called with a pointer and capacity previously returned by `wasm_alloc` or `wasm_inspect`.
#[no_mangle]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        drop(Vec::from_raw_parts(ptr, 0, cap));
    }
}

#[no_mangle]
pub extern "C" fn wasm_last_len() -> usize {
    LAST_OUT_LEN.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn wasm_last_cap() -> usize {
    LAST_OUT_CAP.load(Ordering::Relaxed)
}

/// # Safety
/// `ptr` must point to `len` valid bytes allocated in WASM linear memory via `wasm_alloc`.
#[no_mangle]
pub unsafe extern "C" fn wasm_inspect(ptr: *const u8, len: usize, start_block: u32) -> *mut u8 {
    let input = if ptr.is_null() || len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    };
    let report = inspect_bytes(input, start_block);
    let mut json = serde_json::to_vec(&report).unwrap_or_else(|_| b"{}".to_vec());
    LAST_OUT_LEN.store(json.len(), Ordering::Relaxed);
    LAST_OUT_CAP.store(json.capacity(), Ordering::Relaxed);
    let out_ptr = json.as_mut_ptr();
    std::mem::forget(json);
    out_ptr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_ffi_inspects_real_pg16_heap_fixture() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let bytes = std::fs::read(root.join("fixtures/pg16_orders_heap.page")).expect("fixture");
        unsafe {
            let in_ptr = wasm_alloc(bytes.len());
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), in_ptr, bytes.len());
            let out_ptr = wasm_inspect(in_ptr, bytes.len(), 0);
            wasm_free(in_ptr, bytes.len());

            let out_len = wasm_last_len();
            let out_cap = wasm_last_cap();
            let slice = std::slice::from_raw_parts(out_ptr, out_len);
            let parsed: serde_json::Value = serde_json::from_slice(slice).expect("valid json");
            wasm_free(out_ptr, out_cap);

            assert_eq!(parsed["kind"], "heap_relation");
            assert_eq!(parsed["heap_pages"][0]["checksum_valid"], true);
        }
    }
}
