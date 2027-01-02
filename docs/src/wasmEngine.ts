export interface Diagnostic {
  rule_id: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
  message: string;
  offset: number;
  block_number: number;
}

export interface TupleReport {
  item_number: number;
  lp_state: 'unused' | 'normal' | 'redirect' | 'dead';
  lp_off: number;
  lp_len: number;
  redirect_to: number | null;
  xmin: number | null;
  xmax: number | null;
  cid_or_xvac: number | null;
  ctid_block: number | null;
  ctid_offset: number | null;
  natts: number | null;
  t_hoff: number | null;
  infomask: number | null;
  infomask2: number | null;
  flags: string[];
  mvcc_status: 'live' | 'dead' | 'in_flight_or_unhinted' | 'locked_only' | null;
  hex_preview: string;
}

export interface MemorySpan {
  kind: string;
  start: number;
  end: number;
  label: string;
}

export interface HeapPageReport {
  block_number: number;
  is_all_zero: boolean;
  lsn: string;
  lsn_raw: number;
  stored_checksum: number;
  computed_checksum: number;
  checksum_enabled: boolean;
  checksum_valid: boolean;
  pd_flags: number;
  pd_lower: number;
  pd_upper: number;
  pd_special: number;
  page_size: number;
  layout_version: number;
  prune_xid: number;
  line_pointer_count: number;
  live_tuples: number;
  dead_tuples: number;
  redirect_items: number;
  unused_items: number;
  hot_updated_tuples: number;
  heap_only_tuples: number;
  free_space_bytes: number;
  dead_tuple_bytes: number;
  bloat_ratio_pct: number;
  oldest_unfrozen_xmin?: number | null;
  newest_xid?: number | null;
  xid_age_span?: number;
  tuples: TupleReport[];
  memory_map: MemorySpan[];
}

export interface WalRecordSummary {
  lsn: string;
  lsn_offset: number;
  tot_len: number;
  xid: number;
  prev_lsn: string;
  info: number;
  rmgr_id: number;
  rmgr_name: string;
  stored_crc32c: string;
  computed_crc32c: string;
  crc_valid: boolean;
  spans_pages: boolean;
  has_fpi_hint: boolean;
}

export interface WalSegmentReport {
  magic: string;
  pg_version_hint: string;
  timeline_id: number;
  segment_start_lsn: string;
  system_identifier: string | null;
  wal_seg_size_bytes: number | null;
  pages_scanned: number;
  records_decoded: number;
  valid_crc_records: number;
  invalid_crc_records: number;
  fpi_records?: number;
  records: WalRecordSummary[];
}

export interface InspectionReport {
  kind: 'heap_relation' | 'btree_index' | 'wal_segment' | 'unknown';
  total_bytes: number;
  heap_pages: HeapPageReport[];
  wal_segment: WalSegmentReport | null;
  diagnostics: Diagnostic[];
}

interface PgWalVetExports {
  memory: WebAssembly.Memory;
  wasm_alloc: (len: number) => number;
  wasm_free: (ptr: number, cap: number) => void;
  wasm_inspect: (ptr: number, len: number, startBlock: number) => number;
  wasm_last_len: () => number;
  wasm_last_cap: () => number;
}

let exportsCache: PgWalVetExports | null = null;

function resolveUrl(rel: string): string {
  const base = import.meta.env.BASE_URL || './';
  return (base.endsWith('/') ? base : `${base}/`) + rel;
}

export async function bootPgWalVetWasm(): Promise<PgWalVetExports> {
  if (exportsCache) return exportsCache;
  const resp = await fetch(resolveUrl('pgwalvet_wasm.wasm'));
  if (!resp.ok) {
    throw new Error(`Failed to load pgwalvet_wasm.wasm (HTTP ${resp.status})`);
  }
  const bytes = await resp.arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  exportsCache = instance.exports as unknown as PgWalVetExports;
  return exportsCache;
}

export async function inspectBinaryWithRustWasm(
  data: Uint8Array,
  startBlock = 0,
): Promise<InspectionReport> {
  const wasm = await bootPgWalVetWasm();
  const inPtr = wasm.wasm_alloc(data.byteLength);
  new Uint8Array(wasm.memory.buffer, inPtr, data.byteLength).set(data);
  const outPtr = wasm.wasm_inspect(inPtr, data.byteLength, startBlock);
  const outLen = wasm.wasm_last_len();
  const outCap = wasm.wasm_last_cap();
  const jsonText = new TextDecoder().decode(
    new Uint8Array(wasm.memory.buffer, outPtr, outLen),
  );
  wasm.wasm_free(inPtr, data.byteLength);
  wasm.wasm_free(outPtr, outCap);
  return JSON.parse(jsonText) as InspectionReport;
}

export async function fetchFixtureBytes(relPath: string): Promise<Uint8Array> {
  const resp = await fetch(resolveUrl(relPath));
  if (!resp.ok) {
    throw new Error(`Failed to load fixture ${relPath} (HTTP ${resp.status})`);
  }
  return new Uint8Array(await resp.arrayBuffer());
}
