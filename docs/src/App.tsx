import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  FileUp,
  Flame,
  Github,
  HardDrive,
  Layers,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import {
  fetchFixtureBytes,
  HeapPageReport,
  inspectBinaryWithRustWasm,
  InspectionReport,
  TupleReport,
} from './wasmEngine';

type Lang = 'en' | 'tr';

interface Preset {
  id: string;
  file: string;
  titleEn: string;
  titleTr: string;
  subtitleEn: string;
  subtitleTr: string;
  mutate?: (b: Uint8Array) => Uint8Array;
}

const PRESETS: Preset[] = [
  {
    id: 'pg16_heap',
    file: 'fixtures/pg16_orders_heap.page',
    titleEn: 'PostgreSQL 16 Heap Page (HOT + MVCC Dead Tuples)',
    titleTr: 'PostgreSQL 16 Heap Sayfası (HOT + MVCC Ölü Tuple)',
    subtitleEn: 'Real 8,192 B PG16 block with FNV-1a checksum, 21 live, 22 dead, 8 HOT tuples',
    subtitleTr: 'Gerçek 8.192 B PG16 disk bloğu: FNV-1a sağlama, 21 canlı, 22 ölü, 8 HOT tuple',
  },
  {
    id: 'pg16_torn',
    file: 'fixtures/pg16_corrupted_torn.page',
    titleEn: 'Torn Write / Storage Corruption (WV002 Checksum Mismatch)',
    titleTr: 'Yarım Yazım / Disk Bozulması (WV002 Checksum Hatası)',
    subtitleEn: 'Single-byte bitflip at offset 4096 caught by 32-lane SIMD FNV-1a page checksum',
    subtitleTr: '4096. baytta tek bit bozulmasının 32-kanal FNV-1a sağlama toplamıyla yakalanması',
  },
  {
    id: 'pg16_wal',
    file: 'fixtures/pg16_wal_64k.wal',
    titleEn: 'PostgreSQL 16 WAL Segment Stream (0xD113 + CRC-32C)',
    titleTr: 'PostgreSQL 16 WAL Segment Akışı (0xD113 + CRC-32C)',
    subtitleEn: 'Real pg_wal binary stream with XLogRecord decoding, LSN chain & Castagnoli CRC-32C check',
    subtitleTr: 'Gerçek pg_wal akışı: XLogRecord çözümü, LSN zinciri ve Castagnoli CRC-32C doğrulaması',
  },
  {
    id: 'pg16_wal_corrupt',
    file: 'fixtures/pg16_wal_64k.wal',
    titleEn: 'Corrupted WAL Record Stream (WV103 CRC-32C Failure)',
    titleTr: 'Bozuk WAL Kayıt Akışı (WV103 CRC-32C Hatası)',
    subtitleEn: 'Injects a 1-bit payload fault into a real PG16 XLogRecord to trigger WV103',
    subtitleTr: 'Gerçek PG16 WAL kaydına 1-bit hata enjekte ederek WV103 CRC-32C alarmını tetikler',
    mutate: (src) => {
      const copy = new Uint8Array(src);
      if (copy.length > 72) copy[68] ^= 0x40;
      return copy;
    },
  },
];

const COPY = {
  en: {
    badge: 'Rust -> WebAssembly Engine Active (pgwalvet_wasm.wasm · 0% JS Parser)',
    subtitle:
      'Zero-Postgres binary 8KB heap page, FNV-1a data checksum, MVCC tuple header & WAL Castagnoli CRC-32C inspector.',
    upload: 'Drop or Upload .page / .wal Binary',
    gridTitle: '8,192-Byte Page Memory Grid (128 x 64 Bytes/Cell)',
    tuplesTitle: 'ItemIdData Line Pointers & MVCC HeapTupleHeader',
    walTitle: 'Decoded XLogRecord Stream & Castagnoli CRC-32C',
    hexTitle: 'Binary Hex Inspector',
    diagnostics: 'Diagnostics & Integrity Rules',
    noDiag: 'All binary checksums, geometry bounds, and LSN chains verified clean.',
  },
  tr: {
    badge: 'Gerçek Rust -> WebAssembly Motoru Aktif (pgwalvet_wasm.wasm · %0 Sahte JS)',
    subtitle:
      'Sıfır Postgres bağımlılıklı 8KB heap sayfası, FNV-1a sağlama toplamı, MVCC tuple başlığı ve WAL CRC-32C denetçisi.',
    upload: '.page / .wal Binary Dosya Yükle',
    gridTitle: '8.192 Bayt Bellek Haritası (128 Hücre x 64 Bayt)',
    tuplesTitle: 'ItemIdData Satır İşaretçileri & MVCC Tuple Başlıkları',
    walTitle: 'Çözümlenen XLogRecord Akışı & Castagnoli CRC-32C',
    hexTitle: 'Binary Hex İnceleyici',
    diagnostics: 'Bütünlük Bulguları & Kurallar',
    noDiag: 'Tüm binary sağlama toplamları, sayfa sınırları ve LSN zinciri hatasız doğrulandı.',
  },
};

function cellCategory(page: HeapPageReport, cellStart: number, cellEnd: number): string {
  for (const span of page.memory_map) {
    if (span.end > cellStart && span.start < cellEnd) {
      if (span.kind === 'header') return 'header';
      if (span.kind === 'line_pointers') return 'lp';
      if (span.kind === 'dead_tuple') return 'dead';
      if (span.kind === 'hot_tuple') return 'hot';
      if (span.kind === 'live_tuple') return 'live';
    }
  }
  return 'free';
}

function formatHexWindow(buf: Uint8Array, startOffset: number, byteCount = 160): string[] {
  const start = Math.max(0, Math.min(startOffset & ~15, Math.max(0, buf.length - 16)));
  const end = Math.min(buf.length, start + byteCount);
  const lines: string[] = [];
  for (let off = start; off < end; off += 16) {
    const slice = buf.subarray(off, Math.min(end, off + 16));
    const hex = Array.from(slice)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(' ')
      .padEnd(47, ' ');
    const ascii = Array.from(slice)
      .map((b) => (b >= 32 && b <= 126 ? String.fromCharCode(b) : '.'))
      .join('');
    lines.push(`0x${off.toString(16).padStart(4, '0')}  ${hex}  |${ascii}|`);
  }
  return lines;
}

export default function App() {
  const [lang, setLang] = useState<Lang>('en');
  const [activePreset, setActivePreset] = useState<string>(PRESETS[0].id);
  const [rawBytes, setRawBytes] = useState<Uint8Array>(new Uint8Array());
  const [report, setReport] = useState<InspectionReport | null>(null);
  const [selectedTuple, setSelectedTuple] = useState<TupleReport | null>(null);
  const [hexOffset, setHexOffset] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);

  const t = COPY[lang];

  async function loadPreset(preset: Preset) {
    try {
      setError(null);
      setActivePreset(preset.id);
      let bytes = await fetchFixtureBytes(preset.file);
      if (preset.mutate) bytes = preset.mutate(bytes);
      setRawBytes(bytes);
      const rep = await inspectBinaryWithRustWasm(bytes, 0);
      setReport(rep);
      const firstTuple = rep.heap_pages[0]?.tuples.find((x) => x.lp_state === 'normal') || null;
      setSelectedTuple(firstTuple);
      setHexOffset(firstTuple ? firstTuple.lp_off : 0);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    void loadPreset(PRESETS[0]);
  }, []);

  async function handleFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      setError(null);
      setActivePreset('custom');
      const bytes = new Uint8Array(await file.arrayBuffer());
      setRawBytes(bytes);
      const rep = await inspectBinaryWithRustWasm(bytes, 0);
      setReport(rep);
      const firstTuple = rep.heap_pages[0]?.tuples.find((x) => x.lp_state === 'normal') || null;
      setSelectedTuple(firstTuple);
      setHexOffset(firstTuple ? firstTuple.lp_off : 0);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const page0 = report?.heap_pages[0] || null;
  const hexLines = useMemo(
    () => (rawBytes.length ? formatHexWindow(rawBytes, hexOffset, 160) : []),
    [rawBytes, hexOffset],
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800/80 bg-slate-900/60 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 ring-1 ring-emerald-500/40">
              <HardDrive className="h-5 w-5 text-emerald-400" />
            </div>
            <div>
              <div className="flex items-center gap-2.5">
                <h1 className="font-mono text-xl font-bold tracking-tight text-white">pgwalvet</h1>
                <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 font-mono text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
                  v0.2.0 · Rust + WASM
                </span>
              </div>
              <p className="text-xs text-slate-400">{t.subtitle}</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden items-center gap-1.5 rounded-lg bg-slate-800/90 px-3 py-1.5 font-mono text-xs text-emerald-300 ring-1 ring-slate-700 md:inline-flex">
              <Cpu className="h-3.5 w-3.5" />
              {t.badge}
            </span>
            <button
              onClick={() => setLang(lang === 'en' ? 'tr' : 'en')}
              className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 font-mono text-xs font-semibold text-slate-200 hover:border-slate-500"
            >
              {lang === 'en' ? 'TR' : 'EN'}
            </button>
            <a
              href="https://github.com/zaidrain06/pgwalvet"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/60"
            >
              <Github className="h-3.5 w-3.5" />
              GitHub
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-6 py-6">
        {error && (
          <div className="rounded-xl border border-red-500/40 bg-red-950/40 p-4 text-sm text-red-200">
            {error}
          </div>
        )}

        <section className="grid gap-3 md:grid-cols-5">
          {PRESETS.map((p) => {
            const active = activePreset === p.id;
            return (
              <button
                key={p.id}
                onClick={() => void loadPreset(p)}
                className={`rounded-xl border p-3.5 text-left transition ${
                  active
                    ? 'border-emerald-500/70 bg-emerald-950/25 ring-1 ring-emerald-500/30'
                    : 'border-slate-800 bg-slate-900/60 hover:border-slate-700'
                }`}
              >
                <div className="font-mono text-xs font-semibold text-white">
                  {lang === 'en' ? p.titleEn : p.titleTr}
                </div>
                <div className="mt-1 text-[11px] leading-relaxed text-slate-400">
                  {lang === 'en' ? p.subtitleEn : p.subtitleTr}
                </div>
              </button>
            );
          })}

          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-slate-700 bg-slate-900/40 p-3.5 text-center hover:border-emerald-500/60">
            <FileUp className="h-5 w-5 text-emerald-400" />
            <span className="mt-1.5 font-mono text-xs font-medium text-slate-200">{t.upload}</span>
            <span className="mt-0.5 text-[11px] text-slate-500">8KB relfilenode / 16MB pg_wal</span>
            <input type="file" className="hidden" onChange={(e) => void handleFileUpload(e)} />
          </label>
        </section>

        {report && (
          <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              <ShieldAlert className="h-4 w-4 text-amber-400" />
              {t.diagnostics} ({report.diagnostics.length})
            </div>
            {report.diagnostics.length === 0 ? (
              <div className="flex items-center gap-2 rounded-lg bg-emerald-950/30 px-3 py-2 text-xs text-emerald-300 ring-1 ring-emerald-500/30">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                {t.noDiag}
              </div>
            ) : (
              <div className="space-y-2">
                {report.diagnostics.map((d, idx) => (
                  <div
                    key={idx}
                    onClick={() => setHexOffset(d.offset)}
                    className="flex cursor-pointer items-start gap-2.5 rounded-lg bg-red-950/40 px-3 py-2 text-xs text-red-200 ring-1 ring-red-500/40 hover:bg-red-950/60"
                  >
                    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                    <div>
                      <span className="mr-2 rounded bg-red-500/20 px-1.5 py-0.5 font-mono font-bold text-red-300">
                        {d.rule_id}
                      </span>
                      <span>{d.message}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {page0 && (
          <>
            <section className="grid grid-cols-2 gap-3 md:grid-cols-6">
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-[11px] text-slate-400">Page LSN</div>
                <div className="mt-1 font-mono text-sm font-bold text-white">{page0.lsn}</div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-[11px] text-slate-400">FNV-1a Checksum</div>
                <div
                  className={`mt-1 font-mono text-sm font-bold ${
                    page0.checksum_valid ? 'text-emerald-400' : 'text-red-400'
                  }`}
                >
                  0x{page0.stored_checksum.toString(16).padStart(4, '0')}{' '}
                  {page0.checksum_valid
                    ? '✓ VALID'
                    : `!= 0x${page0.computed_checksum.toString(16).padStart(4, '0')}`}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-[11px] text-slate-400">Live MVCC Tuples</div>
                <div className="mt-1 font-mono text-sm font-bold text-emerald-400">
                  {page0.live_tuples} ({page0.heap_only_tuples} HOT)
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-[11px] text-slate-400">Dead Tuples (VACUUM)</div>
                <div className="mt-1 font-mono text-sm font-bold text-rose-400">
                  {page0.dead_tuples} ({page0.dead_tuple_bytes} B)
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-[11px] text-slate-400">Free Space Hole</div>
                <div className="mt-1 font-mono text-sm font-bold text-sky-400">
                  {page0.free_space_bytes} B [{page0.pd_lower}..{page0.pd_upper}]
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                <div className="text-[11px] text-slate-400">Dead Bloat Ratio</div>
                <div className="mt-1 font-mono text-sm font-bold text-amber-400">
                  {page0.bloat_ratio_pct.toFixed(2)}%
                </div>
              </div>
            </section>

            <section className="grid gap-6 lg:grid-cols-12">
              <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-7">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                    <Layers className="h-4 w-4 text-emerald-400" />
                    {t.gridTitle}
                  </h2>
                  <div className="flex flex-wrap gap-2 font-mono text-[10px]">
                    <span className="rounded bg-violet-500/30 px-1.5 py-0.5 text-violet-200">Header</span>
                    <span className="rounded bg-sky-500/30 px-1.5 py-0.5 text-sky-200">ItemIdData</span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-slate-400">Free Hole</span>
                    <span className="rounded bg-emerald-500/30 px-1.5 py-0.5 text-emerald-200">Live Tuple</span>
                    <span className="rounded bg-amber-500/30 px-1.5 py-0.5 text-amber-200">HOT Tuple</span>
                    <span className="rounded bg-rose-500/35 px-1.5 py-0.5 text-rose-200">Dead Tuple</span>
                  </div>
                </div>

                <div className="grid gap-1" style={{ gridTemplateColumns: 'repeat(16, minmax(0, 1fr))' }}>
                  {Array.from({ length: 128 }).map((_, idx) => {
                    const cStart = idx * 64;
                    const cEnd = cStart + 64;
                    const cat = cellCategory(page0, cStart, cEnd);
                    const palette: Record<string, string> = {
                      header: 'bg-violet-500/50 border-violet-400/50 text-violet-100',
                      lp: 'bg-sky-500/40 border-sky-400/50 text-sky-100',
                      free: 'bg-slate-900 border-slate-800 text-slate-600',
                      live: 'bg-emerald-500/35 border-emerald-400/40 text-emerald-100',
                      hot: 'bg-amber-500/40 border-amber-400/50 text-amber-100',
                      dead: 'bg-rose-500/40 border-rose-400/50 text-rose-100',
                    };
                    return (
                      <button
                        key={idx}
                        onClick={() => setHexOffset(cStart)}
                        title={`Bytes ${cStart}..${cEnd} (0x${cStart.toString(16)})`}
                        className={`h-7 rounded border font-mono text-[9px] transition hover:scale-105 ${palette[cat]}`}
                      >
                        {cStart.toString(16).padStart(4, '0')}
                      </button>
                    );
                  })}
                </div>

                <div>
                  <h3 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-400">
                    {t.hexTitle} (offset 0x{hexOffset.toString(16).padStart(4, '0')})
                  </h3>
                  <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                    {hexLines.join('\n')}
                  </pre>
                </div>
              </div>

              <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-5">
                <h2 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <Database className="h-4 w-4 text-sky-400" />
                  {t.tuplesTitle} ({page0.tuples.length})
                </h2>

                {selectedTuple && (
                  <div className="rounded-lg border border-emerald-500/30 bg-slate-950/90 p-3 font-mono text-xs">
                    <div className="flex items-center justify-between text-emerald-300">
                      <span>
                        Item #{selectedTuple.item_number} · offset {selectedTuple.lp_off} ({selectedTuple.lp_len} B)
                      </span>
                      <span className="uppercase">{selectedTuple.mvcc_status}</span>
                    </div>
                    <div className="mt-1.5 grid grid-cols-3 gap-2 text-[11px] text-slate-300">
                      <div>xmin: {selectedTuple.xmin}</div>
                      <div>xmax: {selectedTuple.xmax}</div>
                      <div>
                        ctid: ({selectedTuple.ctid_block},{selectedTuple.ctid_offset})
                      </div>
                      <div>natts: {selectedTuple.natts}</div>
                      <div>t_hoff: {selectedTuple.t_hoff}</div>
                      <div>
                        mask: 0x{(selectedTuple.infomask ?? 0).toString(16).padStart(4, '0')}
                      </div>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {selectedTuple.flags.map((f) => (
                        <span
                          key={f}
                          className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-amber-300 ring-1 ring-slate-700"
                        >
                          {f}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="max-h-96 space-y-1.5 overflow-y-auto pr-1">
                  {page0.tuples.map((tup) => {
                    const isDead = tup.mvcc_status === 'dead';
                    const isHot = tup.flags.includes('HEAP_ONLY_TUPLE');
                    return (
                      <button
                        key={tup.item_number}
                        onClick={() => {
                          setSelectedTuple(tup);
                          if (tup.lp_off > 0) setHexOffset(tup.lp_off);
                        }}
                        className={`flex w-full items-center justify-between rounded-lg border px-3 py-2 text-left font-mono text-xs transition ${
                          selectedTuple?.item_number === tup.item_number
                            ? 'border-emerald-500/60 bg-emerald-950/25'
                            : 'border-slate-800/90 bg-slate-950/50 hover:border-slate-700'
                        }`}
                      >
                        <div>
                          <span className="font-bold text-white">#{tup.item_number}</span>{' '}
                          <span className="text-slate-400">
                            xmin={tup.xmin ?? '-'} xmax={tup.xmax ?? '-'} ctid=({tup.ctid_block ?? 0},
                            {tup.ctid_offset ?? 0})
                          </span>
                        </div>
                        <span
                          className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                            isDead
                              ? 'bg-rose-500/20 text-rose-300'
                              : isHot
                                ? 'bg-amber-500/20 text-amber-300'
                                : 'bg-emerald-500/20 text-emerald-300'
                          }`}
                        >
                          {isDead ? 'DEAD' : isHot ? 'HOT LIVE' : 'LIVE'}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </section>
          </>
        )}

        {report?.wal_segment && (
          <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-300">
                <Flame className="h-4 w-4 text-amber-400" />
                {t.walTitle}
              </h2>
              <div className="flex flex-wrap gap-3 font-mono text-xs text-slate-300">
                <span>
                  Magic: <strong className="text-emerald-400">{report.wal_segment.magic}</strong> (
                  {report.wal_segment.pg_version_hint})
                </span>
                <span>TLI: {report.wal_segment.timeline_id}</span>
                <span>Start LSN: {report.wal_segment.segment_start_lsn}</span>
                <span className="text-emerald-400">Valid CRC-32C: {report.wal_segment.valid_crc_records}</span>
                {report.wal_segment.invalid_crc_records > 0 && (
                  <span className="text-red-400">
                    Invalid CRC-32C: {report.wal_segment.invalid_crc_records}
                  </span>
                )}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="border-b border-slate-800 text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="py-2 pr-4">LSN</th>
                    <th className="py-2 pr-4">Prev LSN</th>
                    <th className="py-2 pr-4">Rmgr</th>
                    <th className="py-2 pr-4">XID</th>
                    <th className="py-2 pr-4">Len</th>
                    <th className="py-2 pr-4">Stored CRC-32C</th>
                    <th className="py-2 pr-4">Computed CRC-32C</th>
                    <th className="py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {report.wal_segment.records.map((rec) => (
                    <tr
                      key={rec.lsn + rec.lsn_offset}
                      onClick={() => setHexOffset(rec.lsn_offset)}
                      className="cursor-pointer hover:bg-slate-800/40"
                    >
                      <td className="py-2 pr-4 font-semibold text-white">{rec.lsn}</td>
                      <td className="py-2 pr-4 text-slate-400">{rec.prev_lsn}</td>
                      <td className="py-2 pr-4 text-sky-300">
                        {rec.rmgr_name} ({rec.rmgr_id})
                      </td>
                      <td className="py-2 pr-4 text-slate-300">{rec.xid}</td>
                      <td className="py-2 pr-4 text-slate-300">{rec.tot_len} B</td>
                      <td className="py-2 pr-4 text-slate-300">{rec.stored_crc32c}</td>
                      <td className="py-2 pr-4 text-slate-300">{rec.computed_crc32c}</td>
                      <td className="py-2">
                        {rec.crc_valid ? (
                          <span className="rounded bg-emerald-500/20 px-2 py-0.5 text-[10px] font-bold text-emerald-300">
                            CRC32C OK
                          </span>
                        ) : (
                          <span className="rounded bg-red-500/20 px-2 py-0.5 text-[10px] font-bold text-red-300">
                            CORRUPT
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div>
              <h3 className="mb-2 font-mono text-xs font-semibold uppercase tracking-wider text-slate-400">
                {t.hexTitle} (offset 0x{hexOffset.toString(16).padStart(4, '0')})
              </h3>
              <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                {hexLines.join('\n')}
              </pre>
            </div>
          </section>
        )}

        <footer className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-4 text-xs text-slate-500">
          <div className="flex items-center gap-1.5">
            <Sparkles className="h-3.5 w-3.5 text-emerald-400" />
            <span>
              Part of the PostgreSQL Systems Suite alongside{' '}
              <a
                href="https://zaidrain06.github.io/pglockvet/"
                className="text-emerald-400 hover:underline"
              >
                pglockvet (DDL Lock Queue Simulator)
              </a>
            </span>
          </div>
          <span className="font-mono">Zero-Postgres Binary Engine · Rust + WebAssembly</span>
        </footer>
      </main>
    </div>
  );
}
