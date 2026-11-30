# Fuzz targets

`cargo-fuzz` targets (spec Section 14.10). Present: T-FUZZ-1 `fuzz_header`,
T-FUZZ-2 `fuzz_body` (M2), T-FUZZ-3 `fuzz_open` (M3; full unlock with
`testkdf` parameters, and save-then-unlock of fuzzed bodies), T-FUZZ-6
`fuzz_import` (M5; two bodies imported in turn, the second in abort or
suffix mode, checked against an independent merge oracle), T-FUZZ-4
`fuzz_tokenizer` (M7; REPL tokenizer, command and `gen` option parsers,
and the master-password strength estimate) and T-FUZZ-5 `fuzz_sanitize`
(M7; display sanitisation).

`fuzz_open` needs the lowered KDF floor: add `--features testkdf`
(`cargo +nightly fuzz run --features testkdf fuzz_open ...`). The other
targets are built without it, so `fuzz_header` sees the production floor.

Smoke run, as in CI (`fuzz-smoke`), from the repository root:

```sh
mkdir -p /tmp/corpus-fuzz_body
ASAN_OPTIONS=quarantine_size_mb=32 cargo +nightly fuzz run fuzz_body /tmp/corpus-fuzz_body fuzz/corpus/fuzz_body -- \
  -max_total_time=60 -rss_limit_mb=256 -malloc_limit_mb=64 -timeout=1 -max_len=24576
```

`quarantine_size_mb=32`: ASan's default 256 MiB quarantine of freed blocks
counts towards `-rss_limit_mb=256` and trips it without any leak (a target
that allocates per input, such as `fuzz_body`, reaches it); `-malloc_limit_mb=64`
still enforces "no allocation above 64 MiB". The scratch corpus comes first,
so new units do not land in the committed
corpus. On stable Rust, add `-s none` (no AddressSanitizer).

`corpus/<target>/seed-*` are generated and checked by
`cargo test --test format corpus` and, for `fuzz_open` (from the golden
vault `v1-small.pwv`), `cargo test --features testkdf --test crypto golden`,
for `fuzz_tokenizer` and `fuzz_sanitize`, `cargo test --test cli corpus`,
and for `fuzz_import`, `cargo test --test vault corpus`
(`PWV_WRITE_CORPUS=1` to regenerate).
Every crash becomes a regression unit test in `tests/` before it is fixed.
