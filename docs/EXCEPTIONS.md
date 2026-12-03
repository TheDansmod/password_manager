# Exceptions

The standing exceptions to the rules of
[`SPECIFICATION.md`](SPECIFICATION.md), in their current state. Scripts and
tests read the four headings below by their exact text; keep them.

- A row is added, changed, or dropped in the same pull request as the code
  it describes. Rows whose code no longer exists are dropped.
- Rows cite `src/<file>:<line>`. Code moved above a cited line must move
  the row's line number with it: the coverage report only matches exact
  lines.
- The date is when the exception was first accepted.

## Surviving mutants

Mutants that survive the full suite (T-MUT-1, spec 14.11), each with its
exact `cargo-mutants` name in backticks. Read by
`scripts/mutants_check.py`; a survivor without a row fails `mutants.yml`.

| Mutant | Date | Reason |
| --- | --- | --- |
| `src/vault.rs:421:40: replace + with * in rewrite` | 2026-11-18 | Equivalent. `room(scratch, n)` takes `min(n, capacity)`; the mutant asks for `live.len() * 2 * BLOCK` instead of `live.len() + 2 * BLOCK`, never less for a live body of at least one block, so `rewrite` gets the same or a larger working area and writes the same bytes; only the amount zeroed differs. |
| `src/vault.rs:1053:59: replace + with * in Model<'a>::merge` | 2026-11-19 | Equivalent. `live` and `len` are each at least one block (4096): `live` is always emitted output (`Model::new` emits the empty one-block body; `adopt` installs only `emit` output), and `len` passed `parse_body`, which refuses less than one block. For a, b ≥ 2, 5ab ≥ a + 5b, so `live·5·len + BLOCK ≥ live + 5·len + BLOCK`, and `room` clamps to capacity: the same or a larger area, in which `emit` writes the same bytes and returns the same length (the original area always suffices, see the `−` row below). Only the amount zeroed differs. No overflow: at most 16 MiB · 5 · 16 MiB = 5·2⁴⁸ on the 64-bit targets pwv supports. |
| `src/vault.rs:1053:69: replace + with * in Model<'a>::merge` | 2026-11-18 | Equivalent, as `421:40`: `live + 5·len · BLOCK` is never less than `live + 5·len + BLOCK`, and `room` clamps it. |
| `src/vault.rs:1053:69: replace + with - in Model<'a>::merge` | 2026-11-18 | Equivalent: `room` is then `live + 5·len − BLOCK` and the merge area `live + 4·len − BLOCK`. An entry takes at least 5 bytes (u16 name length, 1-byte name, u16 field count), only the 94 printable ASCII bytes are 1-byte names, and a clash adds the 11-byte suffix. For an import of one block (`len = BLOCK`) the import's content plus all suffixes is at most 94·16 + 602·17 = 11,738 bytes, so the merged body pads to at most `live + 3·BLOCK`, which is exactly the area left; for `len = k` blocks (k ≥ 2) the bound is about 3.2·len + BLOCK < 4·len − BLOCK. `import_capacity_rule_when_every_entry_clashes` (`tests/vault.rs`) exercises this worst case. The `+ BLOCK` in the code is slack, kept. |

## Coverage exceptions

Uncovered production lines and functions of the five gated modules
(`format`, `crypto`, `gen`, `store`, `vault`; spec 14.13, T-COV-2). Read by
`scripts/coverage_report.py --exceptions`: one row per line or range,
`| src/<file>:<line>[-<line>] | line or function | date | reason |`. A
justified line still counts as uncovered in the percentages (T-COV-1,
T-COV-4).

| Location | Kind | Date | Reason |
| --- | --- | --- | --- |
| `src/store.rs:284` | line | 2026-11-17 | `flock` on a lock file just opened by this process fails with `EWOULDBLOCK` (handled above as `InUse`, tested) or only `EINTR`/`ENOLCK` (signal during a blocking wait; kernel out of lock records), which no test can provoke without fault injection in `sys`. Maps to the generic `Io`. |
| `src/store.rs:310` | line | 2026-11-17 | The file grew between `fstat` and the read: a writer outside the lock protocol racing this read. Defensive (fails closed as `FileLength`); a deterministic test would need a concurrent writer timed between two syscalls. |
| `src/store.rs:484` | line | 2026-11-17 | `link(2)` failing with anything but `NOENT` / `PERM` / `OPNOTSUPP` / `NOSYS` (all tested; `PERM` through the step hook and on vfat): `EMLINK`, `ENOSPC`, `EIO`, or `EEXIST` from a file created at `.1` by someone else after the rotation. Not reproducible without fault injection; the save fails before the vault is touched. |
| `src/vault.rs:354` | line | 2026-11-17 | `user()` maps `BodyWriter` errors of a rewrite. Every input is validated before `emit` (`input_validation_is_checked_first_and_named`) and the items come from a canonical body, so only `Capacity` (line 353, tested) can occur; the `Invalid` arm is defensive. |
| `src/vault.rs:572` | function | 2026-12-03 | The `map_err` closure of `pick`. `n` was converted from a `usize` (line 561), and `v % n < n`, so `usize::try_from(v % n)` never fails and the closure never runs. A checked conversion is kept because `as` casts are refused by the lints (`cast_possible_truncation`). |
| `src/vault.rs:604` | line | 2026-12-03 | The `CodesExhausted` after `fresh`'s loop. `pick` returns `k < free`, where `free` is the sum of the words' `count_zeros`, and the loop subtracts each word's zeros until `k < zeros`, so it always returns inside the loop. The line fails closed if that invariant ever breaks. Exhaustion itself is the earlier `free == 0` return, which is tested (`fresh_codes_exhaust_the_scope_and_pick_is_bounded`). |

## Heap copies

Exceptions to rule 5 (spec Section 17): secret bytes, entry names or field
keys that exist outside the secure arena. Each is covered by T-MEM-4, which
asserts that the copy is where this table says and nowhere else.

| Copy | Why it exists | Why it is accepted, and its bound |
| --- | --- | --- |
| `arboard` 3.7.0 clipboard buffers (`src/clip.rs`) | `Set::text` turns the borrowed value into an owned `String` and keeps it in a process-global, from which its X11 server thread serves it; `get_text` returns a heap `String`; when another client pastes, x11rb 0.13.2 copies the reply into its connection's send buffer (`WriteBuffer::data_buf`). | A clipboard copy cannot be served from the arena. Accepted by the owner on 2026-11-15. The zeroizing allocator wipes each copy when freed; `clip` sets the clipboard to the empty string at expiry and on every exit path (also after a panic, through `Drop for Session`), and drops the `Clipboard` at every expiry, which frees the connection and its buffer. The `get_text` copy is compared in constant time with the `Clip` slot and dropped at once. T-MEM-4 requires the value, while it is on the clipboard, only in the arena and in private anonymous memory, and nowhere outside the arena after expiry. |
| `unicode-normalization` 0.1.26 decomposition state (`crypto::normalize`) | The NFC iterator buffers the characters it is reordering on the heap while the master password is normalised. | `normalize` writes its output straight into the `Pw2` slot; the iterator's buffer is freed, and so wiped by the zeroizing allocator, before `normalize` returns. T-MEM-4 requires the master password nowhere outside the arena, also right after unlock. |
| One-shot command arguments (`pwv show <name>`) | The kernel keeps a process's arguments in its argv block (`/proc/<pid>/cmdline`, which other users can read in the process list), and `std::env::args_os` copies them to the heap. | Inherent to command-line arguments. Only entry names and field keys are ever arguments; values and passwords never are. `cli` copies the arguments into the `Input` slot and works from there. `README.md` tells users to use an interactive session for names they consider private. |

## Dependency exceptions

Each `deny.toml` skip and ignore and each `.cargo/audit.toml` ignore, and
each runtime crate or feature beyond the list of spec Section 3, with its
reason (rule 3). Remove a row when its cause goes.

| Item | Where | Reason |
| --- | --- | --- |
| Duplicate `hashbrown@0.15.5` | `deny.toml` `[bans] skip` | `arboard` 3.7.0 → `wl-clipboard-rs` 0.9.5 → `tree_magic_mini` 3.2.2 → `petgraph` 0.8.3 requires `hashbrown ^0.15`, while `indexmap` ≥ 2.12 uses `hashbrown` 0.17. Pinning `indexmap` 2.11.4 (the last release on 0.15) fails: Cargo resolves one `indexmap` 2.x for the whole graph, and the dev-only chain `proptest` → `bit-vec` 0.10 → `borsh` → `proc-macro-crate` → `toml_edit` needs `indexmap ^2.13`. Transitive, confined to the optional clipboard feature's Wayland MIME-sniffing path. Remove when `petgraph` moves to `hashbrown` 0.17. |
| RUSTSEC-2026-0441, `pin-utils` unmaintained | `deny.toml` `[advisories] ignore`, `.cargo/audit.toml` | An unmaintained notice (archived upstream 2026-10-01), not a vulnerability; `pin-utils` is a small macro crate with no I/O or parsing. Reachable only through the dev-only PTY test harness, `expectrl` 0.9.0 → `nix` 0.26.4 (and `ptyprocess` → `nix`); not linked into the `pwv` binary, never handles real secrets. No fixed upgrade exists. Remove when `expectrl` moves off `nix` 0.26 or is replaced. |
| `libc` 0.2.191 | `Cargo.toml` | Section 3 names it as `rustix`'s fallback. `rustix` 1.1.6 has no safe `sigaction`, which the signal flag of Section 9.3 needs. Only `sys` names `libc` (T-ENG-3, `t_eng_syscalls_only_in_sys`). |
