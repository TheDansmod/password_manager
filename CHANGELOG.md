# Changelog

User-visible changes to pwv, per version. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Aliases: `cp` for `copy` and `cat` for `show`.
- Paging of long output: `help`, `ls`, `show`, and `doctor` pause after
  each screenful (Enter: next page, `q`: stop).
- Session codes and `-c`: in a session, `ls` and `show` print a
  three-letter code for each entry and a two-digit number for each field,
  and `show`, `reveal`, `copy`, `set`, `unset`, `mv`, `mvfield`, and `rm`
  accept `-c <code>` or `-c <code>.<nn>` instead of names. Codes are
  random, last for one session only, and are never stored; `add` says
  which code it assigned.

### Changed

- `help` is a full manual, paged: what pwv is and what it protects
  against, first steps, sessions and one-shot commands, codes and quoting,
  every command with examples, every option with its range, default and
  implications, files, the clipboard, and exit codes.
- All values are hidden: `show` prints an entry's field keys only, and
  `reveal` is the only command that displays a value.
- `copy` needs a field: `copy <name> <field>`.
- `copy` says what it copied: `Copied "<key>" of "<name>". Clearing in
  <N> s.`
- `unset` names what it removes: `Remove "<key>" from "<name>"? [y/N]`.
- All values are entered hidden, twice, in `add` and `set`, unless
  generated; `set` asks before it replaces any existing value.

### Removed

- The `--sensitive` and `--plain` options of `set`, and the `typed` answer
  of `add`.

## [0.1.0-rc.2] - 2026-11-20

No user-visible changes from 0.1.0-rc.1.

## [0.1.0-rc.1] - 2026-11-19

Initial release candidate.

### Added

- A single-binary terminal password manager for Linux: an interactive
  session (`pwv`) or one-shot commands (`pwv <command>`). Release files are
  built for x86_64, with SHA-256 checksums and GitHub build attestations.
- One encrypted vault file: XChaCha20-Poly1305 under a key derived with
  Argon2id (256 MiB, 3 passes by default), header authenticated, size
  padded to 4 KiB blocks.
- Commands `init`, `ls`, `show`, `reveal`, `copy`, `add`, `set`, `unset`,
  `mv`, `mvfield`, `rm`, `gen`, `passwd` (with `--purge-backups`),
  `import --from-stdin`, `doctor`, `help` and `quit`.
- A generator of uniformly random passwords (8 to 128 characters, chosen
  classes and symbols, `--no-ambiguous`) and passphrases (4 to 16 words
  from a 205,690-word list), which reports the entropy.
- A generated 6-word master passphrase by default; a chosen master password
  needs 16 characters and a strength estimate of at least 10^14 guesses.
- Secrets kept only in locked, guarded, non-dumpable memory and wiped on
  lock and exit; an idle timeout (300 s by default) locks and exits.
- Sensitive values masked in `show`; `reveal` clears the screen and the
  scrollback after Enter.
- Clipboard copies marked for exclusion from clipboard history and cleared
  after 10 s and at exit, unless something else has replaced them.
- Atomic saves with five rotating backups, one session per vault, and
  detection of a vault rolled back to an older version.
- Vault locations on filesystems with synthetic permissions (NTFS, FAT,
  exFAT, FUSE, 9p) refused unless `--allow-foreign-fs` is given.
- `doctor`, which checks swap, hibernation, core dumps, ptrace scope,
  memory locking and the vault location, each with a remedy.

[Unreleased]: https://github.com/TheDansmod/password_manager/compare/v0.1.0-rc.2...HEAD
[0.1.0-rc.2]: https://github.com/TheDansmod/password_manager/compare/v0.1.0-rc.1...v0.1.0-rc.2
[0.1.0-rc.1]: https://github.com/TheDansmod/password_manager/releases/tag/v0.1.0-rc.1
