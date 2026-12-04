//! End-to-end tests through a PTY (spec Section 14.7): T-E2E-1 to
//! T-E2E-18, plus the binary-level halves of T-CRY-2, T-STORE-5, and
//! T-STORE-9.
//!
//! The captured screen holds the test's canary secrets, so no assertion
//! prints it: every check is a boolean or a count (rule 9). Each test has
//! its own home under `/tmp`; nothing touches the real home directory.
//! Vaults use the lowest KDF cost this build may write.

mod common;

use common::pty::{Home, Pty, Signal, listing};
use common::vaults::{Model, unlock_model};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

#[global_allocator]
static GLOBAL: pwv::alloc::ZeroizingAlloc = pwv::alloc::ZeroizingAlloc::new(true);

/// A chosen master password that passes the strength policy.
const PW: &str = "Vk7#qunmp2!xbrw9Tz-e2e";
/// Another one, for `passwd`.
const PW2: &str = "Hq4@zzmrt8?pdxk3Wn-e2e";
const PROMPT: &str = "pwv> ";
const KDF: [&str; 2] = ["--kdf-memory", "64"];

/// `pwv init` with the chosen password `pw`; true if the vault was created.
fn init_with(home: &Home, pw: &str) -> bool {
    let mut p = home.spawn(&["init", KDF[0], KDF[1]]);
    let ok = p.answer("[Y/n] ", "n")
        && p.answer("New master password: ", pw)
        && p.answer("Repeat: ", pw)
        && p.expect("Vault created.");
    ok && p.exit_code() == Some(0)
}

fn init(home: &Home) {
    assert!(init_with(home, PW), "init failed");
}

/// Starts the REPL and unlocks with `pw`.
fn open_with(home: &Home, pw: &str) -> Pty {
    let mut p = home.spawn::<&str>(&[]);
    assert!(p.answer("Master password: ", pw), "no password prompt");
    assert!(p.expect(PROMPT), "no REPL prompt");
    p
}

fn open(home: &Home) -> Pty {
    open_with(home, PW)
}

/// Types one REPL command and waits for the next prompt.
fn run(p: &mut Pty, line: &str) {
    p.send(line);
    p.send("\n");
    assert!(p.expect(PROMPT), "no prompt after a command");
}

fn quit(mut p: Pty) {
    p.send("quit\n");
    assert_eq!(p.exit_code(), Some(0), "quit");
}

/// The vault's content, decrypted independently of the binary under test.
fn model(home: &Home, pw: &str) -> Model {
    let file = std::fs::read(home.vault()).expect("vault file");
    unlock_model(&file, pw.as_bytes()).expect("vault opens").1
}

/// The question of `add` for each value.
const HOW: &str = "Value: hidden or gen [options]? [hidden] ";

/// Answers the two hidden prompts of a value with `value`.
fn hidden(p: &mut Pty, value: &str) {
    assert!(p.answer("Value: ", value), "no hidden value prompt");
    assert!(p.answer("Again: ", value), "no repeat prompt");
}

/// `add <name>` with (key, value) fields, each value entered hidden,
/// twice, after Enter (the default answer, `hidden`).
fn add(p: &mut Pty, name: &str, fields: &[(&str, &str)]) {
    p.send(&format!("add {name}\n"));
    for (key, value) in fields {
        assert!(p.answer("Field key (. to finish): ", key));
        assert!(p.answer(HOW, ""));
        hidden(p, value);
    }
    assert!(p.answer("Field key (. to finish): ", "."));
    assert!(p.expect(PROMPT));
}

/// A home with a vault holding one entry `site` (user, password).
fn seeded() -> Home {
    let home = Home::new();
    init(&home);
    let mut p = open(&home);
    add(
        &mut p,
        "site",
        &[("user", "alice"), ("password", "CANARY-e2e-pw-1")],
    );
    quit(p);
    home
}

fn stat(home: &Home) -> (u64, i64, i64, u64) {
    let m = std::fs::metadata(home.vault()).expect("vault metadata");
    (m.ino(), m.mtime(), m.mtime_nsec(), m.size())
}

/// A session listing line `<code>  <rest>`: the code (three lower-case
/// letters) and the rest; `None` without a code column.
fn split_code(line: &str) -> Option<(&str, &str)> {
    let (code, rest) = (line.get(..3)?, line.get(3..)?.strip_prefix("  ")?);
    code.bytes()
        .all(|b| b.is_ascii_lowercase())
        .then_some((code, rest))
}

/// A session `show` field line `  <nn>  <key>`: the number and the key.
fn split_number(line: &str) -> Option<(&str, &str)> {
    let l = line.strip_prefix("  ")?;
    let (n, key) = (l.get(..2)?, l.get(2..)?.strip_prefix("  ")?);
    n.bytes().all(|b| b.is_ascii_digit()).then_some((n, key))
}

/// Output lines with the session code columns removed (`<code>  <name>`
/// becomes `<name>`, `  <nn>  <key>` becomes `  <key>`); other lines as
/// they are.
fn strip_codes(text: &str) -> String {
    text.split_inclusive("\r\n")
        .map(|l| {
            let (line, end) = l.strip_suffix("\r\n").map_or((l, ""), |x| (x, "\r\n"));
            match (split_code(line), split_number(line)) {
                (Some((_, rest)), _) => format!("{rest}{end}"),
                (_, Some((_, key))) => format!("  {key}{end}"),
                _ => l.to_owned(),
            }
        })
        .collect()
}

/// `ls` (or `ls <pattern>`) in a session: (code, name) per entry.
fn listed(p: &mut Pty, line: &str) -> Vec<(String, String)> {
    output_of(p, line)
        .split_terminator("\r\n")
        .map(|l| {
            let (c, n) = split_code(l).expect("a code column");
            (c.to_owned(), n.to_owned())
        })
        .collect()
}

/// An entry as `show` prints it in a session: its code and name, and
/// (number, key) per field.
type Shown = (String, String, Vec<(String, String)>);

fn shown(p: &mut Pty, line: &str) -> Shown {
    let out = output_of(p, line);
    let mut lines = out.split_terminator("\r\n");
    let (c, n) = split_code(lines.next().expect("the entry line")).expect("a code column");
    let fields = lines
        .map(|l| {
            let (n, k) = split_number(l).expect("a number column");
            (n.to_owned(), k.to_owned())
        })
        .collect();
    (c.to_owned(), n.to_owned(), fields)
}

// ------------------------------------------------------------ T-E2E-1

#[test]
fn t_e2e_1_init_weak_password_refused() {
    for weak in [
        "password1password1",
        "short-Xk7#",
        "qwertyuiopasdfghjkl",
        "1qaz2wsx3edc4rfv",
        "P@ssw0rd2024!!!!",
    ] {
        let home = Home::new();
        let mut p = home.spawn(&["init", KDF[0], KDF[1]]);
        assert!(p.answer("[Y/n] ", "n"));
        assert!(p.answer("New master password: ", weak));
        assert!(p.answer("Repeat: ", weak));
        assert!(p.expect("password refused"));
        assert_eq!(p.exit_code(), Some(1));
        assert!(!home.vault().exists(), "no vault for a refused password");
        // Echo is on (the answer `n` is visible), yet the password is not.
        assert!(p.saw("[Y/n] n"), "positive control: echo is on");
        assert!(!p.saw(weak), "typed password visible");
    }
}

#[test]
fn t_e2e_1_init_mismatch_refused() {
    let home = Home::new();
    let mut p = home.spawn(&["init", KDF[0], KDF[1]]);
    assert!(p.answer("[Y/n] ", "n"));
    assert!(p.answer("New master password: ", PW));
    assert!(p.answer("Repeat: ", PW2));
    assert!(p.expect("the two passwords differ"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(!home.vault().exists());
    assert!(!p.saw(PW) && !p.saw(PW2), "typed password visible");
}

#[test]
fn t_e2e_1_init_weak_password_needs_flag_and_sentence() {
    let weak = "password1password1";
    // With the flag but the wrong sentence: refused.
    let home = Home::new();
    let mut p = home.spawn(&["init", KDF[0], KDF[1], "--accept-weak-password"]);
    assert!(p.answer("[Y/n] ", "n"));
    assert!(p.answer("New master password: ", weak));
    assert!(p.answer("Repeat: ", weak));
    assert!(p.expect("this password is weak"));
    assert!(p.answer("to continue: ", "yes"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(!home.vault().exists());
    // With the flag and the sentence: accepted.
    let mut p = home.spawn(&["init", KDF[0], KDF[1], "--accept-weak-password"]);
    assert!(p.answer("[Y/n] ", "n"));
    assert!(p.answer("New master password: ", weak));
    assert!(p.answer("Repeat: ", weak));
    assert!(p.answer("to continue: ", "I accept a weak master password"));
    assert!(p.expect("Vault created."));
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw(weak), "typed password visible");
    assert!(model(&home, weak).is_empty());
}

#[test]
fn t_e2e_1_init_generated_passphrase_accepted() {
    let other = Home::new();
    // A wrong confirmation is refused.
    let mut wrong = other.spawn(&["init", KDF[0], KDF[1]]);
    assert!(wrong.answer("[Y/n] ", "y"));
    assert!(wrong.answer("Press Enter to clear the screen. ", ""));
    assert!(wrong.answer("Type the passphrase to confirm: ", "not-the-passphrase"));
    assert!(wrong.expect("does not match"));
    assert_eq!(wrong.exit_code(), Some(1));
    assert!(!other.vault().exists());
    let home = Home::new();
    let mut p = home.spawn(&["init", KDF[0], KDF[1]]);
    assert!(p.expect("strongly recommended"));
    assert!(p.answer("[Y/n] ", ""));
    assert!(p.expect("Write it down:"));
    assert!(p.expect("Press Enter to clear the screen. "));
    let phrase = p
        .between("Write it down:\r\n\r\n  ", "\r\n")
        .expect("passphrase");
    assert_eq!(phrase.split('-').count(), 6, "six words");
    p.send("\n");
    assert!(p.expect("\x1b[H\x1b[2J\x1b[3J"), "screen cleared");
    // The right one creates the vault; it was displayed once, never echoed.
    assert!(p.answer("Type the passphrase to confirm: ", &phrase));
    assert!(p.expect("Vault created."));
    assert_eq!(p.exit_code(), Some(0));
    assert_eq!(p.count(&phrase), 1, "shown once, never echoed");
    assert!(model(&home, &phrase).is_empty());
    quit(open_with(&home, &phrase));
}

#[test]
fn t_e2e_1_init_refuses_existing_vault() {
    let home = Home::new();
    init(&home);
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = home.spawn(&["init", KDF[0], KDF[1]]);
    assert!(p.expect("a vault already exists"));
    assert_eq!(p.exit_code(), Some(1));
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
}

// ------------------------------------------------------------ T-E2E-2

#[test]
fn t_e2e_2_missing_vault_names_init_and_creates_nothing() {
    let home = Home::new();
    let before = listing(home.dir.path());
    let commands: [&[&str]; 9] = [
        &[],
        &["ls"],
        &["show", "x"],
        &["reveal", "x", "y"],
        &["copy", "x", "y"],
        &["add", "x"],
        &["set", "x", "y"],
        &["rm", "x"],
        &["passwd"],
    ];
    for args in commands {
        let mut p = home.spawn(args);
        assert!(p.expect("pwv init"), "error names `pwv init`");
        assert_eq!(p.exit_code(), Some(1));
        assert!(!p.saw("Master password"), "no prompt without a vault");
        assert_eq!(listing(home.dir.path()), before, "nothing created");
    }
}

// ------------------------------------------------------------ T-E2E-3

/// Canaries for T-E2E-3: one per field, distinct.
const E2E3: [&str; 3] = [
    "CANARY-e2e3-username-Qz7",
    "CANARY-e2e3-password-Lm4",
    "CANARY-e2e3-note-Hx2",
];

#[test]
fn t_e2e_3_ls_and_show_print_no_values() {
    let home = Home::new();
    init(&home);
    let long = "CANARY-e2e3-long-".repeat(30);
    let mut p = open(&home);
    add(
        &mut p,
        "alpha",
        &[
            ("username", E2E3[0]),
            ("password", E2E3[1]),
            ("note", E2E3[2]),
        ],
    );
    add(&mut p, "\"Beta mail\"", &[("password", &long)]);
    assert_eq!(p.count("CANARY"), 0, "a value was echoed while typed");
    quit(p);
    // Positive control: the values are stored.
    let m = model(&home, PW);
    assert!(m[1].0 == "alpha" && m[1].1.iter().map(|f| f.2.as_str()).eq(E2E3));
    assert!(m[0].0 == "Beta mail" && m[0].1[0].2 == long);
    // A new session: everything on its screen was written by `pwv`.
    // In a session, each line also carries its session code (T-E2E-16).
    let mut p = open(&home);
    let ls = listed(&mut p, "ls");
    let names: Vec<&str> = ls.iter().map(|e| e.1.as_str()).collect();
    assert_eq!(names, ["Beta mail", "alpha"], "names only, byte order");
    let alpha = &ls[1].0;
    assert_eq!(output_of(&mut p, "ls ALP"), format!("{alpha}  alpha\r\n"));
    assert_eq!(output_of(&mut p, "ls nothing-matches"), "");
    // `show`: the name, then every key on its own line, and nothing else.
    let (code, name, fields) = shown(&mut p, "show alpha");
    assert!(code == *alpha && name == "alpha", "show prints the entry");
    let keys: Vec<&str> = fields.iter().map(|f| f.1.as_str()).collect();
    assert_eq!(
        keys,
        ["username", "password", "note"],
        "show prints the keys only"
    );
    let (_, name, fields) = shown(&mut p, "show \"Beta mail\"");
    assert!(name == "Beta mail" && fields.len() == 1 && fields[0].1 == "password");
    run(&mut p, "show missing");
    assert!(p.saw("pwv: no such entry"));
    // The raw byte stream: no value, no part of one, no bullet.
    assert_eq!(p.count("CANARY"), 0, "a value reached the terminal");
    assert_eq!(p.count("\u{2022}"), 0, "a masking bullet");
    quit(p);
    // One-shot: the same.
    let mut p = home.spawn(&["show", "alpha"]);
    assert!(p.answer("Master password: ", PW));
    assert_eq!(p.exit_code(), Some(0));
    assert!(p.saw("alpha\r\n  username\r\n  password\r\n  note\r\n"));
    assert_eq!(p.count("CANARY"), 0, "a value reached the terminal");
    assert_eq!(p.count("\u{2022}"), 0, "a masking bullet");
}

// ------------------------------------------------------------ T-E2E-4

#[test]
fn t_e2e_4_reveal_once_then_clears_screen_and_scrollback() {
    let home = seeded();
    let mut p = open(&home);
    p.send("reveal site password\n");
    assert!(p.expect("CANARY-e2e-pw-1"));
    assert!(p.expect("Press Enter to clear the screen. "));
    assert!(!p.saw("\x1b[2J"), "cleared before Enter");
    p.send("\n");
    assert!(p.expect("\x1b[H\x1b[2J\x1b[3J"));
    assert!(p.expect(PROMPT));
    assert_eq!(p.count("CANARY-e2e-pw-1"), 1, "value appears once");
    run(&mut p, "reveal site nofield");
    assert!(p.saw("pwv: no such field"));
    quit(p);
    // One-shot: the same behaviour.
    let mut p = home.spawn(&["reveal", "site", "password"]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.answer("Press Enter to clear the screen. ", ""));
    assert_eq!(p.exit_code(), Some(0));
    assert!(p.saw("\x1b[H\x1b[2J\x1b[3J"));
    assert_eq!(p.count("CANARY-e2e-pw-1"), 1);
}

// ------------------------------------------------------------ T-E2E-5

#[test]
fn t_e2e_5_add_and_set_errors_keep_the_session() {
    let home = seeded();
    let mut p = open(&home);
    // add: existing name refused.
    run(&mut p, "add site");
    assert!(p.saw("an entry with that name already exists"));
    // add: duplicate key (ASCII case-folded), invalid key (control
    // character), over-length key: error, prompt again, session continues.
    p.send("add shop\n");
    assert!(p.answer("Field key (. to finish): ", "user"));
    assert!(p.answer(HOW, "hidden"));
    hidden(&mut p, "bob");
    assert!(p.answer("Field key (. to finish): ", "USER"));
    assert!(p.expect("the entry already has a field with that key"));
    assert!(p.answer("Field key (. to finish): ", "bad\x01key"));
    assert!(p.expect("pwv: "));
    assert!(p.answer("Field key (. to finish): ", &"k".repeat(65)));
    assert!(p.expect("pwv: "));
    assert!(p.answer("Field key (. to finish): ", "pin"));
    assert!(p.answer(HOW, "nonsense"));
    assert!(p.expect("pwv: answer hidden or gen [options]"));
    // There is no `typed` answer any more: refused like any other word.
    assert!(p.answer("Field key (. to finish): ", "pin"));
    assert!(p.answer(HOW, "typed"));
    assert!(p.expect("pwv: answer hidden or gen [options]"));
    assert!(p.answer("Field key (. to finish): ", "pin"));
    assert!(p.answer(HOW, ""));
    assert!(p.answer("Value: ", "1111"));
    assert!(p.answer("Again: ", "2222"));
    assert!(p.expect("the two entries differ"));
    assert!(p.answer("Field key (. to finish): ", "pin"));
    assert!(p.answer(HOW, "gen --len 7"));
    assert!(p.expect("--len must be between 8 and 128"));
    assert!(p.answer("Field key (. to finish): ", "pin"));
    assert!(p.answer(HOW, "gen --len 12 --classes d"));
    assert!(p.expect("Entropy: "));
    assert!(p.answer("Field key (. to finish): ", "."));
    assert!(p.expect(PROMPT));
    // set: unknown entry, invalid key, bad options, mismatch.
    run(&mut p, "set nowhere user");
    assert!(p.saw("pwv: no such entry"));
    run(&mut p, &format!("set shop {}", "k".repeat(65)));
    run(&mut p, "set shop note --len 12");
    assert!(p.saw("generation options need --gen"));
    run(&mut p, "set shop note \\x");
    assert!(p.saw("invalid backslash sequence"));
    run(&mut p, "set shop \"unterminated");
    assert!(p.saw("unterminated quote"));
    p.send("set shop note\n");
    hidden(&mut p, "hidden note");
    assert!(p.expect(PROMPT));
    quit(p);
    let m = model(&home, PW);
    let shop = &m.iter().find(|e| e.0 == "shop").expect("shop").1;
    assert_eq!(shop.len(), 3);
    assert_eq!(shop[0], ("user".into(), true, "bob".into()));
    assert_eq!(
        (shop[1].0.as_str(), shop[1].1, shop[1].2.len()),
        ("pin", true, 12)
    );
    assert!(shop[1].2.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(shop[2], ("note".into(), true, "hidden note".into()));
}

#[test]
fn t_e2e_5_overlong_password_line_is_rejected_not_truncated() {
    let home = seeded();
    let mut p = home.spawn(&["ls"]);
    // Longer than the 1 KiB password slot: drained and refused. A
    // truncated line would be a wrong password (exit 2) instead.
    assert!(p.answer("Master password: ", &"x".repeat(1500)));
    assert!(p.expect("input too long"));
    assert_eq!(p.exit_code(), Some(1));
}

// ------------------------------------------------------------ T-E2E-6

#[test]
fn t_e2e_6_idle_timeout_locks_and_exits_0() {
    let home = seeded();
    let mut p = home.spawn(&["--idle-timeout", "30"]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.expect(PROMPT));
    assert!(p.alive_after(Duration::from_secs(25)), "exited early");
    assert!(p.expect("Locked after 30 s without input."));
    assert_eq!(p.exit_code(), Some(0));
    // Out of range values are refused.
    for bad in ["29", "3601", "x"] {
        let mut p = home.spawn(&["--idle-timeout", bad]);
        assert!(p.expect("--idle-timeout needs a number from 30 to 3600"));
        assert_eq!(p.exit_code(), Some(1));
    }
}

// ------------------------------------------------------------ T-E2E-7

/// The terminal's settings, read through the PTY master.
fn termios(p: &Pty) -> (u64, u64, u64, u64) {
    let t = rustix::termios::tcgetattr(p.fd()).expect("tcgetattr");
    (
        u64::from(t.input_modes.bits()),
        u64::from(t.output_modes.bits()),
        u64::from(t.control_modes.bits()),
        u64::from(t.local_modes.bits()),
    )
}

#[test]
fn t_e2e_7_sigint_cancels_the_command() {
    let home = seeded();
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = open(&home);
    // At the prompt: a new prompt, the session lives.
    p.signal(Signal::SIGINT);
    assert!(p.expect("cancelled"));
    assert!(p.expect(PROMPT));
    // Inside the guided add: the entry is abandoned, nothing is saved.
    p.send("add halfway\n");
    assert!(p.answer("Field key (. to finish): ", "user"));
    assert!(p.answer(HOW, ""));
    hidden(&mut p, "x");
    assert!(p.expect("Field key (. to finish): "));
    p.signal(Signal::SIGINT);
    assert!(p.expect("cancelled"));
    assert!(p.expect(PROMPT));
    // Ctrl-C typed at a hidden prompt: cancelled, echo restored.
    let saved = termios(&p);
    p.send("set site password\n");
    assert!(p.answer(REPLACE_PASSWORD, "y"));
    assert!(p.expect("Value: "));
    assert_ne!(termios(&p), saved, "echo is off at a hidden prompt");
    p.send("\x03");
    assert!(p.expect(PROMPT));
    assert_eq!(termios(&p), saved, "termios restored after SIGINT");
    let typed = p.count("halfway");
    run(&mut p, "ls");
    assert_eq!(p.count("halfway"), typed, "cancelled entry listed");
    quit(p);
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
}

#[test]
fn t_e2e_7_sigterm_sighup_sigquit_exit_cleanly_and_restore_termios() {
    let home = seeded();
    for sig in [Signal::SIGTERM, Signal::SIGHUP, Signal::SIGQUIT] {
        let before = std::fs::read(home.vault()).expect("vault");
        let mut p = open(&home);
        let saved = termios(&p);
        // Mid-command, at a hidden prompt, where echo is off.
        p.send("set site password\n");
        assert!(p.answer(REPLACE_PASSWORD, "y"));
        assert!(p.expect("Value: "));
        assert_ne!(termios(&p), saved, "echo is off at a hidden prompt");
        p.signal(sig);
        assert_eq!(p.exit_code(), Some(0), "orderly exit");
        assert_eq!(termios(&p), saved, "termios restored");
        assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
        assert!(
            listing(&home.dir.path().join("cwd")).is_empty(),
            "core file"
        );
    }
}

// ------------------------------------------------------------ T-E2E-8

#[test]
fn t_e2e_8_control_and_bidi_characters_are_shown_as_escapes() {
    let home = seeded();
    let evil = "ev\u{202e}il";
    let title = "\x1b]0;PWNED\x07";
    let mut p = open(&home);
    // ESC and BEL can never enter a name, key, or value.
    run(&mut p, &format!("add \"x{title}\""));
    run(&mut p, &format!("mv site \"x{title}\""));
    p.send("set site note\n");
    hidden(&mut p, &format!("v{title}"));
    assert!(p.expect(PROMPT));
    // A bidi override is valid content.
    p.send(&format!("add {evil}\n"));
    assert!(p.answer("Field key (. to finish): ", "k\u{2066}"));
    assert!(p.answer(HOW, ""));
    hidden(&mut p, "v\u{202a}");
    assert!(p.answer("Field key (. to finish): ", "."));
    assert!(p.expect(PROMPT));
    assert_eq!(p.count("\x1b"), 0, "raw ESC reached the terminal");
    assert_eq!(p.count("\x07"), 0, "raw BEL reached the terminal");
    quit(p);
    let m = model(&home, PW);
    assert_eq!(m.len(), 2, "no entry with ESC or BEL was created");
    assert_eq!(
        m[0],
        (
            evil.to_owned(),
            vec![("k\u{2066}".into(), true, "v\u{202a}".into())]
        )
    );
    // One-shot, so the name is not echoed by typing: the stored name, key,
    // and value reach the terminal only as visible escapes.
    for args in [&["ls"][..], &["show", evil], &["reveal", evil, "k\u{2066}"]] {
        let mut p = home.spawn(args);
        assert!(p.answer("Master password: ", PW));
        if args[0] == "reveal" {
            assert!(p.answer("Press Enter to clear the screen. ", ""));
        }
        assert_eq!(p.exit_code(), Some(0));
        for raw in ["\u{202e}", "\u{2066}", "\u{202a}", "\x07", "\x1b]"] {
            assert_eq!(p.count(raw), 0, "raw control or bidi character");
        }
        let want = match args[0] {
            "ls" => "ev\\u{202e}il\r\n",
            "show" => "  k\\u{2066}\r\n",
            _ => "v\\u{202a}",
        };
        assert!(p.saw(want), "visible escape missing");
    }
}

// ------------------------------------------------------------ T-E2E-9

#[test]
fn t_e2e_9_rm_needs_the_exact_name_and_there_is_no_export() {
    let home = seeded();
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = open(&home);
    for wrong in ["", "y", "yes", "Site", "site "] {
        p.send("rm site\n");
        assert!(p.answer("Type the entry name to confirm deletion: ", wrong));
        assert!(p.expect("nothing was deleted"));
        assert!(p.expect(PROMPT));
    }
    run(&mut p, "rm missing");
    assert!(p.saw("pwv: no such entry"));
    for absent in ["export", "dump", "export --all", "save"] {
        let n = p.count("pwv: unknown command");
        run(&mut p, absent);
        assert_eq!(p.count("pwv: unknown command"), n + 1);
    }
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    p.send("rm site\n");
    assert!(p.answer("Type the entry name to confirm deletion: ", "site"));
    assert!(p.expect(PROMPT));
    quit(p);
    assert!(model(&home, PW).is_empty());
    for absent in ["export", "dump"] {
        let mut p = home.spawn(&[absent]);
        assert!(p.expect("pwv: unknown command"));
        assert_eq!(p.exit_code(), Some(1));
    }
}

// ------------------------------------------------------------ T-E2E-10

/// A canonical body as `printf` octal escapes.
fn body_escapes(m: &Model) -> String {
    let mut a = common::vaults::arena();
    let mut s = a.slots().expect("slots");
    common::vaults::write_body(m, &mut s.vault_a);
    octal(s.vault_a.expose())
}

fn octal(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:03o}")).collect()
}

fn entry(name: &str, value: &str) -> (String, Vec<(String, bool, String)>) {
    (
        name.to_owned(),
        vec![("password".into(), true, value.into())],
    )
}

/// `printf <escapes> | pwv import --from-stdin <args>`, unlocked.
fn import(home: &Home, escapes: &str, args: &[&str]) -> Pty {
    let mut all = vec!["import", "--from-stdin"];
    all.extend_from_slice(args);
    let mut p = Pty::spawn_piped(&format!("printf '{escapes}'"), home.command(&all));
    assert!(p.answer("Master password: ", PW));
    p
}

#[test]
fn t_e2e_10_import_valid_invalid_and_tty() {
    let home = seeded();
    let incoming = vec![
        entry("mail", "CANARY-e2e-imp-1"),
        entry("site", "CANARY-e2e-imp-2"),
    ];
    let valid = body_escapes(&incoming);
    // A name conflict aborts by default; nothing changes.
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = import(&home, &valid, &[]);
    assert!(p.expect("an entry with that name already exists"));
    assert_eq!(p.exit_code(), Some(1));
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    // Invalid input: precise refusal naming the constraint and the entry.
    let mut a = common::vaults::arena();
    let mut s = a.slots().expect("slots");
    common::vaults::write_body(&incoming, &mut s.vault_a);
    let mut bytes = s.vault_a.expose().to_vec();
    let at = bytes.windows(4).position(|w| w == b"mail").expect("name");
    bytes[at] = 0x01;
    for (escapes, want) in [
        (octal(&bytes), "import refused: "),
        (octal(&bytes[..100]), "import refused: "),
        (octal(b"not a body"), "import refused: "),
    ] {
        let mut p = import(&home, &escapes, &[]);
        assert!(p.expect(want));
        assert_eq!(p.exit_code(), Some(1));
        assert!(!p.saw("CANARY-e2e-imp"), "refusal printed content");
        assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    }
    let mut p = import(&home, &octal(&bytes), &[]);
    assert!(p.expect("(entry 0)"), "the refusal names the entry index");
    assert_eq!(p.exit_code(), Some(1));
    // An empty pipe (the producer failed) is refused before the master
    // password is asked (spec 12.2 step 2: read the pipe, then unlock).
    let mut p = Pty::spawn_piped("printf ''", home.command(&["import", "--from-stdin"]));
    assert!(p.expect("import refused: "));
    assert_eq!(p.exit_code(), Some(1));
    assert!(
        !p.saw("Master password"),
        "asked for a password for nothing"
    );
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    // Valid, with suffix: merged with one save.
    let mut p = import(&home, &valid, &["--on-conflict", "suffix"]);
    assert!(p.expect("Imported 2 entries"));
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw("CANARY-e2e-imp"), "import printed content");
    let m = model(&home, PW);
    let names: Vec<&str> = m.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(names, ["mail", "site", "site (imported)"]);
    assert_eq!(m[2].1[0].2, "CANARY-e2e-imp-2");
    // A terminal as stdin is refused, in one-shot mode and in the REPL;
    // in one-shot mode before the master password is asked (review
    // finding R-03: the refusal used to follow a full key derivation).
    let mut p = home.spawn(&["import", "--from-stdin"]);
    assert!(p.expect("import reads a canonical body from a pipe"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(
        !p.saw("Master password"),
        "asked for a password for nothing"
    );
    let mut p = home.spawn(&["import"]);
    assert!(p.expect("import reads a canonical body from a pipe"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(!p.saw("Master password"));
    // A regular file as stdin is refused too: "stdin must be a pipe"
    // (Section 12.2 step 1), so that plaintext need never be on disk.
    // Positive control: the same bytes through a pipe are imported below.
    let fresh = vec![entry("filed", "CANARY-e2e-imp-3")];
    let file = home.dir.path().join("body.bin");
    let mut a = common::vaults::arena();
    let mut s = a.slots().expect("slots");
    common::vaults::write_body(&fresh, &mut s.vault_a);
    common::pty::overwrite(&file, s.vault_a.expose());
    let cmd = home.command(&["import", "--from-stdin"]);
    let script = format!("exec \"$0\" \"$@\" < '{}'", file.display());
    let mut p = Pty::spawn_shell(&script, cmd);
    assert!(p.expect("import reads a canonical body from a pipe"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(!p.saw("Master password"));
    assert_eq!(model(&home, PW), m, "a regular file was imported");
    let mut p = import(&home, &body_escapes(&fresh), &[]);
    assert!(p.expect("Imported 1 entries"));
    assert_eq!(p.exit_code(), Some(0));
    let m = model(&home, PW);
    assert_eq!(m.len(), 4);
    let mut p = open(&home);
    run(&mut p, "import --from-stdin");
    assert!(p.saw("import reads a canonical body from a pipe"));
    run(&mut p, "import");
    quit(p);
    assert_eq!(model(&home, PW), m);
}

/// Since M8 `import` reads the pipe to its end before it asks for the
/// master password, because the producer of the pipe (the migration
/// script's `gpg`) asks for the legacy passphrase on the same terminal.
#[test]
fn t_e2e_10_import_reads_the_pipe_before_asking_for_the_master_password() {
    let home = seeded();
    let body = body_escapes(&vec![entry("mail", "CANARY-e2e-imp-3")]);
    // A producer that asks a question on the terminal first.
    let producer = format!(
        "{{ stty -echo; printf 'Legacy: ' > /dev/tty; read x < /dev/tty; stty echo; \
         [ \"$x\" = old-secret ] && printf '{body}'; }}"
    );
    let cmd = || home.command(&["import", "--from-stdin"]);
    let mut p = Pty::spawn_piped(&producer, cmd());
    assert!(p.expect("Legacy: "));
    // `pwv` started long ago; it must not have asked yet.
    std::thread::sleep(Duration::from_millis(500));
    assert!(!p.saw("Master password"), "two prompts at once");
    p.send("old-secret\n");
    assert!(p.answer("Master password: ", PW));
    assert!(p.expect("Imported 1 entries"));
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw("old-secret") && !p.saw("CANARY-e2e-imp"));
    // The producer gives up: no master password prompt at all.
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = Pty::spawn_piped(&producer, cmd());
    assert!(p.answer("Legacy: ", "wrong"));
    assert!(p.expect("import refused: the pipe delivered nothing"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(!p.saw("Master password"));
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    // A wrong master password after a good pipe: exit 2, nothing merged.
    let mut p = Pty::spawn_piped(&producer, cmd());
    assert!(p.answer("Legacy: ", "old-secret"));
    assert!(p.answer("Master password: ", PW2));
    assert_eq!(p.exit_code(), Some(2));
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
}

// ------------------------------------------------------------ T-E2E-11

#[test]
fn t_e2e_11_passwd_then_only_the_new_password_opens() {
    let home = seeded();
    let old_file = std::fs::read(home.vault()).expect("vault");
    let mut p = open(&home);
    // A wrong current password changes nothing.
    p.send("passwd\n");
    assert!(p.answer("Current master password: ", PW2));
    assert!(p.expect("wrong password or damaged vault"));
    assert!(p.expect(PROMPT));
    assert_eq!(std::fs::read(home.vault()).expect("vault"), old_file);
    p.send("passwd\n");
    assert!(p.answer("Current master password: ", PW));
    assert!(p.answer("[Y/n] ", "n"));
    assert!(p.answer("New master password: ", PW2));
    assert!(p.answer("Repeat: ", PW2));
    assert!(p.expect("Master password changed."));
    assert!(p.expect(PROMPT));
    // The session keeps working under the new key.
    p.send("set site note\n");
    hidden(&mut p, "after passwd");
    assert!(p.expect(PROMPT));
    quit(p);
    assert!(!{
        let mut q = open_with(&home, PW2);
        run(&mut q, "show site");
        let leaked = q.saw(PW) || q.saw(PW2);
        quit(q);
        leaked
    });
    let m = model(&home, PW2);
    assert_eq!(m[0].1.len(), 3);
    let mut old = home.spawn(&["ls"]);
    assert!(old.answer("Master password: ", PW));
    assert!(old.expect("wrong password or damaged vault"));
    assert_eq!(old.exit_code(), Some(2));
    // Salt and wrapped key were rotated.
    let new_file = std::fs::read(home.vault()).expect("vault");
    assert_ne!(old_file[44..76], new_file[44..76], "salt");
    assert_ne!(old_file[100..148], new_file[100..148], "wrapped DEK");
    assert_eq!(old_file[12..28], new_file[12..28], "vault ID kept");
}

/// Review finding R-11: after `passwd` the backups still open with the
/// old password. Without the flag a notice says so and they stay; with
/// `--purge-backups` they are deleted once the new vault is saved.
#[test]
fn passwd_notice_and_purge_backups() {
    let home = seeded();
    let dir = home.vault().parent().expect("dir").to_owned();
    let backups = |dir: &std::path::Path| {
        common::pty::listing(dir)
            .into_iter()
            .filter(|n| n.starts_with("vault.pwv."))
            .filter(|n| n.as_bytes().last().is_some_and(u8::is_ascii_digit))
            .count()
    };
    let change = |p: &mut Pty, from: &str, to: &str, flag: &str| {
        p.send(&format!("passwd {flag}\n"));
        assert!(p.answer("Current master password: ", from));
        assert!(p.answer("[Y/n] ", "n"));
        assert!(p.answer("New master password: ", to));
        assert!(p.answer("Repeat: ", to));
        assert!(p.expect("Master password changed."));
    };
    let mut p = open(&home);
    change(&mut p, PW, PW2, "");
    assert!(p.expect("still open with the old password"));
    assert!(p.expect(PROMPT));
    let n = backups(&dir);
    assert!(n >= 1, "backups kept without the flag");
    let old = std::fs::read(dir.join("vault.pwv.1")).expect(".1");
    assert!(
        common::vaults::unlock_model(&old, PW.as_bytes()).is_ok(),
        "control"
    );
    change(&mut p, PW2, PW, "--purge-backups");
    assert!(p.expect("Backups deleted."));
    assert!(p.expect(PROMPT));
    assert_eq!(backups(&dir), 0, "backups left after --purge-backups");
    quit(p);
    assert_eq!(model(&home, PW)[0].0, "site", "the vault itself is intact");
}

/// Review finding R-12: `passwd` checks the KDF parameters before it asks
/// for anything or derives a key; and the Section 5.4 notice that the KDF
/// memory was not locked is printed also when the password proves wrong.
#[test]
fn passwd_checks_parameters_first_and_kdf_notice_on_failure() {
    let home = seeded();
    let mut p = open(&home);
    p.send("passwd --kdf-time 1\n");
    assert!(p.expect("KDF parameters out of range"));
    assert!(p.expect(PROMPT));
    assert!(!p.saw("Current master password"), "asked before checking");
    quit(p);
    // At most 4 MiB lockable (lowered only, never raised): enough for the
    // arena, which the harness already locks, not for the 64 MiB KDF region.
    let notice = "the key-derivation memory could not be locked";
    let sh = "l=$(ulimit -l); { [ \"$l\" = unlimited ] || [ \"$l\" -gt 4096 ]; } && ulimit -l 4096; \
              exec \"$0\" \"$@\"";
    for (pw, code) in [(PW, 0), (PW2, 2)] {
        let mut p = Pty::spawn_shell(sh, home.command(&["ls"]));
        assert!(p.answer("Master password: ", pw));
        assert!(p.expect(notice), "no notice (exit code {code})");
        assert_eq!(p.exit_code(), Some(code));
    }
}

// ------------------------------------------------------------ T-E2E-12

#[test]
#[allow(
    clippy::disallowed_methods,
    reason = "tests spawn children; Section 5.7 binds the binary only"
)]
fn t_e2e_12_no_terminal_is_exit_4() {
    use std::process::{Command, Stdio};
    let home = seeded();
    // No controlling terminal at all (setsid), stdin and stdout redirected.
    for args in [&["ls"][..], &[], &["doctor"], &["import", "--from-stdin"]] {
        let mut cmd = Command::new("setsid");
        cmd.arg("--wait").arg(env!("CARGO_BIN_EXE_pwv")).args(args);
        home.env(&mut cmd);
        let out = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("setsid");
        assert_eq!(out.status.code(), Some(4));
        assert!(out.stdout.is_empty(), "nothing on fd 1");
    }
    // A terminal exists, but stdin is redirected: refused for everything
    // except `import --from-stdin`.
    for args in [&["ls"][..], &[], &["init"], &["import"]] {
        let mut p = Pty::spawn_piped("true", home.command(args));
        assert!(p.expect("standard input must be a terminal"));
        assert_eq!(p.exit_code(), Some(4));
        assert!(!p.saw("Master password"));
    }
}

// ------------------------------------------------------------ T-E2E-13

/// The question before `set` replaces `site`'s `password`.
const REPLACE_PASSWORD: &str = "Replace the value of \"password\" in \"site\"? [y/N] ";

/// T-E2E-13: `add` and `set` read every value hidden, twice, whatever its
/// key. A mismatch is refused and asked again: `add` asks for the field
/// again; `set` changes nothing.
#[test]
fn t_e2e_13_every_value_is_read_hidden_twice() {
    let home = seeded();
    let mut p = open(&home);
    let saved = termios(&p);
    p.send("add acct\n");
    for (key, answer, value) in [
        ("username", "", "CANARY-e2e13-username"),
        ("url", "hidden", "CANARY-e2e13-url"),
        ("note", "", "CANARY-e2e13-note"),
    ] {
        assert!(p.answer("Field key (. to finish): ", key));
        assert!(p.answer(HOW, answer));
        assert!(p.expect("Value: "));
        assert_ne!(termios(&p), saved, "{key}: echo on at the value prompt");
        p.send(value);
        p.send("\n");
        assert!(p.expect("Again: "));
        assert_ne!(termios(&p), saved, "{key}: echo on at the repeat prompt");
        if key == "url" {
            p.send("CANARY-e2e13-other\n");
            assert!(p.expect("pwv: the two entries differ; nothing was changed"));
            assert!(p.answer("Field key (. to finish): ", key));
            assert!(p.answer(HOW, answer));
            hidden(&mut p, value);
        } else {
            p.send(value);
            p.send("\n");
        }
    }
    assert!(p.answer("Field key (. to finish): ", "."));
    assert!(p.expect(PROMPT));
    assert_eq!(termios(&p), saved, "echo restored after the values");
    // `set` of a new field: no question, the value hidden, twice.
    p.send("set acct email\n");
    hidden(&mut p, "CANARY-e2e13-email");
    assert!(p.expect(PROMPT));
    p.send("set acct pin\n");
    assert!(p.answer("Value: ", "CANARY-e2e13-pin-1"));
    assert!(p.answer("Again: ", "CANARY-e2e13-pin-2"));
    assert!(p.expect("pwv: the two entries differ; nothing was changed"));
    assert!(p.expect(PROMPT));
    assert_eq!(
        p.count("Replace the value"),
        0,
        "a new field needs no question"
    );
    assert_eq!(p.count("CANARY"), 0, "a value was echoed");
    quit(p);
    let m = model(&home, PW);
    let acct = &m.iter().find(|e| e.0 == "acct").expect("acct").1;
    let f = |k: &str, v: &str| (k.to_owned(), true, v.to_owned());
    assert_eq!(
        acct,
        &vec![
            f("username", "CANARY-e2e13-username"),
            f("url", "CANARY-e2e13-url"),
            f("note", "CANARY-e2e13-note"),
            f("email", "CANARY-e2e13-email"),
        ]
    );
}

/// T-E2E-13: replacing an existing value always asks first, for every key
/// and for `--gen`; the question names the stored key and the entry,
/// escaped. Other field changes keep their own rules.
#[test]
fn t_e2e_13_replacing_any_value_always_asks_first() {
    let home = seeded();
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = open(&home);
    for no in ["", "n", "no", "Y please"] {
        p.send("set site USER\n");
        assert!(p.answer("Replace the value of \"user\" in \"site\"? [y/N] ", no));
        assert!(p.expect("pwv: not confirmed; nothing was changed"));
        assert!(p.expect(PROMPT));
    }
    p.send("set site password --gen --len 20\n");
    assert!(p.answer(REPLACE_PASSWORD, "n"));
    assert!(p.expect("pwv: not confirmed; nothing was changed"));
    assert!(p.expect(PROMPT));
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    p.send("set site USER\n");
    assert!(p.answer("Replace the value of \"user\" in \"site\"? [y/N] ", "y"));
    hidden(&mut p, "carol");
    assert!(p.expect(PROMPT));
    p.send("set site password --gen --len 20\n");
    assert!(p.answer(REPLACE_PASSWORD, "yes"));
    assert!(p.expect(PROMPT));
    // The question writes the name and the key through the sanitiser.
    add(&mut p, "ev\u{202e}il", &[("k\u{2066}", "v")]);
    p.send("set ev\u{202e}il k\u{2066}\n");
    assert!(p.answer(
        "Replace the value of \"k\\u{2066}\" in \"ev\\u{202e}il\"? [y/N] ",
        "n"
    ));
    assert!(p.expect(PROMPT));
    // `unset` asks, naming the stored key and the entry; `mv` and
    // `mvfield` ask none.
    p.send("unset site USER\n");
    assert!(p.answer("Remove \"user\" from \"site\"? [y/N] ", "n"));
    assert!(p.expect(PROMPT));
    run(&mut p, "mvfield site password Passphrase");
    run(&mut p, "mvfield site user Passphrase");
    assert!(p.saw("the entry already has a field with that key"));
    run(&mut p, "mv site site2");
    quit(p);
    let m = model(&home, PW);
    let site = &m.iter().find(|e| e.0 == "site2").expect("site2").1;
    assert_eq!(site.len(), 2);
    assert_eq!(site[0], ("user".into(), true, "carol".into()));
    assert_eq!((site[1].0.as_str(), site[1].1), ("Passphrase", true));
    assert_eq!(site[1].2.len(), 20, "the generated value was stored");
    let evil = &m.iter().find(|e| e.0 == "ev\u{202e}il").expect("evil").1;
    assert_eq!(evil, &vec![("k\u{2066}".into(), true, "v".into())]);
}

/// T-E2E-13: the removed `typed` answer and `--sensitive` and `--plain`
/// options are refused, and so is `copy` without a field (the usage
/// error), in a session and one-shot, before any prompt.
#[test]
fn t_e2e_13_removed_options_and_copy_without_a_field_are_refused() {
    let home = seeded();
    let before = std::fs::read(home.vault()).expect("vault");
    let mut p = open(&home);
    for line in [
        "set site note --sensitive",
        "set site note --plain",
        "set site password --gen --sensitive",
        "set site note --plain --sensitive",
    ] {
        run(&mut p, line);
    }
    assert_eq!(p.count("pwv: unknown option for this command"), 4);
    run(&mut p, "copy site");
    assert!(p.saw("pwv: missing argument"));
    assert_eq!(p.count("Again: "), 0, "a value was asked for");
    quit(p);
    assert_eq!(std::fs::read(home.vault()).expect("vault"), before);
    for (args, want) in [
        (&["copy", "site"][..], "pwv: missing argument"),
        (
            &["set", "site", "note", "--plain"],
            "pwv: unknown option for this command",
        ),
        (
            &["set", "site", "note", "--sensitive"],
            "pwv: unknown option for this command",
        ),
    ] {
        let mut p = home.spawn(args);
        assert!(p.expect(want));
        assert_eq!(p.exit_code(), Some(1));
        assert!(!p.saw("Master password"), "refused before the prompt");
    }
    // In `add`, `typed` is an unknown answer; the field is asked again.
    let mut p = open(&home);
    p.send("add shop\n");
    assert!(p.answer("Field key (. to finish): ", "user"));
    assert!(p.answer(HOW, "typed"));
    assert!(p.expect("pwv: answer hidden or gen [options]"));
    assert!(p.answer("Field key (. to finish): ", "user"));
    assert!(p.answer(HOW, ""));
    hidden(&mut p, "bob");
    assert!(p.answer("Field key (. to finish): ", "."));
    assert!(p.expect(PROMPT));
    quit(p);
    let m = model(&home, PW);
    let shop = &m.iter().find(|e| e.0 == "shop").expect("shop").1;
    assert_eq!(shop, &vec![("user".into(), true, "bob".into())]);
}

// ------------------------------------------------------------ T-E2E-14

/// What `line` printed in session `p`: the text between its echo and the
/// next prompt. May hold content: compare it, never print it.
///
/// Read from the cursor on, not with [`Pty::between`], which searches the
/// whole screen from its start: a command typed twice in one session
/// (`show -c <code>` before and after a change) would otherwise yield the
/// first run's output again.
fn output_of(p: &mut Pty, line: &str) -> String {
    p.send(line);
    p.send("\n");
    assert!(p.expect(&format!("{line}\r\n")), "the command's echo");
    p.upto(PROMPT).expect("command output")
}

/// What a one-shot `pwv <args>` printed after the master password, and
/// its exit code. A copy that is waiting for Enter gets it.
fn one_shot(home: &Home, args: &[&str]) -> (Vec<u8>, Option<i32>) {
    let mut p = home.spawn(args);
    assert!(p.answer("Master password: ", PW));
    // With a clipboard, a one-shot copy waits for Enter; without one, it
    // exits at once, and `expect` returns false when the process ends.
    if (args[0] == "copy" || args[0] == "cp") && p.expect("(Enter to clear now).") {
        p.send("\n");
    }
    let code = p.exit_code();
    (p.tail_after("Master password: "), code)
}

/// Fixed texts whose presence in a one-shot result may be printed: they
/// name the outcome, never content (rule 9).
const OUTCOMES: [&str; 6] = [
    "Copied \"",
    "(Enter to clear now).\r\n\r\n",
    "pwv: the clipboard is not available",
    "pwv: no such",
    "pwv: missing argument",
    "internal error",
];

/// A printable, secret-free description of a one-shot result: its exit
/// code and which of [`OUTCOMES`] it contains.
fn outcome(r: &(Vec<u8>, Option<i32>)) -> String {
    let text = String::from_utf8_lossy(&r.0);
    let seen: Vec<&str> = OUTCOMES.into_iter().filter(|o| text.contains(o)).collect();
    format!("exit {:?}, {seen:?}", r.1)
}

/// One-shot `alias` and `name` give the same result. A copy uses the one
/// X display that every test of this crate shares in parallel, so a pair
/// that copies may differ for a reason outside pwv; it is run up to three
/// times. A real difference between an alias and its command does not
/// depend on the display and fails every time.
fn same_one_shot(home: &Home, alias: &[&str], name: &[&str]) {
    let tries = if name[0] == "copy" { 3 } else { 1 };
    let mut seen = Vec::new();
    for _ in 0..tries {
        let (a, b) = (one_shot(home, alias), one_shot(home, name));
        assert!(a.1.is_some(), "one-shot `{}` did not exit", alias[0]);
        if a == b {
            return;
        }
        seen.push(format!("{} / {}", outcome(&a), outcome(&b)));
    }
    panic!(
        "one-shot `{}` differs from `{}`: {seen:?}",
        alias[0], name[0]
    );
}

/// T-E2E-14 (aliases): `cat` behaves exactly as `show`, and `cp` exactly
/// as `copy`: the same output, errors, and exit codes, in a session and
/// one-shot; `help` names both aliases.
#[test]
fn t_e2e_14_cp_and_cat_behave_like_copy_and_show() {
    let home = seeded();
    let mut p = open(&home);
    for (alias, name, args) in [
        ("cat", "show", "site"),
        ("cat", "show", "missing"),
        ("cat", "show", ""),
        ("cat", "show", "site extra"),
        ("cp", "copy", "site password"),
        ("cp", "copy", "site nofield"),
        ("cp", "copy", "missing password"),
        ("cp", "copy", "site"),
    ] {
        let a = output_of(&mut p, format!("{alias} {args}").trim_end());
        let b = output_of(&mut p, format!("{name} {args}").trim_end());
        assert!(a == b, "`{alias} {args}` differs from `{name} {args}`");
        assert!(!a.contains("unknown command"), "`{alias}` is not a command");
    }
    let out = output_of(&mut p, "cat site");
    assert!(
        strip_codes(&out) == "site\r\n  user\r\n  password\r\n",
        "cat prints the keys"
    );
    assert_eq!(p.count("CANARY"), 0, "a value reached the terminal");
    quit(p);
    for (alias, name) in [
        (&["cat", "site"][..], &["show", "site"][..]),
        (&["cat", "missing"], &["show", "missing"]),
        (&["cp", "site", "password"], &["copy", "site", "password"]),
        (&["cp", "site", "nofield"], &["copy", "site", "nofield"]),
    ] {
        same_one_shot(&home, alias, name);
    }
    // Refused before any prompt, with the same message.
    let mut p = home.spawn(&["cp", "site"]);
    assert!(p.expect("pwv: missing argument"));
    assert_eq!(p.exit_code(), Some(1));
    assert!(!p.saw("Master password"));
    let mut p = home.spawn(&["help"]);
    assert!(through_pages(&mut p, "copy (cp) <name> <field>"));
    assert!(through_pages(&mut p, help_end()));
    assert_eq!(p.exit_code(), Some(0));
    assert!(p.saw("show (cat) <name>"));
}

// ------------------------------------------------------------ T-E2E-15

/// The pager's prompt (Section 9.3, "Paging").
const MORE: &str = "-- more (Enter: next page, q: stop) --";
/// The last line of `help`'s text, the manual (`src/help.txt`).
fn help_end() -> &'static str {
    pwv::cli::HELP.lines().last().expect("the manual has lines")
}

/// Waits for `end`, pressing Enter at every pager pause on the way.
fn through_pages(p: &mut Pty, end: &str) -> bool {
    loop {
        match p.expect_any(&[MORE, end]) {
            Some(0) => p.send("\n"),
            found => return found.is_some(),
        }
    }
}

/// Presses Enter at every pause of a one-shot `help` up to its last line,
/// then returns what it wrote from its first line to its last, without
/// the pager's prompts and the echoed Enters, with LF line ends. Needs
/// styling off (`TERM=dumb`, as `Home` sets). `None` if it did not arrive.
fn paged_help(p: &mut Pty) -> Option<String> {
    if !through_pages(p, help_end()) {
        return None;
    }
    let first = pwv::cli::HELP.lines().next()?;
    let tail = String::from_utf8(p.tail_after(&format!("{first}\r\n"))).ok()?;
    let text = format!("{first}\n{tail}")
        .replace(&format!("{MORE}\r\n"), "")
        .replace("\r\n", "\n");
    let end = text.rfind(help_end())? + help_end().len();
    Some(text[..end].to_owned())
}

/// `None` if `got` is the manual (without its final line end), else the
/// first line (from 1) where it differs: a check that prints no screen.
fn help_differs(got: Option<&str>) -> Option<usize> {
    let want = pwv::cli::HELP.trim_end();
    let got = got?;
    let same = got.lines().zip(want.lines()).take_while(|(a, b)| a == b);
    (got != want).then(|| same.count() + 1)
}

/// The lines of the manual on the first page of a `rows` x `cols`
/// terminal (Section 9.3, "Paging": `rows - 1` display rows), as the
/// terminal receives them.
fn first_help_page(rows: usize, cols: usize) -> String {
    let mut used = 0;
    let mut page = String::new();
    for line in pwv::cli::HELP.lines() {
        used += line.len().div_ceil(cols).max(1);
        if used > rows - 1 {
            break;
        }
        page.push_str(line);
        page.push_str("\r\n");
    }
    page
}

/// `text` without the line a `memtest` build writes to standard error,
/// which is the terminal, when it creates the arena: before any output of
/// the command (Section 5.8). Other builds never write it, so `text` is
/// then returned whole.
fn without_arena_report(text: &str) -> &str {
    match text.strip_prefix("PWV_MEMTEST arena ") {
        Some(rest) if cfg!(feature = "memtest") => rest.split_once("\r\n").map_or(text, |r| r.1),
        _ => text,
    }
}

/// `<prefix>01` to `<prefix><n>`.
fn numbered(prefix: &str, n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("{prefix}{i:02}")).collect()
}

/// Each of `names` on a line of its own, as the terminal shows it.
fn lines(names: &[String]) -> String {
    names.iter().map(|n| format!("{n}\r\n")).collect()
}

/// Display rows of `text` on a terminal `cols` wide.
fn rows(text: &str, cols: usize) -> usize {
    text.split_terminator("\r\n")
        .map(|l| l.chars().count().div_ceil(cols).max(1))
        .sum()
}

/// A home whose vault holds the entries of `m`, imported in one pipe.
fn holding(mut m: Model) -> Home {
    m.sort();
    let home = Home::new();
    init(&home);
    let mut p = import(&home, &body_escapes(&m), &[]);
    assert!(p.expect(&format!("Imported {} entries", m.len())));
    assert_eq!(p.exit_code(), Some(0));
    home
}

/// [`Pty::upto`], with the session code columns removed.
fn plain(p: &mut Pty, needle: &str) -> Option<String> {
    p.upto(needle).map(|t| strip_codes(&t))
}

/// The REPL on a terminal of `rows` x `cols`, unlocked.
fn open_sized(home: &Home, rows: u16, cols: u16) -> Pty {
    let mut p = home.spawn_sized::<&str>(&[], rows, cols);
    assert!(p.answer("Master password: ", PW), "no password prompt");
    assert!(p.expect(PROMPT), "no REPL prompt");
    p
}

/// T-E2E-15 (a), (b), (c), (f): on 10 rows of 40 columns, pages of nine
/// display rows; Enter shows the next page, `q` stops; a long name counts
/// its wrapped rows (with the 5 columns of its code: 105); output that
/// fits never pauses; a resize applies to the next command. `show` pages
/// as `ls` does.
#[test]
fn t_e2e_15_ls_and_show_page_by_display_rows() {
    let e = numbered("e", 30);
    let x = numbered("x", 9);
    // 100 characters: three rows of 40. Sorts before `x01`.
    let long = format!("x00{}", "a".repeat(97));
    let keys = numbered("k", 12);
    let mut m: Model = e.iter().chain(&x).map(|n| entry(n, "v")).collect();
    m.push(entry(&long, "v"));
    m.push((
        "s".to_owned(),
        keys.iter()
            .map(|k| (k.clone(), true, "v".to_owned()))
            .collect(),
    ));
    let home = holding(m);
    let mut p = open_sized(&home, 10, 40);
    // (a) 30 entries: 9 + 9 + 9, then the last 3 without a pause.
    p.send("ls e\n");
    assert_eq!(
        plain(&mut p, MORE),
        Some(format!("ls e\r\n{}", lines(&e[..9])))
    );
    p.send("\n");
    assert_eq!(
        plain(&mut p, MORE),
        Some(format!("\r\n{}", lines(&e[9..18])))
    );
    p.send("\n");
    assert_eq!(
        plain(&mut p, MORE),
        Some(format!("\r\n{}", lines(&e[18..27])))
    );
    p.send("\n");
    assert_eq!(
        plain(&mut p, PROMPT),
        Some(format!("\r\n{}", lines(&e[27..])))
    );
    // `q` (also ` Q `) stops at once: the next thing written is the prompt.
    for answer in ["q", " Q "] {
        p.send("ls e\n");
        assert_eq!(
            plain(&mut p, MORE),
            Some(format!("ls e\r\n{}", lines(&e[..9])))
        );
        p.send(&format!("{answer}\n"));
        assert_eq!(plain(&mut p, PROMPT), Some(format!("{answer}\r\n")));
    }
    // (b) The long name takes three rows: it and six more fill the page.
    p.send("ls x\n");
    assert_eq!(
        plain(&mut p, MORE),
        Some(format!("ls x\r\n{long}\r\n{}", lines(&x[..6])))
    );
    p.send("\n");
    assert_eq!(
        plain(&mut p, PROMPT),
        Some(format!("\r\n{}", lines(&x[6..])))
    );
    // (c) Exactly nine rows: no pause.
    p.send("ls e0\n");
    assert_eq!(
        plain(&mut p, PROMPT),
        Some(format!("ls e0\r\n{}", lines(&e[..9])))
    );
    // `show`: the name, then one row per key.
    let indented: Vec<String> = keys.iter().map(|k| format!("  {k}")).collect();
    p.send("show s\n");
    assert_eq!(
        plain(&mut p, MORE),
        Some(format!("show s\r\ns\r\n{}", lines(&indented[..8])))
    );
    p.send("\n");
    assert_eq!(
        plain(&mut p, PROMPT),
        Some(format!("\r\n{}", lines(&indented[8..])))
    );
    // (f) Resized to 20 rows: pages of 19.
    p.resize(20, 40);
    p.send("ls e\n");
    assert_eq!(
        plain(&mut p, MORE),
        Some(format!("ls e\r\n{}", lines(&e[..19])))
    );
    p.send("\n");
    assert_eq!(
        plain(&mut p, PROMPT),
        Some(format!("\r\n{}", lines(&e[19..])))
    );
    quit(p);
}

/// T-E2E-15 (e), (h): SIGINT at the pause cancels the command; the answer
/// is read into the `Page` slot, so `Input` still holds the running
/// command: its pattern keeps filtering after every answer. An answer
/// that is not UTF-8 is rejected and asked again.
#[test]
fn t_e2e_15_sigint_and_rejected_answers_at_the_pause() {
    let e = numbered("e", 30);
    let x = numbered("x", 9);
    let home = holding(e.iter().chain(&x).map(|n| entry(n, "v")).collect());
    let mut p = open_sized(&home, 10, 40);
    // (e) Back at the prompt, nothing more listed.
    p.send("ls e\n");
    assert!(p.expect(MORE));
    p.signal(Signal::SIGINT);
    let rest = plain(&mut p, PROMPT).expect("a prompt after SIGINT");
    assert!(rest.contains("pwv: cancelled"), "SIGINT at the pause");
    assert!(!rest.contains("e10"), "listed after SIGINT");
    // (h) A line of 5,000 characters. The kernel passes a canonical line
    // of at most 4,095 bytes and the newline, which fill the 4 KiB slot;
    // should a kernel pass more, the answer is drained and rejected, and
    // asked again. Either way, none of it is run as a command.
    p.send("ls e\n");
    assert!(p.expect(MORE));
    p.send(&"a".repeat(5000));
    p.send("\n");
    let mut page = plain(&mut p, MORE).expect("the second page");
    if page.contains("pwv: input too long; nothing was used") {
        p.send("\n");
        page = plain(&mut p, MORE).expect("the second page");
    }
    assert!(page.ends_with(&lines(&e[9..18])), "the second page");
    // Not UTF-8: the fixed message, and the same pause again.
    p.send_bytes(b"\xff\n");
    let again = plain(&mut p, MORE).expect("asked again");
    assert!(
        again.ends_with("\r\npwv: input is not valid UTF-8; nothing was used\r\n"),
        "rejected"
    );
    assert!(!again.contains("e19"), "the page moved on");
    p.send("\n");
    let page = plain(&mut p, MORE).expect("the third page");
    assert!(page.ends_with(&lines(&e[18..27])), "the third page");
    p.send("\n");
    assert_eq!(
        plain(&mut p, PROMPT),
        Some(format!("\r\n{}", lines(&e[27..])))
    );
    assert!(!p.saw("  x0"), "the pattern was lost");
    assert!(!p.saw("unknown command"), "an answer ran as a command");
    quit(p);
}

/// T-E2E-15 (g): `help` and `doctor` are paged, one-shot and in a session;
/// `q` ends a one-shot command with exit code 0, also `doctor` whatever
/// its checks found. With styling, the prompt is dim and erased once
/// answered.
#[test]
fn t_e2e_15_help_and_doctor_are_paged() {
    let home = Home::new();
    let mut p = home.spawn_sized(&["help"], 10, 40);
    let first = p.upto(MORE).expect("help pauses");
    let first = without_arena_report(&first);
    assert!(first == first_help_page(10, 40), "the first page");
    assert!(rows(first, 40) <= 9, "more than a page before the pause");
    p.send("q\n");
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw(help_end()), "written after q");
    // Enter through every page: the whole text, then exit 0.
    let mut p = home.spawn_sized(&["help"], 10, 40);
    let got = paged_help(&mut p);
    assert!(got.is_some(), "the manual did not arrive");
    assert_eq!(help_differs(got.as_deref()), None, "the whole manual");
    assert_eq!(p.exit_code(), Some(0));
    // With styling: the prompt is dim, and erased once answered (the
    // line above the cursor, after the echoed Enter). `NO_COLOR` turns
    // both off.
    let mut cmd = home.command(&["help"]);
    cmd.env("TERM", "xterm");
    let mut p = Pty::spawn_sized(cmd, 10, 40);
    assert!(p.expect(&format!("\x1b[2m{MORE}\x1b[0m")), "dim prompt");
    p.send("\n");
    assert_eq!(
        p.upto("  ").as_deref(),
        Some("\r\n\x1b[1A\x1b[2K"),
        "erased"
    );
    p.send("q\n");
    assert_eq!(p.exit_code(), Some(0));
    let mut cmd = home.command(&["help"]);
    cmd.env("TERM", "xterm").env("NO_COLOR", "1");
    let mut p = Pty::spawn_sized(cmd, 10, 40);
    assert!(!p.upto(MORE).expect("help pauses").contains('\x1b'));
    p.send("\n");
    assert!(!p.upto(MORE).expect("help pauses").contains('\x1b'));
    p.send("q\n");
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw("\x1b"), "styling despite NO_COLOR");
    // Eight checks on pages of four rows.
    let mut p = home.spawn_sized(&["doctor"], 5, 40);
    let first = p.upto(MORE).expect("doctor pauses");
    assert!(first.contains("Arena lockable"), "the first check");
    p.send("q\n");
    assert_eq!(p.exit_code(), Some(0), "q ends doctor successfully");
    assert!(!p.saw("Clipboard history"), "written after q");
    // In a session.
    let home = seeded();
    let mut p = open_sized(&home, 5, 40);
    for line in ["help", "doctor"] {
        p.send(&format!("{line}\n"));
        assert!(p.expect(MORE), "{line} pauses");
        p.send("q\n");
        assert_eq!(p.upto(PROMPT).as_deref(), Some("q\r\n"), "{line}");
    }
    quit(p);
}

// ------------------------------------------------------- T-E2E-16, -17

/// The fixed message for a malformed selector.
const BAD: &str = "pwv: expected a code such as abc, or abc.12 for a field";

/// A code of `ls` that no entry has: every code differs from them.
fn unused_code(ls: &[(String, String)]) -> String {
    let all = (b'a'..=b'z').flat_map(|a| (b'a'..=b'z').map(move |b| [a, b, b'q']));
    let free = all.map(|c| String::from_utf8(c.to_vec()).expect("ascii"));
    free.into_iter()
        .find(|c| ls.iter().all(|e| e.0 != *c))
        .expect("a free code")
}

/// T-E2E-16: in a session, `ls` and `show` print codes; `show -c`,
/// `reveal -c`, `set -c` (both forms), `unset -c`, `mv -c` (the code is
/// kept and stays valid), `mvfield -c` (the number is kept), and `rm -c`
/// (the exact name is still required; afterwards the code is unknown).
/// Codes in upper case are accepted. A malformed selector gives the fixed
/// message without echoing it; unknown codes and numbers their own.
/// `show abc` addresses the entry named `abc`; `show -- -c` the entry
/// named `-c`. (`copy -c`: `tests/clip.rs`, on X11.)
#[test]
fn t_e2e_16_codes_select_entries_and_fields_in_a_session() {
    let home = seeded();
    let mut p = open(&home);
    add(&mut p, "abc", &[("key", "CANARY-e2e16-abc")]);
    let added = p
        .between("Added \"abc\" as ", ".\r\n")
        .expect("add names the code");
    add(&mut p, "-- -c", &[]);
    let ls = listed(&mut p, "ls");
    let names: Vec<&str> = ls.iter().map(|e| e.1.as_str()).collect();
    assert_eq!(names, ["-c", "abc", "site"]);
    assert_eq!(ls[1].0, added, "the code `add` printed");
    let codes: BTreeSet<&str> = ls.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(codes.len(), 3, "distinct codes");
    let (abc, site) = (ls[1].0.clone(), ls[2].0.clone());
    // `show -c`, in either case, prints what `show <name>` prints.
    let by_name = output_of(&mut p, "show site");
    assert_eq!(output_of(&mut p, &format!("show -c {site}")), by_name);
    let upper = site.to_uppercase();
    assert_eq!(output_of(&mut p, &format!("cat -c {upper}")), by_name);
    let (code, name, fields) = shown(&mut p, "show site");
    assert!(code == site && name == "site");
    let keys: Vec<&str> = fields.iter().map(|f| f.1.as_str()).collect();
    assert_eq!(keys, ["user", "password"]);
    assert_ne!(fields[0].0, fields[1].0, "distinct numbers");
    let (user, pw) = (fields[0].0.clone(), fields[1].0.clone());
    // Without `-c`, `abc` and `-c` are names.
    assert_eq!(shown(&mut p, "show abc").1, "abc");
    assert_eq!(shown(&mut p, "show -- -c").1, "-c");
    // `reveal -c <code>.<nn>`.
    p.send(&format!("reveal -c {site}.{pw}\n"));
    assert!(p.expect("CANARY-e2e-pw-1"), "the value");
    assert!(p.answer("Press Enter to clear the screen. ", ""));
    assert!(p.expect(PROMPT));
    // `set -c <code>.<nn>` replaces, asking with the stored key and name;
    // `set -c <code> <field>` creates, or replaces a key in any case.
    p.send(&format!("set -c {site}.{user}\n"));
    assert!(p.answer("Replace the value of \"user\" in \"site\"? [y/N] ", "y"));
    hidden(&mut p, "bob");
    assert!(p.expect(PROMPT));
    p.send(&format!("set -c {site} note\n"));
    hidden(&mut p, "n1");
    assert!(p.expect(PROMPT));
    p.send(&format!("set -c {} PASSWORD\n", site.to_uppercase()));
    assert!(p.answer("Replace the value of \"password\" in \"site\"? [y/N] ", "n"));
    assert!(p.expect(PROMPT));
    let (_, _, fields) = shown(&mut p, &format!("show -c {site}"));
    let keys: Vec<&str> = fields.iter().map(|f| f.1.as_str()).collect();
    assert_eq!(keys, ["user", "password", "note"]);
    assert!(fields[0].0 == user && fields[1].0 == pw, "numbers kept");
    let note = fields[2].0.clone();
    assert!(note != user && note != pw, "a fresh number");
    // `mvfield -c` keeps the number.
    run(&mut p, &format!("mvfield -c {site}.{user} login"));
    let (_, _, fields) = shown(&mut p, &format!("show -c {site}"));
    assert_eq!(
        (fields[0].0.as_str(), fields[0].1.as_str()),
        (user.as_str(), "login")
    );
    // `unset -c` asks, naming the stored key and the entry; the number is
    // then unknown.
    p.send(&format!("unset -c {site}.{note}\n"));
    assert!(p.answer("Remove \"note\" from \"site\"? [y/N] ", "y"));
    assert!(p.expect(PROMPT));
    let out = output_of(&mut p, &format!("reveal -c {site}.{note}"));
    assert!(out.contains("pwv: that entry has no field with that number"));
    // `mv -c` keeps the code, which still selects the entry.
    run(&mut p, &format!("mv -c {site} \"web site\""));
    let (code, name, _) = shown(&mut p, &format!("show -c {site}"));
    assert!(code == site && name == "web site", "mv kept the code");
    // `rm -c` still asks for the exact name; then the code is unknown.
    p.send(&format!("rm -c {abc}\n"));
    assert!(p.answer("Type the entry name to confirm deletion: ", "ABC"));
    assert!(p.expect("the name does not match; nothing was deleted"));
    assert!(p.expect(PROMPT));
    p.send(&format!("rm -c {abc}\n"));
    assert!(p.answer("Type the entry name to confirm deletion: ", "abc"));
    assert!(p.expect(PROMPT));
    let out = output_of(&mut p, &format!("show -c {abc}"));
    assert!(out.contains("pwv: no entry has that code in this session"));
    // Selectors of the wrong form, and unknown codes. The message never
    // echoes the token.
    let free = unused_code(&ls);
    for (line, want, token) in [
        ("show -c zz9".to_owned(), BAD, "zz9"),
        ("show -c abcd".to_owned(), BAD, "abcd"),
        (format!("show -c {site}.{pw}"), BAD, ""),
        (format!("copy -c {site}"), BAD, ""),
        (format!("reveal -c {site}.1"), BAD, ""),
        (format!("unset -c {site}"), BAD, ""),
        (format!("mvfield -c {site} x"), BAD, ""),
        (format!("rm -c {site}.{pw}"), BAD, ""),
        (
            format!("set -c {site}.{pw} extra"),
            "pwv: too many arguments",
            "",
        ),
        (
            format!("show -c {free}"),
            "pwv: no entry has that code in this session",
            "",
        ),
        (
            format!("copy -c {free}.{pw}"),
            "pwv: no entry has that code in this session",
            "",
        ),
        (
            format!("mv -c {free} x"),
            "pwv: no entry has that code in this session",
            "",
        ),
        (
            format!("reveal -c {site}.{note}"),
            "pwv: that entry has no field with that number",
            "",
        ),
    ] {
        let out = output_of(&mut p, &line);
        assert!(out.starts_with(want), "{line}: {want}");
        if !token.is_empty() {
            assert!(!out.contains(token), "{line}: the token was echoed");
        }
    }
    // `help` names the `-c` forms.
    p.send("help\n");
    assert!(through_pages(&mut p, "show (cat) -c <code>"));
    assert!(through_pages(&mut p, "copy (cp) -c <code>.<nn>"));
    // The manual's examples contain `pwv> `: the prompt follows its end.
    assert!(through_pages(&mut p, help_end()));
    assert!(p.expect(PROMPT));
    quit(p);
    let m = model(&home, PW);
    let names: Vec<&str> = m.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(names, ["-c", "web site"]);
    let f = &m[1].1;
    assert_eq!(f.len(), 2);
    assert!(f[0].0 == "login" && f[0].2 == "bob" && f[1].0 == "password");
    assert_eq!(f[1].2, "CANARY-e2e-pw-1", "the declined replacement");
}

/// T-E2E-17: one-shot, `-c` is refused with exit code 1 and the fixed
/// message before any password prompt, for every command that has it;
/// one-shot `ls` and `show` print no code columns. A `-c` after `--` is a
/// name, so it is not refused.
#[test]
fn t_e2e_17_codes_are_session_only() {
    let home = seeded();
    for args in [
        &["show", "-c", "abc"][..],
        &["cat", "-c", "abc"],
        &["show", "abc", "-c"],
        &["copy", "-c", "abc.01"],
        &["cp", "-c", "abc.01"],
        &["reveal", "-c", "abc.01"],
        &["set", "-c", "abc", "k"],
        &["set", "-c", "abc.01", "--gen"],
        &["unset", "-c", "abc.01"],
        &["mv", "-c", "abc", "x"],
        &["mvfield", "-c", "abc.01", "x"],
        &["rm", "-c", "abc"],
        &["show", "-c", "not a code"],
    ] {
        let mut p = home.spawn(args);
        let msg = "pwv: codes exist only inside a session: run pwv, then the command";
        assert!(p.expect(msg), "{}", args.join(" "));
        assert_eq!(p.exit_code(), Some(1), "{}", args.join(" "));
        assert!(!p.saw("Master password"), "{}: asked", args.join(" "));
    }
    let (out, code) = one_shot(&home, &["ls"]);
    let out = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, Some(0));
    assert!(out.ends_with("\r\nsite\r\n"), "one-shot ls: names only");
    let (out, code) = one_shot(&home, &["show", "site"]);
    let out = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, Some(0));
    assert!(
        out.ends_with("\r\nsite\r\n  user\r\n  password\r\n"),
        "one-shot show"
    );
    let (out, code) = one_shot(&home, &["show", "--", "-c"]);
    assert_eq!(code, Some(1));
    assert!(String::from_utf8_lossy(&out).contains("pwv: no such entry"));
}

// ---------------------------------------- T-CRY-2, T-STORE-5, T-STORE-9

#[test]
fn t_cry_2_wrong_password_and_damage_look_the_same() {
    let home = seeded();
    let outcome = |home: &Home, pw: &str| {
        let mut p = home.spawn(&["ls"]);
        assert!(p.answer("Master password: ", pw));
        let code = p.exit_code();
        (code, p.tail_after("Master password: "))
    };
    let wrong = outcome(&home, PW2);
    let mut file = std::fs::read(home.vault()).expect("vault");
    let last = file.len() - 20;
    file[last] ^= 1;
    common::pty::overwrite(&home.vault(), &file);
    let damaged = outcome(&home, PW);
    assert_eq!(wrong.0, Some(2));
    assert_eq!(wrong, damaged, "same exit code and same bytes on screen");
}

#[test]
fn t_store_5_rollback_warning_no_exits_3_yes_continues() {
    let home = seeded();
    let old = std::fs::read(home.vault()).expect("vault");
    let mut p = open(&home);
    for i in 0..3 {
        p.send("set site note\n");
        if i > 0 {
            assert!(p.answer("Replace the value of \"note\" in \"site\"? [y/N] ", "y"));
        }
        hidden(&mut p, &format!("v{i}"));
        assert!(p.expect(PROMPT));
    }
    quit(p);
    let newest = pwv::format::parse_header(&std::fs::read(home.vault()).expect("vault"))
        .expect("header")
        .generation;
    common::pty::overwrite(&home.vault(), &old);
    for answer in ["no", "", "y", "YES"] {
        let mut p = home.spawn::<&str>(&[]);
        assert!(p.answer("Master password: ", PW));
        assert!(p.expect("This vault is older than the last version saved on this machine"));
        assert!(p.answer("Type yes to continue: ", answer));
        assert_eq!(p.exit_code(), Some(3));
        assert_eq!(std::fs::read(home.vault()).expect("vault"), old);
    }
    let mut p = home.spawn::<&str>(&[]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.answer("Type yes to continue: ", "yes"));
    assert!(p.expect(PROMPT));
    p.send("set site note\n");
    hidden(&mut p, "after rollback");
    assert!(p.expect(PROMPT));
    quit(p);
    let h =
        pwv::format::parse_header(&std::fs::read(home.vault()).expect("vault")).expect("header");
    assert_eq!(h.generation, newest + 1, "the counter never regresses");
    // One-shot mode (review finding R-02): the answer must not overwrite
    // the command's arguments, so after `yes` the command still addresses
    // `site` (it read `s`, or nothing, before the fix).
    common::pty::overwrite(&home.vault(), &old);
    let mut p = home.spawn(&["show", "site"]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.answer("Type yes to continue: ", "yes"));
    assert!(
        p.expect("site\r\n  user\r\n"),
        "the one-shot command lost its argument"
    );
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw("no such entry"));
    let mut p = home.spawn(&["mv", "site", "renamed"]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.answer("Type yes to continue: ", "yes"));
    assert_eq!(p.exit_code(), Some(0));
    let m = model(&home, PW);
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].0, "renamed", "the rename went to the wrong entry");
    let h =
        pwv::format::parse_header(&std::fs::read(home.vault()).expect("vault")).expect("header");
    assert_eq!(h.generation, newest + 2, "the counter never regresses");
}

/// Review finding R-08: a panic (reached through the `memtest` command
/// `__panic`) unwinds, writes only the fixed message, restores the
/// terminal, and exits with code 5 (internal error), not Rust's 101.
#[cfg(feature = "memtest")]
#[test]
fn panic_exits_with_code_5_and_the_fixed_message() {
    let home = seeded();
    let mut p = home.spawn(&["__panic"]);
    assert!(p.expect("internal error"));
    assert_eq!(p.exit_code(), Some(5));
    assert!(!p.saw("panicked"), "the panic payload was formatted");
    let mut p = open(&home);
    run(&mut p, "show site");
    p.send("__panic\n");
    assert!(p.expect("internal error"));
    assert_eq!(p.exit_code(), Some(5));
    assert!(!p.saw("panicked"));
}

#[test]
fn t_store_9_read_only_commands_never_write() {
    let home = seeded();
    let dir = home.vault().parent().expect("dir").to_owned();
    let (before, names) = (stat(&home), listing(&dir));
    let state = std::fs::read(home.dir.path().join("state/pwv/state")).expect("state");
    let mut p = open(&home);
    for line in [
        "ls",
        "ls si",
        "show site",
        "copy site password",
        "gen",
        "gen --words 4",
        "doctor",
        "help",
    ] {
        p.send(line);
        p.send("\n");
        // The manual's examples contain `pwv> `: the prompt follows its end.
        if line == "help" {
            assert!(through_pages(&mut p, help_end()), "the manual");
        }
        assert!(through_pages(&mut p, PROMPT), "no prompt after {line}");
    }
    p.send("reveal site password\n");
    assert!(p.answer("Press Enter to clear the screen. ", ""));
    assert!(p.expect(PROMPT));
    quit(p);
    for args in [&["ls"][..], &["show", "site"], &["doctor"]] {
        let mut p = home.spawn(args);
        assert!(p.answer("Master password: ", PW) || args[0] == "doctor");
        assert!(p.exit_code().is_some());
    }
    assert_eq!(stat(&home), before, "inode, mtime, or size changed");
    assert_eq!(listing(&dir), names, "files created or removed");
    assert_eq!(
        std::fs::read(home.dir.path().join("state/pwv/state")).expect("state"),
        state
    );
    // Positive control: a mutating command does change the file.
    let mut p = open(&home);
    p.send("set site note\n");
    hidden(&mut p, "x");
    assert!(p.expect(PROMPT));
    quit(p);
    assert_ne!(stat(&home), before);
}

// ------------------------------------------------------------ T-E2E-18

/// T-E2E-18: `pwv help` without a vault prints the manual
/// (`src/help.txt`) through the pager: on 24 x 80, the first page is its
/// first 23 lines and it pauses once per further page; Enter at each
/// pause brings the rest, and the whole output is the manual exactly. It
/// exits 0, asks for no password, and creates no file. The manual holds
/// none of the texts the tests wait for (the pager's prompt, the
/// password prompt), and its last line once, so waiting for it is exact.
#[test]
fn t_e2e_18_help_without_a_vault_prints_the_manual_paged() {
    let help = pwv::cli::HELP;
    assert!(!help.contains(MORE) && !help.contains("Master password"));
    assert_eq!(help.matches(help_end()).count(), 1, "the last line recurs");
    let home = Home::new();
    let before = listing(home.dir.path());
    let mut p = home.spawn_sized(&["help"], 24, 80);
    let first = p.upto(MORE).expect("help pauses");
    assert!(without_arena_report(&first) == first_help_page(24, 80));
    assert_eq!(first_help_page(24, 80).lines().count(), 23);
    p.send("\n");
    let got = paged_help(&mut p);
    assert!(got.is_some(), "the manual did not arrive");
    assert_eq!(help_differs(got.as_deref()), None, "the whole manual");
    assert_eq!(p.exit_code(), Some(0));
    // Each line fits one row of 80 columns (T-DOC-2): 23 per page.
    assert_eq!(p.count(MORE), (help.lines().count() - 1) / 23, "pauses");
    assert!(!p.saw("Master password"), "help asked for a password");
    assert_eq!(listing(home.dir.path()), before, "help created a file");
}

// ------------------------------------------------------- other commands

#[test]
fn one_shot_commands_and_help() {
    let home = seeded();
    let mut p = home.spawn(&["help"]);
    let got = paged_help(&mut p);
    assert!(got.is_some(), "the manual did not arrive");
    assert_eq!(help_differs(got.as_deref()), None, "the whole manual");
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw("Master password"), "help needs no vault");
    let mut p = home.spawn(&["show", "site"]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.expect("site\r\n  user\r\n  password\r\n"));
    assert_eq!(p.exit_code(), Some(0));
    assert!(!p.saw("CANARY") && !p.saw("alice"), "show printed a value");
    let mut p = home.spawn(&["mv", "site", "new name"]);
    assert!(p.answer("Master password: ", PW));
    assert_eq!(p.exit_code(), Some(0));
    assert_eq!(model(&home, PW)[0].0, "new name");
    // `--` ends the options, so a name starting with `--` is addressable.
    let mut p = home.spawn(&["mv", "--", "new name", "--odd"]);
    assert!(p.answer("Master password: ", PW));
    assert_eq!(p.exit_code(), Some(0));
    assert_eq!(model(&home, PW)[0].0, "--odd");
    for (args, want) in [
        (&["show"][..], "missing argument"),
        (&["show", "a", "b"], "too many arguments"),
        (&["ls", "--nope"], "unknown option for this command"),
        (&["--nope"], "unknown option --nope"),
        (
            &["--arena-size", "5"],
            "--arena-size needs a number from 256 to 6144",
        ),
        (
            &["--clip-timeout", "4"],
            "--clip-timeout needs a number from 5 to 300",
        ),
    ] {
        let mut p = home.spawn(args);
        assert!(p.expect(want));
        assert_eq!(p.exit_code(), Some(1));
    }
}

#[test]
fn gen_reports_entropy_and_shows_the_value_only_on_request() {
    let home = Home::new();
    let clipboard = cfg!(feature = "clipboard")
        && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some());
    let refusal = if cfg!(feature = "clipboard") {
        "pwv: the clipboard is not available"
    } else {
        "pwv: this build has no clipboard support"
    };
    let mut p = home.spawn(&[
        "--clip-timeout",
        "5",
        "gen",
        "--len",
        "16",
        "--classes",
        "ld",
    ]);
    assert!(p.expect("Entropy: "));
    if clipboard {
        assert!(p.answer("(Enter to clear now).", ""));
        assert_eq!(p.exit_code(), Some(0));
    } else {
        assert!(p.expect(refusal));
        assert_eq!(p.exit_code(), Some(4));
    }
    assert!(!p.saw("Master password"), "gen needs no vault");
    let mut p = home.spawn(&["gen", "--words", "5", "--sep", ".", "--show"]);
    assert!(p.expect("Entropy: 88."), "5 x 17.65 bits");
    assert!(p.expect(" bits\r\n"));
    // The value is written by a later `write(2)`: wait for its line end
    // before reading it back (`between` reads only what has arrived).
    assert!(p.expect("\r\n"), "value line");
    let phrase = p.between(" bits\r\n", "\r\n").expect("value");
    assert_eq!(phrase.split('.').count(), 5);
    if clipboard {
        p.send("\n");
    }
    assert!(p.exit_code().is_some());
    for (args, want) in [
        (
            &["gen", "--len", "7"][..],
            "--len must be between 8 and 128",
        ),
        (&["gen", "--words", "3"], "--words must be between 4 and 16"),
        (
            &["gen", "--sep", "e"],
            "--sep must be one printable ASCII character",
        ),
        (
            &["gen", "--len", "12", "--words", "4"],
            "cannot be combined",
        ),
        (
            &["gen", "--classes", "lx"],
            "--classes takes each of l, u, d, s",
        ),
        (&["gen", "--len", "x"], "the option needs a number"),
    ] {
        let mut p = home.spawn(args);
        assert!(p.expect(want));
        assert_eq!(p.exit_code(), Some(1));
    }
}

#[test]
fn copy_without_a_clipboard_fails_cleanly() {
    if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        return; // with a display, tests/clip.rs covers `copy`
    }
    let home = seeded();
    let mut p = home.spawn(&["copy", "site", "password"]);
    assert!(p.answer("Master password: ", PW));
    assert!(p.expect(if cfg!(feature = "clipboard") {
        "pwv: the clipboard is not available"
    } else {
        "pwv: this build has no clipboard support"
    }));
    assert_eq!(p.exit_code(), Some(4));
    assert!(!p.saw("CANARY-e2e-pw-1"));
}

#[test]
fn doctor_reports_every_check_and_exits_0_or_1() {
    let home = Home::new();
    let mut p = home.spawn(&["doctor"]);
    for check in [
        "Arena lockable",
        "KDF memory lockable",
        "Swap",
        "Hibernation",
        "Core dumps",
        "ptrace scope",
        "Vault location",
        "Clipboard history",
    ] {
        assert!(p.expect(check), "doctor lists every check");
    }
    let code = p.exit_code().expect("exit");
    assert_eq!(code, i32::from(p.saw("[FAIL]")), "exit 1 iff a check fails");
    assert!(p.saw("no vault yet"), "doctor creates nothing");
    assert!(!home.vault().exists());
}

// ------------------------------------------------------- PTY harness

/// A child that writes without end is killed and fails its test at
/// `SCREEN_CAP`, with a fixed message; the capture must not grow until
/// the machine is out of memory (which could take a CI runner down).
#[test]
#[should_panic(expected = "more than SCREEN_CAP bytes")]
fn harness_stops_a_child_that_floods_the_terminal() {
    let mut p = Pty::spawn(common::shell_command("exec yes"));
    // Never appears; `expect` must end by the cap, not by its deadline.
    // `yes` fills the cap in about a second, but a loaded runner under
    // ASan once took longer than `PATIENCE` (2026-12-04), so the wait is
    // repeated: three deadlines in all. A closed terminal (the child
    // gone) ends each wait at once, and the test then fails as it should.
    for _ in 0..3 {
        let _ = p.expect("pwv> ");
    }
}
