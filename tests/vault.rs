//! M5 gate (spec Section 14.6): T-VAULT-1 (model-based test against a
//! reference `BTreeMap`) and T-VAULT-2 (colliding operations leave model and
//! file byte-identical), and the `vault` half of T-FMT-5 (every body
//! `vault` emits carries the legacy marker 1). Session codes: T-VAULT-3
//! (model-based, by identity) and T-VAULT-4 (exhaustion); T-VAULT-5
//! (uniformity) is a unit test in `src/vault.rs`. Also: import parsing and
//! truncation (Section 15.5 checklist), limits, capacity, the index, and
//! the T-FUZZ-6 corpus seeds.
//!
//! Test output carries no content (rule 9). Generated names, keys, and
//! values are wrapped in `Txt`, whose `Debug` is `[REDACTED; n bytes]`, and
//! every assertion message names only operation, entry, and field indices
//! or error variants. Proptest's failure report and regression file
//! therefore hold op kinds, lengths, and selector indices, never bytes.
//!
//! Vaults on disk live under the system temporary directory (`tempfile`).
//! Under Miri (T-SAN-2) there is no file I/O: "save and reopen" goes
//! through the sealed file in memory.

mod common;

use common::vaults::{arena, floor_params, put};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{Config, FileFailurePersistence, TestCaseError, TestRunner};
use pwv::crypto;
use pwv::format::{self, BLOCK, BodyWriter, Error as F, Header, entry_at, padded_len, parse_body};
use pwv::secmem::{DEFAULT_ARENA, MIN_ARENA, SecureArena};
use pwv::store::{Paths, Store};
use pwv::vault::{self, Code, ENTRY_CODES, Error as E, FIELD_NUMBERS, IMPORT_SUFFIX, Model, Num};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[global_allocator]
static GLOBAL: pwv::alloc::ZeroizingAlloc = pwv::alloc::ZeroizingAlloc::new(true);

const PW: &str = "model test \u{e9}";

// ------------------------------------------------------------ reference

/// (key, legacy marker, value).
type RField = (Vec<u8>, bool, Vec<u8>);
/// The reference model: names in byte order, fields in insertion order.
type Ref = BTreeMap<Vec<u8>, Vec<RField>>;

fn text_err(b: &[u8], lf: bool, utf8: F, control: F) -> Option<F> {
    match std::str::from_utf8(b) {
        Err(_) => Some(utf8),
        Ok(s) if s.chars().any(|c| c.is_control() && !(lf && c == '\n')) => Some(control),
        Ok(_) => None,
    }
}

/// Section 7.2 name rules, in the documented check order.
fn name_err(b: &[u8]) -> Option<F> {
    if !(1..=format::MAX_NAME).contains(&b.len()) {
        return Some(F::NameLength(0));
    }
    text_err(b, false, F::NameUtf8(0), F::NameControl(0)).or_else(|| {
        let s = std::str::from_utf8(b).expect("checked");
        (s.trim() != s).then_some(F::NameWhitespace(0))
    })
}

fn key_err(b: &[u8]) -> Option<F> {
    if !(1..=format::MAX_KEY).contains(&b.len()) {
        return Some(F::KeyLength(0));
    }
    text_err(b, false, F::KeyUtf8(0), F::KeyControl(0))
}

fn value_err(b: &[u8]) -> Option<F> {
    if b.len() > format::MAX_VALUE {
        return Some(F::ValueLength(0));
    }
    text_err(b, true, F::ValueUtf8(0), F::ValueControl(0))
}

fn invalid(e: Option<F>) -> Result<(), E> {
    e.map_or(Ok(()), |e| Err(E::Invalid(e)))
}

fn ci(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn suffixed(n: &[u8]) -> Vec<u8> {
    [n, IMPORT_SUFFIX].concat()
}

/// Padded body length of `r`.
fn body_len(r: &Ref) -> usize {
    let c: usize = r
        .iter()
        .map(|(n, fs)| {
            4 + n.len()
                + fs.iter()
                    .map(|(k, _, v)| 4 + k.len() + v.len())
                    .sum::<usize>()
        })
        .sum();
    padded_len(c).expect("len")
}

/// The canonical body of `r`, written by the production writer.
fn serialize(r: &Ref) -> Vec<u8> {
    let mut out = vec![0; body_len(r)];
    let mut w = BodyWriter::new(&mut out);
    for (n, fs) in r {
        w.entry(n).expect("entry");
        for (k, s, v) in fs {
            w.field(k, *s, v).expect("field");
        }
    }
    assert_eq!(w.finish().expect("finish"), out.len());
    out
}

/// A concrete operation (selectors resolved against the reference).
#[derive(Clone)]
enum Act {
    Add(Vec<u8>),
    Set(Vec<u8>, Vec<u8>, Vec<u8>),
    Unset(Vec<u8>, Vec<u8>),
    Mv(Vec<u8>, Vec<u8>),
    MvField(Vec<u8>, Vec<u8>, Vec<u8>),
    Rm(Vec<u8>),
    Import(Ref, bool),
}

impl Act {
    fn kind(&self) -> &'static str {
        match self {
            Act::Add(..) => "add",
            Act::Set(..) => "set",
            Act::Unset(..) => "unset",
            Act::Mv(..) => "mv",
            Act::MvField(..) => "mvfield",
            Act::Rm(..) => "rm",
            Act::Import(_, false) => "import",
            Act::Import(_, true) => "import-suffix",
        }
    }

    /// Entry names the operation mentions (checked through `Model::get`).
    fn names(&self) -> Vec<&[u8]> {
        match self {
            Act::Add(n) | Act::Set(n, ..) | Act::Unset(n, _) | Act::MvField(n, ..) | Act::Rm(n) => {
                vec![n]
            }
            Act::Mv(o, n) => vec![o, n],
            Act::Import(i, _) => i.keys().map(Vec::as_slice).collect(),
        }
    }
}

/// Applies `act` to the reference. On `Err` the reference is unchanged.
/// `cap` is the scratch slot's capacity. Check order (the contract the
/// implementation must match): input validity, lookups, collisions,
/// count limits, then capacity.
fn ref_apply(r: &mut Ref, act: &Act, cap: usize) -> Result<usize, E> {
    let mut n = r.clone();
    let mut count = 0;
    let mut room = cap;
    match act {
        Act::Add(name) => {
            invalid(name_err(name))?;
            if n.contains_key(name) {
                return Err(E::EntryExists);
            }
            if n.len() >= format::MAX_ENTRIES as usize {
                return Err(E::Invalid(F::EntryCount));
            }
            n.insert(name.clone(), vec![]);
        }
        Act::Set(name, k, v) => {
            invalid(key_err(k))?;
            invalid(value_err(v))?;
            let fs = n.get_mut(name).ok_or(E::NoEntry)?;
            if let Some(f) = fs.iter_mut().find(|f| ci(&f.0, k)) {
                f.2.clone_from(v);
            } else if fs.len() >= usize::from(format::MAX_FIELDS) {
                return Err(E::Invalid(F::FieldCount(0)));
            } else {
                fs.push((k.clone(), true, v.clone()));
            }
        }
        Act::Unset(name, k) => {
            let fs = n.get_mut(name).ok_or(E::NoEntry)?;
            let p = fs.iter().position(|f| ci(&f.0, k)).ok_or(E::NoField)?;
            fs.remove(p);
        }
        Act::Mv(old, new) => {
            invalid(name_err(new))?;
            if !n.contains_key(old) {
                return Err(E::NoEntry);
            }
            if old != new && n.contains_key(new) {
                return Err(E::EntryExists);
            }
            let fs = n.remove(old).expect("present");
            n.insert(new.clone(), fs);
        }
        Act::MvField(name, old, new) => {
            invalid(key_err(new))?;
            let fs = n.get_mut(name).ok_or(E::NoEntry)?;
            let p = fs.iter().position(|f| ci(&f.0, old)).ok_or(E::NoField)?;
            if fs.iter().enumerate().any(|(q, f)| q != p && ci(&f.0, new)) {
                return Err(E::FieldExists);
            }
            fs[p].0.clone_from(new);
        }
        Act::Rm(name) => {
            n.remove(name).ok_or(E::NoEntry)?;
        }
        Act::Import(imp, suffix) => {
            for (i, name) in imp.keys().enumerate() {
                if r.contains_key(name) {
                    if !suffix {
                        return Err(E::EntryExists);
                    }
                    if name.len() + IMPORT_SUFFIX.len() > format::MAX_NAME {
                        let i = u32::try_from(i).expect("index");
                        return Err(E::Invalid(F::NameLength(i)));
                    }
                }
            }
            for (name, fs) in imp {
                let target = if r.contains_key(name) {
                    suffixed(name)
                } else {
                    name.clone()
                };
                if n.insert(target, fs.clone()).is_some() {
                    return Err(E::EntryExists);
                }
            }
            if n.len() > format::MAX_ENTRIES as usize {
                return Err(E::Invalid(F::EntryCount));
            }
            count = imp.len();
            room = cap - body_len(imp);
        }
    }
    if body_len(&n) > room {
        return Err(E::Capacity);
    }
    // Every successful operation rewrites the whole body, and every body
    // `vault` emits carries the legacy marker 1 on every field (T-FMT-5).
    for f in n.values_mut().flatten() {
        f.1 = true;
    }
    *r = n;
    Ok(count)
}

/// Applies `act` to the implementation.
fn model_apply(m: &mut Model<'_>, act: &Act) -> Result<usize, E> {
    match act {
        Act::Add(n) => m.add(n).map(|()| 0),
        Act::Set(n, k, v) => m.set(n, k, v).map(|()| 0),
        Act::Unset(n, k) => m.unset(n, k).map(|()| 0),
        Act::Mv(o, n) => m.mv(o, n).map(|()| 0),
        Act::MvField(n, o, k) => m.mvfield(n, o, k).map(|()| 0),
        Act::Rm(n) => m.rm(n).map(|()| 0),
        Act::Import(imp, suffix) => {
            put(m.scratch(), &serialize(imp));
            m.import(*suffix)
        }
    }
}

/// The model equals the reference: entries, fields, legacy markers, order,
/// index lookups, and the exact canonical body bytes.
fn same(m: &Model<'_>, r: &Ref, at: usize, bytes: bool) -> Result<(), TestCaseError> {
    prop_assert_eq!(m.len(), r.len(), "op {}: entry count", at);
    prop_assert_eq!(m.is_empty(), r.is_empty(), "op {}: is_empty", at);
    for (i, (e, (rn, rf))) in m.entries().zip(r).enumerate() {
        prop_assert!(e.name == rn.as_slice(), "op {at}: entry {i}: name differs");
        let fs: Vec<_> = e.fields.collect();
        prop_assert_eq!(fs.len(), rf.len(), "op {}: entry {}: field count", at, i);
        for (j, (f, (k, s, v))) in fs.iter().zip(rf).enumerate() {
            prop_assert!(
                f.key == k.as_slice(),
                "op {at}: entry {i} field {j}: key differs"
            );
            prop_assert!(
                f.legacy_marker == *s,
                "op {at}: entry {i} field {j}: legacy marker differs"
            );
            prop_assert!(
                f.value == v.as_slice(),
                "op {at}: entry {i} field {j}: value differs"
            );
        }
        let hit = m.get(rn).is_some_and(|g| g.offset == e.offset);
        prop_assert!(hit, "op {at}: entry {i}: index lookup failed");
    }
    if bytes {
        prop_assert!(m.body() == serialize(r), "op {at}: body is not canonical");
    }
    Ok(())
}

// ------------------------------------------------------------ generators

/// Generated content. `Debug` never shows the bytes.
#[derive(Clone, PartialEq)]
struct Txt(Vec<u8>);

impl fmt::Debug for Txt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.0.len())
    }
}

/// An entry name: literal, or an existing one picked at run time (bare or
/// with the import suffix appended, for secondary collisions).
#[derive(Clone, Debug)]
enum NameSel {
    Lit(Txt),
    Pick(Index),
    PickSuffixed(Index),
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Same,
    Upper,
    Lower,
}

/// A field key: literal, or an existing key of the entry in some ASCII case.
#[derive(Clone, Debug)]
enum KeySel {
    Lit(Txt),
    Pick(Index, Case),
}

type GenEntry = (NameSel, Vec<(Txt, bool, Txt)>);

#[derive(Clone, Debug)]
enum Op {
    Add(NameSel),
    Set(NameSel, KeySel, Txt),
    Unset(NameSel, KeySel),
    Mv(NameSel, NameSel),
    MvField(NameSel, KeySel, KeySel),
    Rm(NameSel),
    Import(Vec<GenEntry>, bool),
}

fn name_of(r: &Ref, s: &NameSel) -> Vec<u8> {
    let pick = |i: &Index| {
        r.keys()
            .nth(i.index(r.len().max(1)))
            .cloned()
            .unwrap_or_else(|| b"a".to_vec())
    };
    match s {
        NameSel::Lit(t) => t.0.clone(),
        NameSel::Pick(i) => pick(i),
        NameSel::PickSuffixed(i) => suffixed(&pick(i)),
    }
}

fn key_of(r: &Ref, entry: &[u8], s: &KeySel) -> Vec<u8> {
    match s {
        KeySel::Lit(t) => t.0.clone(),
        KeySel::Pick(i, c) => match r.get(entry).filter(|fs| !fs.is_empty()) {
            None => b"password".to_vec(),
            Some(fs) => {
                let k = &fs[i.index(fs.len())].0;
                match c {
                    Case::Same => k.clone(),
                    Case::Upper => k.to_ascii_uppercase(),
                    Case::Lower => k.to_ascii_lowercase(),
                }
            }
        },
    }
}

/// Keeps the valid part of a generated import: valid names (first wins),
/// valid keys and values, keys unique under ASCII case-folding.
fn import_ref(r: &Ref, gen_entries: &[GenEntry]) -> Ref {
    let mut out = Ref::new();
    for (sel, fields) in gen_entries {
        let name = name_of(r, sel);
        if name_err(&name).is_some() || out.contains_key(&name) {
            continue;
        }
        let mut fs: Vec<RField> = Vec::new();
        for (k, s, v) in fields {
            let ok = key_err(&k.0).is_none() && value_err(&v.0).is_none();
            if ok && !fs.iter().any(|f| ci(&f.0, &k.0)) {
                fs.push((k.0.clone(), *s, v.0.clone()));
            }
        }
        out.insert(name, fs);
    }
    out
}

fn resolve(r: &Ref, op: &Op) -> Act {
    match op {
        Op::Add(n) => Act::Add(name_of(r, n)),
        Op::Set(n, k, v) => {
            let n = name_of(r, n);
            let k = key_of(r, &n, k);
            Act::Set(n, k, v.0.clone())
        }
        Op::Unset(n, k) => {
            let n = name_of(r, n);
            let k = key_of(r, &n, k);
            Act::Unset(n, k)
        }
        Op::Mv(o, n) => Act::Mv(name_of(r, o), name_of(r, n)),
        Op::MvField(n, o, k) => {
            let n = name_of(r, n);
            let (o, k) = (key_of(r, &n, o), key_of(r, &n, k));
            Act::MvField(n, o, k)
        }
        Op::Rm(n) => Act::Rm(name_of(r, n)),
        Op::Import(e, s) => Act::Import(import_ref(r, e), *s),
    }
}

const CHARS: &[char] = &[
    'a',
    'b',
    'A',
    'B',
    'k',
    '\u{e9}',
    'e',
    '\u{301}',
    '\u{df}',
    '\u{130}',
    '\u{1f511}',
    '\u{202e}',
    ' ',
    '\u{a0}',
    '\u{3000}',
    '\n',
    '\u{1b}',
    '\u{85}',
    '\u{7f}',
    '(',
    ')',
];

fn chars(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(prop::sample::select(CHARS), 0..=max)
        .prop_map(|cs| cs.into_iter().collect::<String>().into_bytes())
}

fn s(x: &str) -> Vec<u8> {
    x.as_bytes().to_vec()
}

/// Adversarial names: near-duplicates (case, NFC/NFD, whitespace, the
/// import suffix), every limit length, and invalid ones.
fn name_pool() -> Vec<Vec<u8>> {
    vec![
        s("a"),
        s("A"),
        s("a "),
        s(" a"),
        s("a (imported)"),
        s("a (imported) (imported)"),
        s("\u{e9}"),
        s("e\u{301}"),
        s("bank"),
        s("Bank"),
        s("BANK"),
        s(&"x".repeat(256)),
        s(&"x".repeat(257)),
        s(&"y".repeat(245)),
        s(&"y".repeat(246)),
        s(&"\u{1f511}".repeat(64)),
        s(&("\u{1f511}".repeat(64) + "a")),
        s("\u{202e}evil"),
        s(""),
        s("a\u{1b}b"),
        s("a\u{85}"),
        s("\u{a0}a"),
        s("a\nb"),
        vec![0xff],
        vec![b'a', 0xc3],
    ]
}

fn key_pool() -> Vec<Vec<u8>> {
    vec![
        s("password"),
        s("Password"),
        s("PASSWORD"),
        s("user"),
        s("pin"),
        s("notes"),
        s(&"k".repeat(64)),
        s(&"k".repeat(65)),
        s("\u{fc}"),
        s("\u{dc}"),
        s(" lead"),
        s("trail "),
        s("x y"),
        s(""),
        s("a\tb"),
        vec![0xff],
    ]
}

fn value_pool() -> Vec<Vec<u8>> {
    vec![
        s(""),
        s("hunter2"),
        s("line 1\nline 2"),
        s("\r"),
        s("\0"),
        s("a\u{85}"),
        vec![0xff, 0xfe],
    ]
}

fn txt(v: impl Strategy<Value = Vec<u8>>) -> impl Strategy<Value = Txt> {
    v.prop_map(Txt)
}

fn lit_name() -> impl Strategy<Value = Txt> {
    txt(prop_oneof![
        8 => prop::sample::select(name_pool()),
        3 => chars(6),
        1 => (120usize..=130).prop_map(|n| s(&"\u{e9}".repeat(n))),
    ])
}

fn name_sel() -> impl Strategy<Value = NameSel> {
    prop_oneof![
        4 => lit_name().prop_map(NameSel::Lit),
        5 => any::<Index>().prop_map(NameSel::Pick),
        1 => any::<Index>().prop_map(NameSel::PickSuffixed),
    ]
}

/// An existing entry, mostly: the target of set, unset, mvfield, rm.
fn target_sel() -> impl Strategy<Value = NameSel> {
    prop_oneof![
        1 => lit_name().prop_map(NameSel::Lit),
        6 => any::<Index>().prop_map(NameSel::Pick),
    ]
}

fn lit_key() -> impl Strategy<Value = Txt> {
    txt(prop_oneof![
        8 => prop::sample::select(key_pool()),
        2 => chars(5),
        1 => (60usize..=66).prop_map(|n| s(&"k".repeat(n))),
    ])
}

fn key_sel() -> impl Strategy<Value = KeySel> {
    let case = prop_oneof![Just(Case::Same), Just(Case::Upper), Just(Case::Lower)];
    prop_oneof![
        3 => lit_key().prop_map(KeySel::Lit),
        2 => (any::<Index>(), case).prop_map(|(i, c)| KeySel::Pick(i, c)),
    ]
}

fn value() -> impl Strategy<Value = Txt> {
    txt(prop_oneof![
        4 => chars(20),
        2 => prop::sample::select(value_pool()),
        3 => Just(s(&"v".repeat(4096))),
        2 => (4090usize..=4097).prop_map(|n| s(&"v".repeat(n))),
        1 => (2046usize..=2049).prop_map(|n| s(&"\u{e9}".repeat(n))),
    ])
}

fn import_entries() -> impl Strategy<Value = Vec<GenEntry>> {
    let field = (lit_key(), any::<bool>(), value());
    prop::collection::vec((name_sel(), prop::collection::vec(field, 0..4)), 0..5)
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => name_sel().prop_map(Op::Add),
        8 => (target_sel(), key_sel(), value()).prop_map(|(n, k, v)| Op::Set(n, k, v)),
        2 => (target_sel(), key_sel()).prop_map(|(n, k)| Op::Unset(n, k)),
        2 => (name_sel(), name_sel()).prop_map(|(o, n)| Op::Mv(o, n)),
        2 => (target_sel(), key_sel(), key_sel()).prop_map(|(n, o, k)| Op::MvField(n, o, k)),
        1 => target_sel().prop_map(Op::Rm),
        2 => (import_entries(), any::<bool>()).prop_map(|(e, s)| Op::Import(e, s)),
    ]
}

// ------------------------------------------------------------ fixtures

/// Key material shared by every case of a test: one KDF run per test.
struct Keys<'k> {
    kek: &'k [u8],
    dek: &'k [u8],
    h0: Header,
}

fn with_keys(f: impl FnOnce(&Keys<'_>)) {
    let mut a = arena();
    let mut s = a.slots().expect("slots");
    put(&mut s.pw1, PW.as_bytes());
    crypto::normalize(s.pw1.expose(), &mut s.pw2).expect("nfc");
    let params = floor_params();
    let (h0, _) = vault::init(s.pw2.expose(), params, &mut s.kek, &mut s.dek, false).expect("init");
    crypto::derive_kek(s.pw2.expose(), &h0.salt, params, &mut s.kek, false).expect("kek");
    f(&Keys {
        kek: s.kek.expose(),
        dek: s.dek.expose(),
        h0,
    });
}

/// The vault file: on disk through `store` (natively), or only the last
/// sealed file (Miri isolation forbids file I/O).
struct Disk {
    tmp: Option<tempfile::TempDir>,
    store: Option<Store>,
    last: Vec<u8>,
}

impl Disk {
    fn new() -> Disk {
        let tmp = (!cfg!(miri)).then(|| tempfile::tempdir().expect("tempdir"));
        let store = tmp
            .as_ref()
            .map(|t| Store::create(paths(t), false).expect("create"));
        Disk {
            tmp,
            store,
            last: Vec::new(),
        }
    }

    fn save(&mut self, file: Vec<u8>) {
        if let Some(st) = &mut self.store {
            st.save(&file).expect("store save");
        }
        self.last = file;
    }

    /// Closes and reopens the store; returns the file read from disk.
    fn reopen(&mut self) -> Vec<u8> {
        let Some(t) = &self.tmp else {
            return self.last.clone();
        };
        self.store = None;
        let (st, file) = Store::open(paths(t), false).expect("open");
        self.store = Some(st);
        assert!(file == self.last, "file on disk differs from the last save");
        file
    }

    /// Bytes on disk and the directory listing (natively).
    fn snapshot(&self) -> (Vec<u8>, Vec<String>) {
        let Some(t) = &self.tmp else {
            return (self.last.clone(), Vec::new());
        };
        let p = paths(t);
        let dir = p.vault.parent().expect("dir");
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().into_string().expect("utf8"))
            .collect();
        names.sort();
        (std::fs::read(&p.vault).expect("read"), names)
    }
}

fn paths(t: &tempfile::TempDir) -> Paths {
    Paths {
        vault: t.path().join("data/vault.pwv"),
        state: t.path().join("state/state"),
    }
}

/// Puts the canonical body of `r` into a fresh model's live half.
fn model_of<'a>(
    live: pwv::secmem::SecretSlot<'a>,
    scratch: pwv::secmem::SecretSlot<'a>,
    r: &Ref,
) -> Model<'a> {
    let mut live = live;
    put(&mut live, &serialize(r));
    Model::new(live, scratch).expect("model")
}

fn label(r: &Result<usize, E>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(E::EntryExists) => "EntryExists",
        Err(E::FieldExists) => "FieldExists",
        Err(E::NoEntry) => "NoEntry",
        Err(E::NoField) => "NoField",
        Err(E::Invalid(_)) => "Invalid",
        Err(E::Capacity) => "Capacity",
        Err(_) => "other",
    }
}

fn cases(native: u32) -> Config {
    // Miri (T-SAN-2) interprets every instruction: fewer cases there only,
    // 2 unless PROPTEST_CASES is set (CI runs T-VAULT-1's two cases in two
    // jobs, one case each with its own PROPTEST_RNG_SEED).
    let miri = std::env::var("PROPTEST_CASES").map_or(2, |_| Config::default().cases);
    let mut c = Config::with_cases(if cfg!(miri) { miri } else { native });
    c.source_file = Some(file!());
    c.failure_persistence = if cfg!(miri) {
        None
    } else {
        Some(Box::new(FileFailurePersistence::WithSource(
            "proptest-regressions",
        )))
    };
    c
}

// ------------------------------------------------------------ T-VAULT-1

/// The segments of 10 operations that part `j` of `n` runs (0-based `j`):
/// contiguous, together exactly `0..segments`. A segment's cost under Miri
/// grows with the body, so segment `k` weighs `k + 1` and goes to the part
/// that holds the middle of its weight.
fn t_vault_1_part(segments: usize, j: usize, n: usize) -> std::ops::Range<usize> {
    let total: usize = (1..=segments).sum();
    let part = |k: usize| (n * (k * (k + 1) + k + 1)) / (2 * total).max(1);
    let lo = (0..segments).find(|&k| part(k) >= j).unwrap_or(segments);
    let hi = (0..segments).find(|&k| part(k) > j).unwrap_or(segments);
    if j + 1 == n { lo..segments } else { lo..hi }
}

/// One part of a split T-VAULT-1 case.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Part {
    /// `j/n` (1-based `j`, stored 0-based): part `j` of `n` by the weight
    /// model of `t_vault_1_part` (M8).
    Of(usize, usize),
    /// `a..b`, or `a..` up to the last segment: an explicit segment range
    /// (CI's ranges come from measured Miri times per segment, which the
    /// weight model of `Of` did not fit: later segments cost far more).
    Segments(usize, Option<usize>),
}

fn parse_part(v: &str) -> Part {
    if let Some((a, b)) = v.split_once("..") {
        let a = a.parse().expect("PWV_T_VAULT_1_PART a..b: a");
        let b = (!b.is_empty()).then(|| b.parse().expect("PWV_T_VAULT_1_PART a..b: b"));
        assert!(b.is_none_or(|b| b > a), "PWV_T_VAULT_1_PART a..b: a < b");
        return Part::Segments(a, b);
    }
    let (j, n) = v
        .split_once('/')
        .expect("PWV_T_VAULT_1_PART is j/n or a..b");
    let (j, n): (usize, usize) = (j.parse().expect("j"), n.parse().expect("n"));
    assert!((1..=n).contains(&j), "PWV_T_VAULT_1_PART: 1 <= j <= n");
    Part::Of(j - 1, n)
}

/// The segments a case of `segments` segments runs for `part`.
fn t_vault_1_segments(segments: usize, part: Option<Part>) -> std::ops::Range<usize> {
    match part {
        None => 0..segments,
        Some(Part::Of(j, n)) => t_vault_1_part(segments, j, n),
        Some(Part::Segments(a, b)) => {
            let a = a.min(segments);
            a..b.map_or(segments, |b| b.clamp(a, segments))
        }
    }
}

/// `PWV_T_VAULT_1_PART` (`j/n` or `a..b`): run only that part of every case
/// (CI splits the long Miri case across jobs; spec 14.11, T-SAN-2).
fn t_vault_1_part_env() -> Option<Part> {
    let v = std::env::var("PWV_T_VAULT_1_PART")
        .ok()
        .filter(|v| !v.is_empty())?;
    Some(parse_part(&v))
}

/// One T-VAULT-1 case: an empty vault is created and saved, then the
/// operations run in segments of 10. Each segment reopens the vault from
/// disk (store open, DEK unwrap, decrypt), checks it against the reference,
/// applies its operations to both sides comparing the result and the state
/// after every one, then seals and saves; the file of the last segment is
/// reopened and checked once more.
///
/// With `part`, only that part's segments run on the implementation. The
/// file is the only state that crosses a segment boundary, so a part that
/// starts at segment `k` applies the earlier operations to the reference
/// alone and saves the reference's canonical body (unique, so the bytes
/// the full run would reopen there) as its starting file. Every operation
/// is still applied to both sides and checked, in exactly one part.
fn t_vault_1_case(
    keys: &Keys<'_>,
    size: usize,
    fill: usize,
    ops: &[Op],
    seen: &RefCell<BTreeMap<String, usize>>,
    part: Option<Part>,
) -> Result<(), TestCaseError> {
    let fill = if size == MIN_ARENA { fill } else { 0 };
    let mut arena = SecureArena::new(size, true).expect("arena");
    let mut disk = Disk::new();
    let mut h = keys.h0.clone();
    let segments = ops.chunks(10).count();
    let run = t_vault_1_segments(segments, part);
    let mut r = filler(fill);
    let mut at = run.start * 10;
    {
        let s = arena.slots().expect("slots");
        prop_assert_eq!(s.vault_a.capacity(), s.vault_b.capacity());
        let cap = s.vault_b.capacity();
        for op in ops.get(..at).unwrap_or(ops) {
            let act = resolve(&r, op);
            let _ = ref_apply(&mut r, &act, cap);
        }
        let mut m = if at == 0 && fill == 0 {
            Model::new(s.vault_a, s.vault_b).expect("empty model")
        } else {
            model_of(s.vault_a, s.vault_b, &r)
        };
        disk.save(m.seal(keys.dek, &mut h).expect("first save"));
    }
    let mine = ops.chunks(10).skip(run.start).take(run.len());
    for seg in mine.chain([&[][..]]) {
        let file = disk.reopen();
        let mut s = arena.slots().expect("slots");
        let opened = vault::open_with_kek(&file, keys.kek, &mut s.dek, &mut s.vault_a);
        prop_assert!(opened.as_ref().is_ok_and(|o| *o == h), "op {at}: reopen");
        let cap = s.vault_b.capacity();
        let mut m = Model::new(s.vault_a, s.vault_b).expect("model");
        same(&m, &r, at, true)?;
        for op in seg {
            let act = resolve(&r, op);
            let want = ref_apply(&mut r, &act, cap);
            let before = want.is_err().then(|| m.body().to_vec());
            let got = model_apply(&mut m, &act);
            prop_assert_eq!(got, want, "op {} ({})", at, act.kind());
            *seen
                .borrow_mut()
                .entry(format!("{}:{}", act.kind(), label(&want)))
                .or_default() += 1;
            prop_assert!(m.scratch().is_empty(), "op {at}: scratch not wiped");
            if let Some(b) = before {
                prop_assert!(m.body() == b, "op {at}: failed op changed the model");
            }
            same(&m, &r, at, false)?;
            for n in act.names() {
                let hit = m.get(n).is_some();
                prop_assert_eq!(hit, r.contains_key(n), "op {}: get", at);
            }
            at += 1;
        }
        same(&m, &r, at, true)?;
        let g = h.generation;
        let file = m.seal(s.dek.expose(), &mut h).expect("seal");
        prop_assert_eq!(h.generation, g + 1);
        prop_assert!(m.scratch().is_empty(), "op {at}: scratch not wiped by seal");
        disk.save(file);
    }
    Ok(())
}

/// `n` synthetic entries of about 4 KiB each, so cases in the smallest
/// arena start near its capacity and reach `Capacity` errors.
fn filler(n: usize) -> Ref {
    (0..n)
        .map(|i| {
            (
                s(&format!("fill {i:02}")),
                vec![(s("f"), false, s(&"f".repeat(4000)))],
            )
        })
        .collect()
}

/// The parts of a split T-VAULT-1 case cover every segment exactly once,
/// in order, for every split CI could use.
#[test]
fn t_vault_1_parts_cover_every_segment_once() {
    for segments in 0..=40 {
        for n in 1..=8 {
            let mut next = 0;
            for j in 0..n {
                let r = t_vault_1_part(segments, j, n);
                assert_eq!(r.start, next, "{segments} segments, part {j}/{n}");
                assert!(r.end >= r.start && r.end <= segments);
                next = r.end;
            }
            assert_eq!(next, segments, "{segments} segments, {n} parts");
        }
    }
    // The CI split of seed 1 (153 operations, 16 segments) into 4 parts
    // (M8; since M9, CI uses explicit ranges: the test below).
    let parts: Vec<_> = (0..4).map(|j| t_vault_1_part(16, j, 4)).collect();
    assert_eq!(parts, [0..8, 8..11, 11..14, 14..16]);
}

/// The explicit segment ranges in the workflow's Miri matrix (`part:`
/// values) are contiguous from segment 0 and the last is open-ended, so
/// together they run every segment of the case exactly once, whatever its
/// length. Also pins the M9 split of seed 1 (16 segments) into 5 parts.
#[test]
fn t_vault_1_ci_ranges_cover_every_segment_once() {
    let ci = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/.github/workflows/ci.yml"
    ))
    .expect("read ci.yml");
    let parts: Vec<Part> = ci
        .lines()
        .filter_map(|l| l.trim().strip_prefix("part: "))
        .map(|v| parse_part(v.trim_matches('"')))
        .collect();
    assert!(parts.len() >= 2, "the Miri matrix splits T-VAULT-1");
    let mut next = Some(0);
    for p in &parts {
        let Part::Segments(a, b) = *p else {
            panic!("CI uses explicit segment ranges: {p:?}");
        };
        assert_eq!(Some(a), next, "ranges are contiguous and in order");
        next = b;
    }
    assert_eq!(next, None, "the last range is open-ended");
    for segments in 0..=40 {
        let mut at = 0;
        for &p in &parts {
            let r = t_vault_1_segments(segments, Some(p));
            assert_eq!(r.start, at, "{segments} segments");
            at = r.end;
        }
        assert_eq!(at, segments, "{segments} segments");
    }
    let seed_1: Vec<_> = parts
        .iter()
        .map(|&p| t_vault_1_segments(16, Some(p)))
        .collect();
    assert_eq!(seed_1, [0..10, 10..12, 12..13, 13..14, 14..16]);
    // The parser: both forms, and a bad range is refused.
    assert_eq!(parse_part("2/4"), Part::Of(1, 4));
    assert_eq!(parse_part("3..7"), Part::Segments(3, Some(7)));
    assert_eq!(parse_part("14.."), Part::Segments(14, None));
    assert!(std::panic::catch_unwind(|| parse_part("5..5")).is_err());
}

#[test]
fn t_vault_1_model_matches_reference() {
    let seen = RefCell::new(BTreeMap::new());
    with_keys(|keys| {
        let sizes = if cfg!(miri) {
            vec![MIN_ARENA]
        } else {
            vec![MIN_ARENA, DEFAULT_ARENA]
        };
        let strategy = (
            prop::sample::select(sizes),
            // Under Miri, no prefill: ~120 KiB bodies per op are out of reach.
            0usize..=if cfg!(miri) { 0 } else { 30 },
            prop::collection::vec(op(), 0..=200),
        );
        let part = t_vault_1_part_env();
        let mut runner = TestRunner::new(cases(256));
        let res = runner.run(&strategy, |(size, fill, ops)| {
            t_vault_1_case(keys, size, fill, &ops, &seen, part)
        });
        if let Err(e) = res {
            panic!("T-VAULT-1: {e}");
        }
    });
    if cfg!(miri) || t_vault_1_part_env().is_some() {
        return;
    }
    // Non-vacuity: every operation succeeded somewhere, and every error
    // class was produced. Counts are summed over all cases.
    let seen = seen.into_inner();
    let count = |k: &str| seen.get(k).copied().unwrap_or(0);
    for kind in [
        "add",
        "set",
        "unset",
        "mv",
        "mvfield",
        "rm",
        "import",
        "import-suffix",
    ] {
        assert!(
            count(&format!("{kind}:ok")) > 0,
            "{kind} never succeeded: {seen:?}"
        );
    }
    for (kind, e) in [
        ("add", "EntryExists"),
        ("add", "Invalid"),
        ("mv", "EntryExists"),
        ("mv", "NoEntry"),
        ("mvfield", "FieldExists"),
        ("mvfield", "NoField"),
        ("set", "Invalid"),
        ("set", "Capacity"),
        ("unset", "NoField"),
        ("rm", "NoEntry"),
        ("import", "EntryExists"),
        ("import-suffix", "EntryExists"),
        ("import-suffix", "Invalid"),
    ] {
        assert!(
            count(&format!("{kind}:{e}")) > 0,
            "{kind}:{e} never seen: {seen:?}"
        );
    }
}

// ------------------------------------------------------------ T-VAULT-2

/// Near-duplicates and limit lengths: "a" and "a (imported)", "A", NFC
/// and NFD spellings, keys differing only in ASCII case.
fn collision_fixture() -> Ref {
    let f = |k: &str, sens, v: &str| (s(k), sens, s(v));
    BTreeMap::from([
        (
            s("a"),
            vec![f("user", false, "u1"), f("Password", true, "p1")],
        ),
        (s("a (imported)"), vec![f("pin", true, "0000")]),
        (s("A"), vec![]),
        (
            s("bank"),
            vec![
                f("username", false, "alice"),
                f("password", true, "c0rrect"),
                f("Notes", false, "l1\nl2"),
                f(&"k".repeat(64), false, ""),
            ],
        ),
        (s("\u{e9}"), vec![f("\u{fc}", false, "x")]),
        (
            s("e\u{301}"),
            vec![f("\u{dc}", false, "y"), f("\u{fc}", true, "z")],
        ),
        (s(&"x".repeat(256)), vec![]),
        (s(&"y".repeat(245)), vec![f("pin", true, "1")]),
    ])
}

/// Every colliding `add`, `mv`, `mvfield`, and `import` of `r`, with the
/// error it must return.
fn colliding(r: &Ref) -> Vec<(Act, E)> {
    let mut out = Vec::new();
    let one = |n: &[u8]| Ref::from([(n.to_vec(), vec![(s("k"), false, s("v"))])]);
    for (n, fs) in r {
        out.push((Act::Add(n.clone()), E::EntryExists));
        for o in r.keys().filter(|o| *o != n) {
            out.push((Act::Mv(o.clone(), n.clone()), E::EntryExists));
        }
        for (i, (old, ..)) in fs.iter().enumerate() {
            for (_, (new, ..)) in fs.iter().enumerate().filter(|(j, _)| *j != i) {
                for k in [
                    new.clone(),
                    new.to_ascii_uppercase(),
                    new.to_ascii_lowercase(),
                ] {
                    out.push((Act::MvField(n.clone(), old.clone(), k), E::FieldExists));
                }
            }
        }
        // Abort mode: the colliding name alone, and between new names.
        out.push((Act::Import(one(n), false), E::EntryExists));
        let mut mixed = one(n);
        mixed.insert(s("0 new first"), vec![]);
        mixed.insert(s("~ new last"), vec![(s("k"), true, s("v"))]);
        out.push((Act::Import(mixed, false), E::EntryExists));
        // Suffix mode: the suffixed name is taken too.
        if r.contains_key(&suffixed(n)) {
            out.push((Act::Import(one(n), true), E::EntryExists));
        }
        // Suffix mode: the suffixed name collides with another import.
        if n.len() + IMPORT_SUFFIX.len() <= format::MAX_NAME && !r.contains_key(&suffixed(n)) {
            let mut both = one(n);
            both.insert(suffixed(n), vec![]);
            out.push((Act::Import(both, true), E::EntryExists));
        }
    }
    out
}

/// T-VAULT-2 for one model: every colliding operation returns the expected
/// `Err`, and the model body and the vault file (bytes and directory) are
/// byte-identical to before. The CLI saves only after a successful
/// operation, so this applies the same rule.
fn t_vault_2_check(keys: &Keys<'_>, r: &Ref) -> Result<usize, TestCaseError> {
    let mut a = arena();
    let s = a.slots().expect("slots");
    let mut m = model_of(s.vault_a, s.vault_b, r);
    let mut disk = Disk::new();
    let mut h = keys.h0.clone();
    disk.save(m.seal(keys.dek, &mut h).expect("seal"));
    let file = disk.snapshot();
    let body = m.body().to_vec();
    let acts = colliding(r);
    for (i, (act, want)) in acts.iter().enumerate() {
        let got = model_apply(&mut m, act);
        prop_assert_eq!(got, Err(*want), "collision {} ({})", i, act.kind());
        if got.is_ok() {
            disk.save(m.seal(keys.dek, &mut h).expect("seal"));
        }
        prop_assert!(m.body() == body, "collision {i}: model changed");
        prop_assert!(m.scratch().is_empty(), "collision {i}: scratch not wiped");
        prop_assert!(disk.snapshot() == file, "collision {i}: file changed");
        same(&m, r, i, true)?;
    }
    // Positive control: a non-colliding change is saved and changes the file.
    m.add(b"zz fresh").expect("add");
    disk.save(m.seal(keys.dek, &mut h).expect("seal"));
    prop_assert!(disk.snapshot() != file, "positive control");
    Ok(acts.len())
}

#[test]
fn t_vault_2_collisions_leave_model_and_file_identical() {
    with_keys(|keys| {
        let n = t_vault_2_check(keys, &collision_fixture()).expect("T-VAULT-2");
        assert!(n > 100, "only {n} collisions exercised");
    });
}

/// A random valid model: generated entries (redacted in failure output),
/// built into a reference by [`build_ref`] inside the test.
#[derive(Clone, Debug)]
struct RefGen(Vec<GenEntry>, Vec<Index>);

fn ref_gen() -> impl Strategy<Value = RefGen> {
    let field = (lit_key(), any::<bool>(), value());
    let entry = (
        lit_name().prop_map(NameSel::Lit),
        prop::collection::vec(field, 0..5),
    );
    (
        prop::collection::vec(entry, 1..8),
        prop::collection::vec(any::<Index>(), 0..3),
    )
        .prop_map(|(es, sfx)| RefGen(es, sfx))
}

/// The valid part of `g`, at least one entry, plus some "x (imported)"
/// partners for secondary collisions.
fn build_ref(g: &RefGen) -> Ref {
    let mut r = import_ref(&Ref::new(), &g.0);
    if r.is_empty() {
        r.insert(s("a"), vec![]);
    }
    for i in &g.1 {
        let n = suffixed(&name_of(&r, &NameSel::Pick(*i)));
        if name_err(&n).is_none() {
            r.entry(n).or_default();
        }
    }
    r
}

#[test]
fn t_vault_2_random_models() {
    with_keys(|keys| {
        let mut runner = TestRunner::new(cases(64));
        let res = runner.run(&ref_gen(), |g| {
            t_vault_2_check(keys, &build_ref(&g)).map(|_| ())
        });
        if let Err(e) = res {
            panic!("T-VAULT-2: {e}");
        }
    });
}

// ------------------------------------------------------------ operations

fn sample() -> Ref {
    let mut r = collision_fixture();
    r.retain(|n, _| n.len() < 10);
    r
}

/// Runs `f` on a model holding `r` in a default-size arena.
fn with_model(r: &Ref, f: impl FnOnce(&mut Model<'_>)) {
    let mut a = arena();
    let s = a.slots().expect("slots");
    let mut m = model_of(s.vault_a, s.vault_b, r);
    f(&mut m);
}

/// One operation against the reference: same result, same state.
fn check_act(m: &mut Model<'_>, r: &mut Ref, act: &Act) -> Result<usize, E> {
    let cap = m.scratch().capacity();
    let want = ref_apply(r, act, cap);
    let got = model_apply(m, act);
    assert_eq!(got, want, "{}", act.kind());
    same(m, r, 0, true).expect("same");
    got
}

#[test]
fn new_on_empty_slot_is_the_empty_vault() {
    let mut a = arena();
    let s = a.slots().expect("slots");
    let m = Model::new(s.vault_a, s.vault_b).expect("model");
    assert!(m.is_empty());
    assert_eq!(m.body(), serialize(&Ref::new()));
    assert!(m.get(b"a").is_none());
}

#[test]
fn new_rejects_an_invalid_body() {
    let mut a = arena();
    let s = a.slots().expect("slots");
    let mut live = s.vault_a;
    let mut b = serialize(&sample());
    b[0] = b'X';
    put(&mut live, &b);
    assert!(matches!(
        Model::new(live, s.vault_b),
        Err(E::Format(F::BodyMagic))
    ));
}

#[test]
fn set_replaces_in_place_and_keeps_the_key_spelling() {
    let mut r = sample();
    with_model(&r.clone(), |m| {
        let act = Act::Set(s("bank"), s("PASSWORD"), s("new"));
        check_act(m, &mut r, &act).expect("set");
        let e = m.get(b"bank").expect("bank");
        let f: Vec<_> = e.fields.collect();
        assert_eq!(f[1].key, b"password");
        assert!(f[1].legacy_marker);
        assert_eq!(f[1].value, b"new");
        assert_eq!(f.len(), 4);
    });
}

/// The legacy markers of every field of `body`, in order.
fn markers(body: &[u8]) -> Vec<bool> {
    parse_body(body)
        .expect("canonical body")
        .flat_map(|e| e.fields.map(|f| f.legacy_marker))
        .collect()
}

/// T-FMT-5 (`vault` half): a body whose fields carry the legacy marker 0
/// opens as it is; every successful operation emits 1 on every field,
/// also for the fields it does not touch, and `import` accepts a body with
/// marker 0 and emits the merged fields with 1. A failing operation
/// rewrites nothing.
#[test]
fn t_fmt_5_vault_emits_the_legacy_marker_1_on_every_field() {
    let mut zero = sample();
    for f in zero.values_mut().flatten() {
        f.1 = false;
    }
    let n = zero.values().map(Vec::len).sum::<usize>();
    assert!(n >= 8, "positive control: the fixture has fields");
    let ops = [
        Act::Add(s("zz new")),
        Act::Set(s("bank"), s("password"), s("new")),
        Act::Set(s("A"), s("new key"), s("v")),
        Act::Unset(s("bank"), s("notes")),
        Act::Mv(s("bank"), s("bank")),
        Act::Mv(s("bank"), s("bank 2")),
        Act::MvField(s("a"), s("user"), s("login")),
        Act::Rm(s("A")),
        Act::Import(
            Ref::from([(s("new"), vec![(s("k"), false, s("v"))])]),
            false,
        ),
    ];
    for act in &ops {
        let mut r = zero.clone();
        with_model(&zero, |m| {
            assert_eq!(markers(m.body()), vec![false; n], "opened as stored");
            assert_eq!(m.body(), serialize(&zero), "opened byte-identical");
            let failing = Act::Add(s("bank"));
            assert_eq!(check_act(m, &mut r.clone(), &failing), Err(E::EntryExists));
            assert_eq!(m.body(), serialize(&zero), "a failing operation rewrote");
            if let Err(e) = check_act(m, &mut r, act) {
                panic!("{}: {e:?}", act.kind());
            }
            let now = markers(m.body());
            assert!(!now.is_empty(), "{}: fields left", act.kind());
            assert!(
                now.iter().all(|&b| b),
                "{}: a marker 0 survived",
                act.kind()
            );
        });
    }
    // An import of a marker-0 body into an empty vault.
    let mut r = Ref::new();
    with_model(&Ref::new(), |m| {
        assert_eq!(
            check_act(m, &mut r, &Act::Import(zero.clone(), false)),
            Ok(zero.len())
        );
        assert_eq!(markers(m.body()), vec![true; n]);
    });
}

#[test]
fn renames_to_self_are_not_collisions() {
    let mut r = sample();
    with_model(&r.clone(), |m| {
        // The content is unchanged (`check_act` compares with the
        // reference); the first rewrite only sets the legacy markers of
        // the fixture's marker-0 fields to 1 (T-FMT-5).
        check_act(m, &mut r, &Act::Mv(s("bank"), s("bank"))).expect("mv self");
        let before = m.body().to_vec();
        check_act(m, &mut r, &Act::Mv(s("bank"), s("bank"))).expect("mv self");
        assert_eq!(m.body(), before);
        // A case-only change of a key renames that field.
        let act = Act::MvField(s("bank"), s("password"), s("PassWord"));
        check_act(m, &mut r, &act).expect("mvfield case");
        let f: Vec<_> = m.get(b"bank").expect("bank").fields.collect();
        assert_eq!(f[1].key, b"PassWord");
        // Non-ASCII case is not folded: U+00FC and U+00DC are different keys.
        let act = Act::MvField(s("\u{e9}"), s("\u{fc}"), s("\u{dc}"));
        check_act(m, &mut r, &act).expect("mvfield non-ascii");
    });
}

#[test]
fn mv_reorders_and_keeps_fields() {
    let mut r = sample();
    with_model(&r.clone(), |m| {
        check_act(m, &mut r, &Act::Mv(s("bank"), s("0 first"))).expect("mv");
        check_act(m, &mut r, &Act::Mv(s("0 first"), s("\u{ff}last"))).expect("mv");
        assert_eq!(
            m.entries().last().expect("last").name,
            "\u{ff}last".as_bytes()
        );
    });
}

#[test]
fn input_validation_is_checked_first_and_named() {
    let mut r = sample();
    with_model(&r.clone(), |m| {
        let cases = [
            (Act::Add(s("")), F::NameLength(0)),
            (Act::Add(s(&"x".repeat(257))), F::NameLength(0)),
            (Act::Add(vec![0xff]), F::NameUtf8(0)),
            (Act::Add(s("a\u{1b}")), F::NameControl(0)),
            (Act::Add(s("a\u{85}")), F::NameControl(0)),
            (Act::Add(s("\u{a0}a")), F::NameWhitespace(0)),
            (Act::Add(s("a\u{3000}")), F::NameWhitespace(0)),
            (Act::Mv(s("nope"), s(" a")), F::NameWhitespace(0)),
            (Act::Set(s("nope"), s(""), s("v")), F::KeyLength(0)),
            (
                Act::Set(s("a"), s(&"k".repeat(65)), s("v")),
                F::KeyLength(0),
            ),
            (Act::Set(s("a"), vec![0xc3], s("v")), F::KeyUtf8(0)),
            (Act::Set(s("a"), s("a\tb"), s("v")), F::KeyControl(0)),
            (
                Act::Set(s("a"), s("k"), s(&"v".repeat(4097))),
                F::ValueLength(0),
            ),
            (Act::Set(s("a"), s("k"), vec![0xff]), F::ValueUtf8(0)),
            (Act::Set(s("a"), s("k"), s("a\rb")), F::ValueControl(0)),
            (Act::MvField(s("nope"), s("x"), s("")), F::KeyLength(0)),
        ];
        for (i, (act, e)) in cases.iter().enumerate() {
            let before = m.body().to_vec();
            assert_eq!(check_act(m, &mut r, act), Err(E::Invalid(*e)), "case {i}");
            assert_eq!(m.body(), before, "case {i}");
        }
        // At the limits: accepted.
        let ok = [
            Act::Add(s(&"x".repeat(256))),
            Act::Add(s(&"\u{1f511}".repeat(64))),
            Act::Set(s("a"), s(&"k".repeat(64)), s(&"v".repeat(4096))),
            Act::Set(s("a"), s("multi"), s(&"\u{e9}".repeat(2048))),
            Act::Set(s("a"), s("empty"), s("")),
            Act::Set(s("a"), s(" spaced key "), s("l1\nl2")),
            Act::Add(s("\u{202e}rtl")),
        ];
        for act in &ok {
            check_act(m, &mut r, act).expect("at the limit");
        }
    });
}

#[test]
fn missing_entries_and_fields() {
    let mut r = sample();
    with_model(&r.clone(), |m| {
        let cases = [
            (Act::Set(s("nope"), s("k"), s("v")), E::NoEntry),
            (Act::Set(s("Bank"), s("k"), s("v")), E::NoEntry),
            (Act::Unset(s("nope"), s("k")), E::NoEntry),
            (Act::Unset(s("bank"), s("nope")), E::NoField),
            (Act::Mv(s("nope"), s("new")), E::NoEntry),
            (Act::MvField(s("nope"), s("k"), s("j")), E::NoEntry),
            (Act::MvField(s("bank"), s("nope"), s("j")), E::NoField),
            (Act::Rm(s("nope")), E::NoEntry),
            (Act::Rm(s("e")), E::NoEntry),
        ];
        for (act, e) in &cases {
            assert_eq!(check_act(m, &mut r, act), Err(*e), "{}", act.kind());
        }
        check_act(m, &mut r, &Act::Unset(s("bank"), s("NOTES"))).expect("unset");
        check_act(m, &mut r, &Act::Rm(s("bank"))).expect("rm");
        assert!(m.get(b"bank").is_none());
    });
}

#[test]
fn field_and_entry_limits() {
    let mut r = Ref::from([(s("e"), Vec::new())]);
    with_model(&r.clone(), |m| {
        for i in 0..64 {
            let act = Act::Set(s("e"), s(&format!("k{i}")), s("v"));
            check_act(m, &mut r, &act).expect("field");
        }
        let act = Act::Set(s("e"), s("k64"), s("v"));
        assert_eq!(
            check_act(m, &mut r, &act),
            Err(E::Invalid(F::FieldCount(0)))
        );
        // Replacing an existing field at the limit is fine.
        check_act(m, &mut r, &Act::Set(s("e"), s("K63"), s("w"))).expect("replace");
    });
    // 10,000 entries: one more add or import entry is refused.
    let full: Ref = (0..format::MAX_ENTRIES)
        .map(|i| (s(&format!("{i:05}")), vec![]))
        .collect();
    let mut r = full.clone();
    let mut a = SecureArena::new(DEFAULT_ARENA, true).expect("arena");
    let s2 = a.slots().expect("slots");
    let mut m = model_of(s2.vault_a, s2.vault_b, &full);
    assert_eq!(m.len(), 10_000);
    let act = Act::Add(s("new"));
    assert_eq!(
        check_act(&mut m, &mut r, &act),
        Err(E::Invalid(F::EntryCount))
    );
    let act = Act::Import(Ref::from([(s("new"), vec![])]), false);
    assert_eq!(
        check_act(&mut m, &mut r, &act),
        Err(E::Invalid(F::EntryCount))
    );
    check_act(&mut m, &mut r, &Act::Rm(s("00000"))).expect("rm");
    check_act(&mut m, &mut r, &Act::Add(s("new"))).expect("add at the limit");
    // An import may likewise reach the limit, and not pass it.
    check_act(&mut m, &mut r, &Act::Rm(s("00001"))).expect("rm");
    let act = Act::Import(Ref::from([(s("imp"), vec![])]), false);
    assert_eq!(
        check_act(&mut m, &mut r, &act),
        Ok(1),
        "import at the limit"
    );
    assert_eq!(m.len(), 10_000);
}

#[test]
fn capacity_is_a_clean_error() {
    let mut a = SecureArena::new(MIN_ARENA, true).expect("arena");
    let s2 = a.slots().expect("slots");
    let cap = s2.vault_b.capacity();
    let mut r = Ref::from([(s("e"), Vec::new())]);
    let mut m = model_of(s2.vault_a, s2.vault_b, &r);
    let mut errors = 0;
    for i in 0..64 {
        let name = s(&format!("e{i:02}"));
        if check_act(&mut m, &mut r, &Act::Add(name.clone())).is_err() {
            errors += 1;
            continue;
        }
        for j in 0..10 {
            let act = Act::Set(name.clone(), s(&format!("k{j}")), s(&"v".repeat(4096)));
            let before = m.body().to_vec();
            match check_act(&mut m, &mut r, &act) {
                Ok(_) => {}
                Err(e) => {
                    assert_eq!(e, E::Capacity);
                    assert_eq!(m.body(), before);
                    errors += 1;
                }
            }
        }
    }
    assert!(errors > 0, "capacity never reached");
    assert!(m.body().len() <= cap);
}

#[test]
fn error_messages_are_fixed_and_content_free() {
    for e in [
        E::EntryExists,
        E::FieldExists,
        E::NoEntry,
        E::NoField,
        E::Capacity,
        E::Invalid(F::NameControl(3)),
    ] {
        let msg = e.message();
        assert!(!msg.is_empty());
        for secret in ["bank", "password", "hunter2", "3"] {
            assert!(!msg.contains(secret), "{e:?}");
        }
    }
    // Every variant (M9: T-COV-1 found the `Generation` arm unexecuted):
    // distinct fixed messages; `Format`, `Invalid` and `Crypto` pass the
    // inner error's message through unchanged.
    let own = [
        E::Capacity,
        E::Generation,
        E::EntryExists,
        E::FieldExists,
        E::NoEntry,
        E::NoField,
        E::NoCode,
        E::NoNumber,
        E::CodesExhausted,
    ];
    let mut seen = std::collections::HashSet::new();
    for e in own {
        let m = e.message();
        assert!(
            !m.is_empty() && m.bytes().all(|b| (b' '..=b'~').contains(&b)),
            "{e:?}"
        );
        assert!(seen.insert(m), "{e:?}: message shared with another variant");
    }
    for f in [F::Version, F::NameControl(3)] {
        assert_eq!(E::Format(f).message(), f.message());
        assert_eq!(E::Invalid(f).message(), f.message());
    }
    let c = crypto::Error::Auth;
    assert_eq!(E::Crypto(c).message(), c.message());
}

// ------------------------------------------------------------ import

#[test]
fn import_merges_with_suffixes_and_counts() {
    let mut r = sample();
    with_model(&r.clone(), |m| {
        let imp = Ref::from([
            (s("0 new"), vec![(s("k"), true, s("v"))]),
            (s("bank"), vec![(s("password"), true, s("other"))]),
            (s("e\u{301}"), vec![]),
            (s("zz"), vec![]),
        ]);
        let act = Act::Import(imp.clone(), false);
        assert_eq!(check_act(m, &mut r, &act), Err(E::EntryExists));
        assert_eq!(check_act(m, &mut r, &Act::Import(imp, true)), Ok(4));
        assert!(m.get(b"bank (imported)").is_some());
        assert!(m.get("e\u{301} (imported)".as_bytes()).is_some());
        // A suffixed name can sort after other imported names.
        let imp = Ref::from([(s("a"), vec![]), (s("a !"), vec![])]);
        assert_eq!(check_act(m, &mut r, &Act::Import(imp, true)), Ok(2));
        // Empty import: nothing changes, count 0.
        let before = m.body().to_vec();
        assert_eq!(check_act(m, &mut r, &Act::Import(Ref::new(), false)), Ok(0));
        assert_eq!(m.body(), before);
    });
}

#[test]
fn import_suffix_respects_the_name_limit() {
    let long = s(&"y".repeat(245));
    let longer = s(&"z".repeat(246));
    let mut r = Ref::from([(long.clone(), vec![]), (longer.clone(), vec![])]);
    with_model(&r.clone(), |m| {
        let imp = Ref::from([(s("a"), vec![]), (longer.clone(), vec![])]);
        let act = Act::Import(imp, true);
        assert_eq!(
            check_act(m, &mut r, &act),
            Err(E::Invalid(F::NameLength(1)))
        );
        let act = Act::Import(Ref::from([(long.clone(), vec![])]), true);
        assert_eq!(check_act(m, &mut r, &act), Ok(1));
        assert_eq!(m.get(&suffixed(&long)).expect("256 bytes").name.len(), 256);
    });
}

#[test]
fn import_one_save_one_generation() {
    with_keys(|keys| {
        let mut a = arena();
        let s2 = a.slots().expect("slots");
        let mut r = sample();
        let mut m = model_of(s2.vault_a, s2.vault_b, &r);
        let mut h = keys.h0.clone();
        let _ = m.seal(keys.dek, &mut h).expect("seal");
        let g = h.generation;
        let imp: Ref = (0..50).map(|i| (s(&format!("imp {i}")), vec![])).collect();
        let cap = m.scratch().capacity();
        assert_eq!(
            model_apply(&mut m, &Act::Import(imp.clone(), false)),
            Ok(50)
        );
        ref_apply(&mut r, &Act::Import(imp, false), cap).expect("ref");
        let file = m.seal(keys.dek, &mut h).expect("seal");
        assert_eq!(h.generation, g + 1);
        drop(m);
        let mut a2 = arena();
        let mut s3 = a2.slots().expect("slots");
        vault::open_with_kek(&file, keys.kek, &mut s3.dek, &mut s3.vault_a).expect("open");
        assert!(
            s3.vault_a.expose() == serialize(&r),
            "decrypted body differs"
        );
    });
}

/// The capacity rule of import: merged body + import body <= slot.
#[test]
fn import_capacity_rule() {
    let mut a = SecureArena::new(MIN_ARENA, true).expect("arena");
    let s2 = a.slots().expect("slots");
    let cap = s2.vault_b.capacity();
    let big = |tag: &str, n: usize| -> Ref {
        (0..n)
            .map(|i| {
                (
                    s(&format!("{tag}{i:03}")),
                    // Marker 1, as `vault` writes it, so that the undo below
                    // restores the same bytes (T-FMT-5).
                    vec![(s("v"), true, s(&"v".repeat(4000)))],
                )
            })
            .collect()
    };
    let mut r = big("live", 8);
    let mut m = model_of(s2.vault_a, s2.vault_b, &r);
    let mut ok = 0;
    let mut refused = 0;
    for n in 0..30 {
        let imp = big("imp", n);
        let before = m.body().to_vec();
        let mut probe = r.clone();
        match check_act(&mut m, &mut r, &Act::Import(imp.clone(), false)) {
            Ok(k) => {
                assert_eq!(k, n);
                ok += 1;
                // Undo, so every size is tried against the same live body.
                for name in imp.keys() {
                    check_act(&mut m, &mut r, &Act::Rm(name.clone())).expect("rm");
                }
                assert_eq!(m.body(), before);
            }
            Err(e) => {
                assert_eq!(e, E::Capacity);
                assert_eq!(m.body(), before);
                probe.extend(imp.clone());
                assert!(body_len(&probe) + body_len(&imp) > cap);
                refused += 1;
            }
        }
    }
    assert!(ok > 1 && refused > 1, "ok {ok}, refused {refused}");
}

/// The capacity rule of import holds also where the merge grows most: the
/// smallest entries the format allows (no fields; the 94 one-byte names,
/// then two-byte ones), every one of them clashing, so each gains the
/// 11-byte suffix. Each import is accepted exactly when the reference
/// model says the result fits (`check_act`), up to sizes it refuses.
#[test]
fn import_capacity_rule_when_every_entry_clashes() {
    let name = |i: u8| b'!' + i % 94;
    let names = |n: usize| -> Ref {
        (0..n)
            .map(|i| match u8::try_from(i) {
                Ok(i) if i < 94 => vec![name(i)],
                _ => {
                    let j = i - 94;
                    vec![
                        name(u8::try_from(j / 94).expect("name")),
                        name((j % 94) as u8),
                    ]
                }
            })
            .map(|n| (n, vec![]))
            .collect()
    };
    let (mut ok, mut refused) = (0, 0);
    let mut n = 16;
    while refused == 0 {
        let mut r = names(n);
        let mut a = SecureArena::new(MIN_ARENA, true).expect("arena");
        let s2 = a.slots().expect("slots");
        let mut m = model_of(s2.vault_a, s2.vault_b, &r);
        match check_act(&mut m, &mut r, &Act::Import(names(n), true)) {
            Ok(k) => {
                assert_eq!(k, n);
                ok += 1;
            }
            Err(e) => {
                assert_eq!(e, E::Capacity, "{n} entries");
                refused += 1;
            }
        }
        n += n / 4;
    }
    assert!(ok > 4, "ok {ok}");
}

/// Section 15.5: the import parsing path rejects every truncation of a
/// valid body (raw cut, and entries cut with a consistent prefix), with
/// the model unchanged and the scratch half wiped.
#[test]
fn import_rejects_invalid_bodies_and_every_truncation() {
    let imp = Ref::from([
        (
            s("i1"),
            vec![(s("password"), true, s("x\ny")), (s("u"), false, s(""))],
        ),
        (s("i2 \u{1f511}"), vec![(s("k"), false, s("\u{202e}"))]),
        (s("i3"), vec![]),
    ]);
    let body = serialize(&imp);
    let r = sample();
    with_model(&r, |m| {
        let before = m.body().to_vec();
        let mut check = |input: &[u8], what: &str| {
            put(m.scratch(), input);
            let got = m.import(false);
            assert!(matches!(got, Err(E::Invalid(_))), "{what}: {got:?}");
            assert_eq!(m.body(), before, "{what}");
            assert!(m.scratch().is_empty(), "{what}");
        };
        for cut in 0..body.len() {
            check(&body[..cut], &format!("cut {cut}"));
        }
        let content = u32::from_le_bytes(body[4..8].try_into().expect("4")) as usize;
        for cut in 0..content {
            let mut b = body[..12 + cut].to_vec();
            b[4..8].copy_from_slice(&u32::try_from(cut).expect("u32").to_le_bytes());
            b.resize(padded_len(cut).expect("len"), 0);
            check(&b, &format!("entries cut {cut}"));
        }
        let mut b = body.clone();
        b.extend_from_slice(&[0; BLOCK]);
        check(&b, "non-minimal padding");
        put(m.scratch(), &body);
        assert_eq!(m.import(false), Ok(3));
    });
}

/// `entry_at` (the index's parser) on every truncation of a body, at every
/// offset: never panics, and on the full body yields exactly the entries.
#[test]
fn entry_at_on_truncations_and_every_offset() {
    let body = serialize(&sample());
    let offsets: Vec<usize> = parse_body(&body)
        .expect("valid")
        .map(|e| e.offset)
        .collect();
    for cut in 0..=body.len() {
        for at in 0..=body.len() + 1 {
            let _ = entry_at(&body[..cut], at).map(|e| e.fields.count());
        }
    }
    for (e, &o) in parse_body(&body).expect("valid").zip(&offsets) {
        let got = entry_at(&body, o).expect("entry");
        assert_eq!(got.name, e.name);
        assert_eq!(got.offset, o);
        assert!(got.fields.map(|f| f.value).eq(e.fields.map(|f| f.value)));
    }
}

// ------------------------------------------------------------ seal

#[test]
fn seal_leaves_the_model_and_wipes_scratch() {
    with_keys(|keys| {
        let r = sample();
        with_model(&r, |m| {
            let before = m.body().to_vec();
            let mut h = keys.h0.clone();
            let file = m.seal(keys.dek, &mut h).expect("seal");
            assert_eq!(h.generation, 1);
            assert_eq!(m.body(), before);
            assert!(m.scratch().is_empty());
            let mut a = arena();
            let mut s2 = a.slots().expect("slots");
            vault::open_with_kek(&file, keys.kek, &mut s2.dek, &mut s2.vault_a).expect("open");
            assert!(
                s2.vault_a.expose() == before.as_slice(),
                "decrypted body differs"
            );
        });
    });
}

// ------------------------------------------------------------ T-FUZZ-6 corpus

/// `fuzz_import` input: flags (bit 0: suffix mode), u16 length of the
/// first body (imported into an empty vault), then the second body.
#[cfg_attr(miri, allow(dead_code))]
fn fuzz_input(flags: u8, first: &Ref, second: &Ref) -> Vec<u8> {
    let (a, b) = (serialize(first), serialize(second));
    let len = u16::try_from(a.len()).expect("u16").to_le_bytes();
    [&[flags][..], &len, &a, &b].concat()
}

#[cfg_attr(miri, allow(dead_code))]
fn corpus_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let live = sample();
    let fresh = Ref::from([(s("new"), vec![(s("k"), true, s("v"))])]);
    let clash = Ref::from([(s("bank"), vec![]), (s("zz"), vec![])]);
    let secondary = Ref::from([(s("a"), vec![])]);
    vec![
        ("seed-disjoint", fuzz_input(0, &live, &fresh)),
        ("seed-clash-abort", fuzz_input(0, &live, &clash)),
        ("seed-clash-suffix", fuzz_input(1, &live, &clash)),
        ("seed-secondary", fuzz_input(1, &live, &secondary)),
    ]
}

/// The committed seeds equal the generated ones. To regenerate after a
/// deliberate change: `PWV_WRITE_CORPUS=1 cargo test --test vault corpus`.
#[cfg(not(miri))]
#[test]
#[allow(clippy::disallowed_methods, reason = "writes fuzz seeds; test-only")]
fn fuzz_import_corpus_seeds_are_committed() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus/fuzz_import");
    let write = std::env::var_os("PWV_WRITE_CORPUS").is_some();
    for (name, bytes) in corpus_seeds() {
        let path = dir.join(name);
        if write {
            std::fs::create_dir_all(&dir).expect("mkdir");
            std::fs::write(&path, &bytes).expect("write seed");
        }
        let got = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(got == bytes, "{} is stale", path.display());
    }
}

// ------------------------------------------------------- session codes

/// A seeded code source (splitmix64): deterministic codes for the tests
/// whose subject is the table; T-VAULT-5 tests the statistics.
fn source(seed: u64) -> vault::Random {
    let mut x = seed;
    Box::new(move |b: &mut [u8]| {
        for byte in b {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *byte = (z ^ (z >> 31)).to_le_bytes()[0];
        }
        Ok(())
    })
}

/// The code table as the model shows it, per entry in name order: its
/// code, its name, and per field its number and key.
type Table = Vec<(Code, Vec<u8>, Vec<(Num, Vec<u8>)>)>;

fn table(m: &Model<'_>) -> Table {
    m.coded()
        .map(|(c, e)| {
            let (c2, nums) = m.codes(e.name).expect("codes of a listed entry");
            assert!(c == c2, "coded and codes disagree");
            assert_eq!(nums.len(), e.fields.clone().count(), "a number per field");
            let fields = nums
                .iter()
                .zip(e.fields.clone())
                .map(|(n, f)| (*n, f.key.to_vec()))
                .collect();
            (c, e.name.to_vec(), fields)
        })
        .collect()
}

/// What the table must hold after `act` succeeded, per entry name: its
/// code before (`None`: a fresh one), and per field its number before
/// (`None`: fresh). `r` is the reference before `act`.
type Expect = BTreeMap<Vec<u8>, (Option<Code>, Vec<Option<Num>>)>;

fn expected(before: &Table, r: &Ref, act: &Act) -> Expect {
    let mut x: Expect = before
        .iter()
        .map(|(c, n, fs)| {
            (
                n.clone(),
                (Some(*c), fs.iter().map(|f| Some(f.0)).collect()),
            )
        })
        .collect();
    let pos = |n: &[u8], k: &[u8]| r[n].iter().position(|f| ci(&f.0, k));
    match act {
        Act::Add(n) => {
            x.insert(n.clone(), (None, vec![]));
        }
        Act::Set(n, k, _) => {
            if pos(n, k).is_none() {
                x.get_mut(n).expect("entry").1.push(None);
            }
        }
        Act::Unset(n, k) => {
            let p = pos(n, k).expect("field");
            x.get_mut(n).expect("entry").1.remove(p);
        }
        Act::Mv(o, n) => {
            let e = x.remove(o).expect("entry");
            x.insert(n.clone(), e);
        }
        Act::MvField(..) => {}
        Act::Rm(n) => {
            x.remove(n);
        }
        Act::Import(imp, _) => {
            for (name, fs) in imp {
                let t = if r.contains_key(name) {
                    suffixed(name)
                } else {
                    name.clone()
                };
                x.insert(t, (None, vec![None; fs.len()]));
            }
        }
    }
    x
}

/// Every code ever assigned in the session, and per entry code the
/// numbers ever assigned in that entry.
#[derive(Default)]
struct Ever {
    codes: BTreeSet<Code>,
    nums: BTreeMap<Code, BTreeSet<Num>>,
}

/// T-VAULT-3's checks of `t` (the table after operation `at`) against `x`
/// (`None`: no expectation, the initial assignment): codes in range and
/// well formed (v); distinct codes, numbers distinct per entry (i); kept
/// codes and numbers unchanged, new ones never assigned before (ii, iii);
/// lookups by code and number select the right entry and field, and
/// retired codes and numbers select nothing (ii, iii). Messages name the
/// operation index only (rule 9).
fn check_table(
    m: &Model<'_>,
    t: &Table,
    x: Option<&Expect>,
    ever: &mut Ever,
    at: usize,
) -> Result<(), TestCaseError> {
    let mut codes = BTreeSet::new();
    for (c, name, fs) in t {
        let l = c.letters();
        prop_assert!(l.iter().all(u8::is_ascii_lowercase), "op {at}: letters");
        prop_assert!(
            Code::parse(&l) == Some(*c) && c.index() < ENTRY_CODES,
            "op {at}: code"
        );
        prop_assert!(codes.insert(*c), "op {at}: two entries share a code");
        let mut nums = BTreeSet::new();
        for (n, _) in fs {
            prop_assert!(Num::parse(&n.digits()) == Some(*n), "op {at}: number");
            prop_assert!(n.index() < FIELD_NUMBERS, "op {at}: number range");
            prop_assert!(nums.insert(*n), "op {at}: two fields share a number");
        }
        let (want_c, want_n) = match x {
            Some(x) => x
                .get(name)
                .cloned()
                .ok_or_else(|| TestCaseError::fail(format!("op {at}: an unexpected entry")))?,
            None => (None, vec![None; fs.len()]),
        };
        match want_c {
            Some(w) => prop_assert!(*c == w, "op {at}: an entry's code changed"),
            None => prop_assert!(ever.codes.insert(*c), "op {at}: a code was reused"),
        }
        prop_assert_eq!(fs.len(), want_n.len(), "op {}: field count", at);
        let seen = ever.nums.entry(*c).or_default();
        for ((n, _), w) in fs.iter().zip(&want_n) {
            match w {
                Some(w) => prop_assert!(n == w, "op {at}: a field's number changed"),
                None => prop_assert!(seen.insert(*n), "op {at}: a number was reused"),
            }
        }
        // Lookups select this entry and these fields.
        let e = m.by_code(*c);
        prop_assert!(
            e.is_ok_and(|e| e.name == name.as_slice()),
            "op {at}: by_code"
        );
        for (n, key) in fs {
            let f = m.by_number(*c, *n);
            prop_assert!(
                f.is_ok_and(|(e, f)| e.name == name.as_slice() && f.key == key.as_slice()),
                "op {at}: by_number"
            );
        }
    }
    if let Some(x) = x {
        prop_assert_eq!(t.len(), x.len(), "op {}: entry count", at);
    }
    // Retired codes and numbers select nothing.
    for c in ever.codes.difference(&codes) {
        prop_assert!(
            m.by_code(*c).err() == Some(E::NoCode),
            "op {at}: a retired code"
        );
        let n = Num::from_index(0).expect("00");
        prop_assert!(m.by_number(*c, n).is_err_and(|e| e == E::NoCode), "op {at}");
    }
    for (c, _, fs) in t {
        for n in &ever.nums[c] {
            if !fs.iter().any(|f| f.0 == *n) {
                let got = m.by_number(*c, *n).err();
                prop_assert!(got == Some(E::NoNumber), "op {at}: a retired number");
            }
        }
    }
    Ok(())
}

/// T-VAULT-3 (model-based, proptest, up to 200 operations including
/// failing ones), against the T-VAULT-1 reference and an identity map of
/// codes: see [`check_table`]; a failing operation leaves the table
/// identical (iv), also when it fails on capacity after its codes were
/// drawn (the smallest arena, prefilled to near capacity as in T-VAULT-1).
#[test]
fn t_vault_3_codes_follow_their_entries_and_fields() {
    let strategy = (
        any::<u64>(),
        prop::sample::select(vec![MIN_ARENA, DEFAULT_ARENA]),
        // 26 to 30 entries of about 4 KiB: within one value of capacity.
        26usize..=30,
        prop::collection::vec(op(), 1..=200),
    );
    let seen = RefCell::new(BTreeMap::<String, usize>::new());
    let mut runner = TestRunner::new(cases(32));
    runner
        .run(&strategy, |(seed, size, fill, ops)| {
            let mut a = SecureArena::new(size, true).expect("arena");
            let s = a.slots().expect("slots");
            let cap = s.vault_b.capacity();
            let mut r = if size == MIN_ARENA {
                filler(fill)
            } else {
                sample()
            };
            let mut live = s.vault_a;
            put(&mut live, &serialize(&r));
            let mut m = Model::with_random(live, s.vault_b, source(seed)).expect("model");
            let mut ever = Ever::default();
            let mut t = table(&m);
            check_table(&m, &t, None, &mut ever, 0)?;
            prop_assert_eq!(t.len(), r.len());
            for (at, op) in ops.iter().enumerate() {
                let act = resolve(&r, op);
                let before = r.clone();
                let want = ref_apply(&mut r, &act, cap);
                let got = model_apply(&mut m, &act);
                prop_assert_eq!(&got, &want, "op {} ({})", at, act.kind());
                let after = table(&m);
                let kind = match &act {
                    Act::Set(n, k, _)
                        if before
                            .get(n)
                            .is_some_and(|fs| fs.iter().any(|f| ci(&f.0, k))) =>
                    {
                        "set-replace"
                    }
                    Act::Set(..) => "set-new",
                    _ => act.kind(),
                };
                let outcome = label(&got);
                *seen
                    .borrow_mut()
                    .entry(format!("{kind}:{outcome}"))
                    .or_default() += 1;
                if got.is_err() {
                    prop_assert!(after == t, "op {at}: a failed op changed the table");
                } else {
                    let x = expected(&t, &before, &act);
                    check_table(&m, &after, Some(&x), &mut ever, at)?;
                }
                t = after;
            }
            Ok(())
        })
        .expect("T-VAULT-3");
    // Not vacuous: every kind of change succeeded and failed somewhere
    // (`failed_rewrites_leave_the_codes_unchanged` pins the capacity case).
    let seen = seen.into_inner();
    let count = |k: &str| seen.get(k).copied().unwrap_or(0);
    let kinds = [
        "add",
        "set-new",
        "set-replace",
        "unset",
        "mv",
        "mvfield",
        "rm",
    ];
    for kind in kinds.into_iter().chain(["import", "import-suffix"]) {
        let failed: usize = seen
            .iter()
            .filter(|(k, _)| k.starts_with(&format!("{kind}:")) && !k.ends_with(":ok"))
            .map(|(_, n)| n)
            .sum();
        let ok = count(&format!("{kind}:ok"));
        assert!(ok > 0 || cfg!(miri), "{kind} never succeeded: {seen:?}");
        assert!(failed > 0 || cfg!(miri), "{kind} never failed: {seen:?}");
    }
}

/// T-VAULT-4: exhaustion. One entry's 100 field numbers (64 fields at
/// most at a time, so with removals in between), then all 17,576 entry
/// codes (`add` and `rm`, at most 10,000 entries at a time): each code is
/// assigned once, and the next assignment is refused, with the model and
/// the table unchanged, by `set`, `add`, and `import` alike. Operations
/// that assign nothing still work.
#[test]
#[cfg_attr(miri, ignore = "17,576 rewrites: native only")]
fn t_vault_4_codes_run_out_cleanly() {
    let mut a = arena();
    let sl = a.slots().expect("slots");
    let mut m = Model::with_random(sl.vault_a, sl.vault_b, source(4)).expect("model");
    let key = |p: &str, i: usize| s(&format!("{p}{i:02}"));
    m.add(b"e").expect("add");
    for i in 0..64 {
        m.set(b"e", &key("k", i), b"v").expect("set");
    }
    for i in 0..36 {
        m.unset(b"e", &key("k", i)).expect("unset");
        m.set(b"e", &key("j", i), b"v").expect("set");
    }
    let mut seen = BTreeSet::new();
    let (_, nums) = m.codes(b"e").expect("e");
    assert_eq!(nums.len(), 64);
    seen.extend(nums.iter().copied());
    // At 64 fields the field limit comes first (Section 9.2 order); with
    // room for a field, no number is left.
    assert_eq!(m.set(b"e", b"new", b"v"), Err(E::Invalid(F::FieldCount(0))));
    m.unset(b"e", b"j35").expect("unset");
    let (body, t) = (m.body().to_vec(), table(&m));
    assert_eq!(m.set(b"e", b"new", b"v"), Err(E::CodesExhausted));
    assert!(
        m.body() == body && table(&m) == t,
        "a refused set changed the model"
    );
    assert!(m.scratch().is_empty());
    // Replacing a value, renaming a field, removing one: no new number.
    m.set(b"e", b"K40", b"w").expect("replace");
    m.mvfield(b"e", b"k40", b"renamed").expect("mvfield");
    m.unset(b"e", b"renamed").expect("unset");
    assert_eq!(m.set(b"e", b"k40", b"v"), Err(E::CodesExhausted));
    // Another entry has numbers of its own.
    m.add(b"f").expect("add");
    m.set(b"f", b"k", b"v").expect("set in another entry");
    // Entry codes: `e` and `f` took two (`e` goes now: its 63 fields make
    // every rewrite slow); 17,573 add-rm rounds take all but one; an
    // import of two is refused, then one add takes the last.
    let mut codes: BTreeSet<Code> = table(&m).iter().map(|e| e.0).collect();
    m.rm(b"e").expect("rm");
    for _ in 0..ENTRY_CODES - 3 {
        m.add(b"x").expect("add");
        assert!(
            codes.insert(m.codes(b"x").expect("x").0),
            "a code was reused"
        );
        m.rm(b"x").expect("rm");
    }
    let two = Ref::from([(s("i1"), vec![]), (s("i2"), vec![(s("k"), true, s("v"))])]);
    let (body, t) = (m.body().to_vec(), table(&m));
    put(m.scratch(), &serialize(&two));
    assert_eq!(m.import(false), Err(E::CodesExhausted));
    assert!(
        m.body() == body && table(&m) == t,
        "a refused import changed the model"
    );
    assert!(m.scratch().is_empty());
    m.add(b"last").expect("the last code");
    assert!(codes.insert(m.codes(b"last").expect("last").0));
    assert_eq!(codes.len(), ENTRY_CODES, "every code once");
    let (body, t) = (m.body().to_vec(), table(&m));
    assert_eq!(m.add(b"y"), Err(E::CodesExhausted));
    let one = Ref::from([(s("i1"), vec![])]);
    put(m.scratch(), &serialize(&one));
    assert_eq!(m.import(false), Err(E::CodesExhausted));
    assert!(
        m.body() == body && table(&m) == t,
        "a refused add changed the model"
    );
    // Checks before exhaustion still come first: an existing name.
    assert_eq!(m.add(b"f"), Err(E::EntryExists));
    // Renaming and removing still work, and keep or retire codes.
    let c = m.codes(b"last").expect("last").0;
    m.mv(b"last", b"a-first").expect("mv");
    assert_eq!(
        m.codes(b"a-first").expect("moved").0,
        c,
        "mv keeps the code"
    );
    m.rm(b"a-first").expect("rm");
    assert_eq!(m.by_code(c).err(), Some(E::NoCode));
    assert_eq!(
        m.add(b"z"),
        Err(E::CodesExhausted),
        "a retired code is not reused"
    );
}

/// An operation that draws codes and then fails on capacity (a new field,
/// an import) leaves the table as it was; the codes it drew are not
/// retired, so the next success is unaffected.
#[test]
fn failed_rewrites_leave_the_codes_unchanged() {
    let mut a = SecureArena::new(MIN_ARENA, true).expect("arena");
    let sl = a.slots().expect("slots");
    let r = filler(30);
    let mut live = sl.vault_a;
    put(&mut live, &serialize(&r));
    let mut m = Model::with_random(live, sl.vault_b, source(7)).expect("model");
    let t = table(&m);
    let big = s(&"v".repeat(4096));
    assert_eq!(m.set(b"fill 00", b"new", &big), Err(E::Capacity));
    assert!(
        table(&m) == t,
        "a set refused on capacity changed the table"
    );
    let imp = Ref::from([(s("imp"), vec![(s("k"), true, big.clone())])]);
    put(m.scratch(), &serialize(&imp));
    assert_eq!(m.import(false), Err(E::Capacity));
    assert!(
        table(&m) == t,
        "an import refused on capacity changed the table"
    );
    m.set(b"fill 00", b"new", b"v").expect("a small value fits");
    let after = table(&m);
    assert_eq!(after[0].2.len(), 2, "the new field has a number");
    assert!(after[1..] == t[1..] && after[0].0 == t[0].0);
}

/// Codes at open, the codes of `mv`, `mvfield`, `set` and `import`, the
/// lookups' errors, and the code and number forms.
#[test]
fn codes_at_open_and_lookups() {
    let r = sample();
    let mut a = arena();
    let s2 = a.slots().expect("slots");
    let mut live = s2.vault_a;
    put(&mut live, &serialize(&r));
    let mut m = Model::with_random(live, s2.vault_b, source(1)).expect("model");
    let t = table(&m);
    assert_eq!(t.len(), r.len(), "a code for every entry");
    for ((_, n, fs), (rn, rfs)) in t.iter().zip(&r) {
        assert!(n == rn && fs.len() == rfs.len(), "a number for every field");
    }
    // The same body and seed give the same codes; another seed, others.
    let mut b = arena();
    let s3 = b.slots().expect("slots");
    let mut live = s3.vault_a;
    put(&mut live, &serialize(&r));
    let again = Model::with_random(live, s3.vault_b, source(1)).expect("model");
    assert!(table(&again) == t, "deterministic under a seed");
    // Unknown code or number.
    let (c0, ..) = &t[0];
    let unused = (0..ENTRY_CODES)
        .filter_map(Code::from_index)
        .find(|c| t.iter().all(|e| e.0 != *c))
        .expect("an unused code");
    assert_eq!(m.by_code(unused).err(), Some(E::NoCode));
    let none = Num::from_index(99).filter(|n| t[0].2.iter().all(|f| f.0 != *n));
    if let Some(n) = none {
        assert_eq!(m.by_number(*c0, n).err(), Some(E::NoNumber));
    }
    assert_eq!(
        m.by_number(unused, Num::from_index(0).expect("00")).err(),
        Some(E::NoCode)
    );
    // A failing operation changes nothing; mv keeps the code.
    let first = t[0].1.clone();
    assert_eq!(m.mv(&first, &t[1].1), Err(E::EntryExists));
    assert!(table(&m) == t);
    m.mv(&first, b"zzz-last").expect("mv");
    assert_eq!(m.codes(b"zzz-last").expect("moved").0, *c0);
    let moved = table(&m);
    let p = moved
        .iter()
        .position(|e| e.1 == b"zzz-last")
        .expect("moved");
    assert!(p > 0 && moved[p].0 == *c0, "the code moved with the entry");
    // Import: existing entries keep their codes, merged ones get fresh
    // ones and fresh numbers.
    let before = table(&m);
    let imp = Ref::from([
        (
            s("imported"),
            vec![(s("a"), true, s("1")), (s("b"), true, s("2"))],
        ),
        (s("zzz-last"), vec![]),
    ]);
    put(m.scratch(), &serialize(&imp));
    assert_eq!(m.import(true), Ok(2));
    let after = table(&m);
    for (c, n, _) in &before {
        assert!(
            after.iter().any(|e| e.0 == *c && e.1 == *n),
            "an existing code changed"
        );
    }
    let new: Vec<_> = after
        .iter()
        .filter(|e| before.iter().all(|b| b.0 != e.0))
        .collect();
    assert_eq!(new.len(), 2);
    assert!(new.iter().any(|e| e.1 == b"imported" && e.2.len() == 2));
    assert!(
        new.iter()
            .any(|e| e.1 == suffixed(b"zzz-last") && e.2.is_empty())
    );
    // Forms: the extremes, and either case.
    assert_eq!(Code::from_index(0).expect("aaa").letters(), *b"aaa");
    assert_eq!(
        Code::from_index(ENTRY_CODES - 1).expect("zzz").letters(),
        *b"zzz"
    );
    assert_eq!(Code::from_index(27).expect("abb").letters(), *b"abb");
    assert_eq!(Code::from_index(ENTRY_CODES), None);
    assert_eq!(Code::parse(b"AbC"), Code::parse(b"abc"));
    assert_eq!(Code::parse(b"abc").map(Code::index), Some(28));
    for bad in [
        &b""[..],
        b"ab",
        b"abcd",
        b"ab1",
        b"a c",
        b"\xc3\xa9b",
        b"ab.",
    ] {
        assert_eq!(Code::parse(bad), None, "{bad:?}");
    }
    assert_eq!(Num::from_index(7).expect("07").digits(), *b"07");
    assert_eq!(Num::from_index(99).expect("99").digits(), *b"99");
    assert_eq!(Num::from_index(FIELD_NUMBERS), None);
    assert_eq!(Num::parse(b"42").map(Num::index), Some(42));
    for bad in [&b""[..], b"1", b"123", b"1a", b" 1", b"\xd9\xa1\xd9\xa2"] {
        assert_eq!(Num::parse(bad), None, "{bad:?}");
    }
}
