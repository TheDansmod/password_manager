//! In-memory model: an index over the decrypted plaintext held in the
//! arena; all entry operations and their validation (spec Sections 4, 9.2,
//! 12.2), and the file-level key lifecycle of Section 6.3 (init, unlock,
//! save, passwd), which joins `format` (header bytes as associated data)
//! and `crypto`, which share a layer and so may not use each other.
//!
//! Plaintext exists only in arena slots; files are ciphertext in ordinary
//! `Vec`s. [`Model`] holds the live and scratch halves of the vault double
//! buffer. Every operation validates, rewrites live into scratch, and swaps,
//! so on any error the live body is byte-identical to before.
//!
//! The model also keeps the session codes of Section 9.3 (an entry code
//! per entry, a field number per field), updated by the same operations
//! and committed only when an operation succeeds. The code table holds
//! numbers and positions only, never names, keys, or values, so it lives
//! on the ordinary heap.

use crate::crypto::{self, KdfOutcome, KdfParams};
use crate::format::{self, AAD_W_LEN, BodyWriter, EntryRef, HEADER_LEN, Header};
use crate::secmem::{KEY_LEN, SecretSlot};
use crate::sys;
use core::cmp::Ordering;

/// A lifecycle failure. Messages are fixed and secret-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The file or body violates the format.
    Format(format::Error),
    /// A cryptographic failure (including authentication).
    Crypto(crypto::Error),
    /// The payload does not fit the arena's vault slot.
    Capacity,
    /// The generation counter would overflow.
    Generation,
    /// User input or an imported body violates the format.
    Invalid(format::Error),
    /// The new entry name is taken.
    EntryExists,
    /// The new field key is taken in the entry (ASCII case-insensitive).
    FieldExists,
    /// No entry has that name.
    NoEntry,
    /// The entry has no field with that key.
    NoField,
    /// No entry has that session code.
    NoCode,
    /// The entry has no field with that session number.
    NoNumber,
    /// Every code of the scope was assigned in this session.
    CodesExhausted,
}

impl Error {
    /// Fixed, secret-free message for this error.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            Error::Format(e) | Error::Invalid(e) => e.message(),
            Error::Crypto(e) => e.message(),
            Error::Capacity => "vault too large for secure memory; raise --arena-size",
            Error::Generation => "generation counter overflow",
            Error::EntryExists => "an entry with that name already exists",
            Error::FieldExists => "the entry already has a field with that key",
            Error::NoEntry => "no such entry",
            Error::NoField => "no such field",
            Error::NoCode => "no entry has that code in this session",
            Error::NoNumber => "that entry has no field with that number",
            Error::CodesExhausted => {
                "no unused codes are left in this session; quit and start pwv again"
            }
        }
    }
}

impl From<format::Error> for Error {
    fn from(e: format::Error) -> Self {
        Error::Format(e)
    }
}

impl From<crypto::Error> for Error {
    fn from(e: crypto::Error) -> Self {
        Error::Crypto(e)
    }
}

/// Creates the key material of a new vault (Section 6.3, init): random
/// vault ID, salt, and DEK (into `dek`); KEK from `pw` (NFC form) into
/// `kek`, used to wrap the DEK, then wiped. The returned header has
/// generation 0 and no payload: the first [`save`] writes generation 1.
///
/// # Errors
/// [`crypto::Error::KdfParams`] below the write floor; any KDF error.
pub fn init(
    pw: &[u8],
    params: KdfParams,
    kek: &mut SecretSlot<'_>,
    dek: &mut SecretSlot<'_>,
    require_locked: bool,
) -> Result<(Header, KdfOutcome), Error> {
    let mut vault_id = [0u8; 16];
    crypto::fill_random(&mut vault_id)?;
    keyslot(vault_id, 0, pw, params, kek, dek, require_locked)
}

/// Rekeys for `passwd` (Section 6.3): fresh salt, fresh DEK (into
/// `new_dek`), fresh wrap nonce, optionally new KDF parameters; the vault
/// ID and generation are kept. Re-encrypt by passing the result and
/// `new_dek` to [`save`], which draws a fresh payload nonce; adopt the new
/// DEK only once that file is safely written.
///
/// # Errors
/// As [`init`].
pub fn passwd(
    old: &Header,
    new_pw: &[u8],
    params: Option<KdfParams>,
    kek: &mut SecretSlot<'_>,
    new_dek: &mut SecretSlot<'_>,
    require_locked: bool,
) -> Result<(Header, KdfOutcome), Error> {
    let p = params.unwrap_or(KdfParams {
        m_kib: old.kdf_m_kib,
        t: old.kdf_t,
    });
    keyslot(
        old.vault_id,
        old.generation,
        new_pw,
        p,
        kek,
        new_dek,
        require_locked,
    )
}

fn keyslot(
    vault_id: [u8; 16],
    generation: u64,
    pw: &[u8],
    params: KdfParams,
    kek: &mut SecretSlot<'_>,
    dek: &mut SecretSlot<'_>,
    require_locked: bool,
) -> Result<(Header, KdfOutcome), Error> {
    let params = KdfParams::for_write(params.m_kib, params.t)?;
    let mut h = Header {
        vault_id,
        kdf_m_kib: params.m_kib,
        kdf_t: params.t,
        // Fresh per write, as the wrap nonce (`wrap_dek`) and DEK below.
        salt: crypto::random()?,
        wrap_nonce: [0; 24],
        wrapped_dek: [0; 48],
        generation,
        payload_nonce: [0; 24],
        payload_len: 0,
    };
    dek.set_len(KEY_LEN).map_err(|_| crypto::Error::Length)?;
    let res = crypto::fill_random(dek.expose_mut())
        .and_then(|()| crypto::derive_kek(pw, &h.salt, params, kek, require_locked))
        .and_then(|out| {
            let aad = h.encode();
            let aad_w = aad.get(..AAD_W_LEN).ok_or(crypto::Error::Length)?;
            (h.wrap_nonce, h.wrapped_dek) = crypto::wrap_dek(kek.expose(), dek.expose(), aad_w)?;
            Ok(out)
        });
    kek.clear();
    match res {
        Ok(out) => Ok((h, out)),
        Err(e) => {
            dek.clear();
            Err(e.into())
        }
    }
}

/// Saves (Section 6.3): validates `body` (a padded canonical body in an
/// arena slot), increments the generation, draws a fresh payload nonce,
/// encrypts `body` in place, copies header, ciphertext, and tag into the
/// returned file, then decrypts `body` back in place (which also verifies
/// the file). `h` is updated only on success. The wrap is unchanged.
///
/// # Errors
/// Any body error; [`Error::Generation`]; a crypto error.
pub fn save(dek: &[u8], h: &mut Header, body: &mut [u8]) -> Result<Vec<u8>, Error> {
    format::parse_body(body)?;
    let mut n = h.clone();
    n.generation = n.generation.checked_add(1).ok_or(Error::Generation)?;
    n.payload_len = u32::try_from(body.len()).map_err(|_| Error::Capacity)?;
    n.payload_nonce = crypto::random()?;
    let aad = n.encode();
    format::parse_header(&aad)?;
    let tag = crypto::seal(dek, &n.payload_nonce, &aad, body)?;
    let mut file = Vec::with_capacity(n.file_len());
    for part in [&aad[..], &*body, &tag] {
        file.extend_from_slice(part);
    }
    let restored = crypto::open(dek, &n.payload_nonce, &aad, body, &tag);
    sys::scrub_stack();
    restored?;
    *h = n;
    Ok(file)
}

/// The first half of [`unlock`]: parses the header, NFC-normalises `pw`
/// into `nfc`, and derives the KEK into `kek`, which the caller wipes
/// after [`open_with_kek`]. Separate so that `cli` can report the
/// [`KdfOutcome`] also when the password then proves wrong. `locked`:
/// refuse unless the KDF memory can be locked.
///
/// # Errors
/// Any format or crypto error. `pw` and `nfc` are always empty on return.
pub fn derive(
    file: &[u8],
    pw: &mut SecretSlot<'_>,
    nfc: &mut SecretSlot<'_>,
    kek: &mut SecretSlot<'_>,
    locked: bool,
) -> Result<KdfOutcome, Error> {
    let mut run = || -> Result<KdfOutcome, Error> {
        let h = format::parse_header(file)?;
        crypto::normalize(pw.expose(), nfc)?;
        pw.clear();
        let (m_kib, t) = (h.kdf_m_kib, h.kdf_t);
        let p = KdfParams { m_kib, t };
        Ok(crypto::derive_kek(nfc.expose(), &h.salt, p, kek, locked)?)
    };
    let derived = run();
    pw.clear();
    nfc.clear();
    derived
}

/// Unlocks (Section 6.3 and the unlock data flow of Section 4): parses the
/// header, NFC-normalises `pw` into `nfc`, derives the KEK, unwraps the
/// DEK, wipes the KEK and both password slots, then decrypts and validates
/// the body in `body`. Both tag failures are the one [`crypto::Error::Auth`].
///
/// # Errors
/// Any format, crypto, or capacity error. On any error `dek` and `body`
/// are empty; `pw`, `nfc`, and `kek` are always empty on return.
#[allow(clippy::too_many_arguments, reason = "one slot per role, no struct")]
pub fn unlock(
    file: &[u8],
    pw: &mut SecretSlot<'_>,
    nfc: &mut SecretSlot<'_>,
    kek: &mut SecretSlot<'_>,
    dek: &mut SecretSlot<'_>,
    body: &mut SecretSlot<'_>,
    require_locked: bool,
) -> Result<(Header, KdfOutcome), Error> {
    let res = derive(file, pw, nfc, kek, require_locked)
        .and_then(|out| Ok((open_with_kek(file, kek.expose(), dek, body)?, out)));
    kek.clear();
    sys::scrub_stack();
    res
}

/// The post-KDF half of [`unlock`]: unwraps the DEK with `kek`, copies the
/// ciphertext into `body`, decrypts it in place, and validates it.
///
/// # Errors
/// As [`unlock`]; on any error `dek` and `body` are empty.
pub fn open_with_kek(
    file: &[u8],
    kek: &[u8],
    dek: &mut SecretSlot<'_>,
    body: &mut SecretSlot<'_>,
) -> Result<Header, Error> {
    let res = open_inner(file, kek, dek, body);
    if res.is_err() {
        dek.clear();
        body.clear();
    }
    res
}

fn open_inner(
    file: &[u8],
    kek: &[u8],
    dek: &mut SecretSlot<'_>,
    body: &mut SecretSlot<'_>,
) -> Result<Header, Error> {
    let (h, ct, tag) = format::split_file(file)?;
    let aad = file.get(..HEADER_LEN).ok_or(format::Error::HeaderLength)?;
    let aad_w = aad.get(..AAD_W_LEN).ok_or(format::Error::HeaderLength)?;
    let unwrapped = crypto::unwrap_dek(kek, &h.wrap_nonce, &h.wrapped_dek, aad_w, dek);
    // A wrong password still copies and authenticates the payload, so
    // that both tag failures cost the same work (review finding R-10);
    // the unwrap's error is returned whatever this gives, and `open`
    // wipes `body`. The stand-in key is the KEK just derived: the right
    // length, secret, and not the DEK, so the vault's own payload fails.
    // Not a constant: a fixed key is a hard-coded key (CodeQL), and
    // anyone could craft a payload that authenticates under it. Nothing
    // is ever sealed under this key; it only verifies and is dropped.
    let key = unwrapped.as_ref().map_or(kek, |()| dek.expose());
    let opened = body.set_len(ct.len()).map(|()| {
        body.expose_mut().copy_from_slice(ct);
        crypto::open(key, &h.payload_nonce, aad, body.expose_mut(), tag)
    });
    unwrapped?;
    opened.map_err(|_| Error::Capacity)??;
    format::parse_body(body.expose())?;
    Ok(h)
}

/// Adopts the DEK of a completed `passwd`: copies `new_dek` into `dek` and
/// wipes `new_dek`.
///
/// # Errors
/// [`crypto::Error::Length`] if `new_dek` does not hold a key.
pub fn adopt_dek(dek: &mut SecretSlot<'_>, new_dek: &mut SecretSlot<'_>) -> Result<(), Error> {
    if new_dek.len() != KEY_LEN {
        return Err(crypto::Error::Length.into());
    }
    dek.set_len(KEY_LEN).map_err(|_| crypto::Error::Length)?;
    dek.expose_mut().copy_from_slice(new_dek.expose());
    new_dek.clear();
    Ok(())
}

/// Appended to a colliding imported name with `--on-conflict suffix`.
pub const IMPORT_SUFFIX: &[u8] = b" (imported)";

/// One entry of a rewrite: its new name (plus suffix) and, unless it is
/// new, its source record. Holds borrowed slices of arena slots only.
struct Item<'b> {
    name: &'b [u8],
    suffix: &'static [u8],
    src: Option<EntryRef<'b>>,
    /// Its position in the live body, if it comes from there (for the
    /// code table).
    from: Option<usize>,
}

impl Item<'_> {
    fn full(&self) -> impl Iterator<Item = &u8> {
        self.name.iter().chain(self.suffix)
    }
}

/// The field change applied to one entry of a rewrite.
enum Edit<'b> {
    None,
    Set(&'b [u8], &'b [u8]),
    Unset(&'b [u8]),
    Rename(&'b [u8], &'b [u8]),
}

fn user(e: format::Error) -> Error {
    match e {
        format::Error::Capacity => Error::Capacity,
        e => Error::Invalid(e),
    }
}

fn items(body: &[u8]) -> Result<Vec<Item<'_>>, Error> {
    let entries = format::parse_body(body)?;
    Ok(entries
        .enumerate()
        .map(|(i, e)| Item {
            from: Some(i),
            ..item(e.name, b"", Some(e))
        })
        .collect())
}

fn item<'b>(name: &'b [u8], suffix: &'static [u8], src: Option<EntryRef<'b>>) -> Item<'b> {
    Item {
        name,
        suffix,
        src,
        from: None,
    }
}

fn find(items: &[Item<'_>], name: &[u8]) -> Result<usize, usize> {
    items.binary_search_by(|it| it.name.cmp(name))
}

/// The entry `name` and the index of its field `key` (ASCII case-folded).
fn field(items: &[Item<'_>], name: &[u8], key: &[u8]) -> Result<(usize, Option<usize>), Error> {
    let i = find(items, name).map_err(|_| Error::NoEntry)?;
    let e = items.get(i).and_then(|it| it.src.as_ref());
    let f = e.and_then(|e| {
        e.fields
            .clone()
            .position(|f| f.key.eq_ignore_ascii_case(key))
    });
    Ok((i, f))
}

/// The first `n` bytes of the (empty) scratch slot, or all of it, for
/// writing. Callers pass a bound on what they can write, so the wipe after
/// an operation scales with the body, not with the slot.
fn room<'s>(scratch: &'s mut SecretSlot<'_>, n: usize) -> Result<&'s mut [u8], Error> {
    scratch
        .set_len(n.min(scratch.capacity()))
        .map_err(|_| Error::Capacity)?;
    Ok(scratch.expose_mut())
}

/// The plan of one operation: edits the item list (from the live body)
/// and names the entry and field change to apply, or refuses.
type Plan<'p, 'b> = &'p mut dyn FnMut(&mut Vec<Item<'b>>) -> Result<(usize, Edit<'b>), Error>;

/// Rewrites `live` into `scratch` according to `plan`. One operation adds
/// at most 1 + 64 + 1 + 2 + 4096 = 4,164 content bytes (`set` of a new
/// field: key length, key, flags, value length, value), and `live.len()`
/// is a multiple of `BLOCK` and at least 12 + its content, so the new
/// padded length is at most `BLOCK * ceil((live.len() + 4164) / BLOCK)` =
/// `live.len() + 2 * BLOCK` (review finding R-14 corrected the bound):
/// `out` is shorter only when it is the whole slot, and `Capacity` is
/// unchanged.
fn rewrite<'b>(
    live: &'b [u8],
    scratch: &mut SecretSlot<'_>,
    plan: Plan<'_, 'b>,
) -> Result<usize, Error> {
    let out = room(scratch, live.len() + 2 * format::BLOCK)?;
    let mut it = items(live)?;
    let (at, edit) = plan(&mut it)?;
    emit(out, &it, at, &edit)
}

/// Writes `items` (sorted) as a canonical body into `out`, applying `edit`
/// to entry `at`. Returns the padded length. Every body the model emits
/// goes through here, and every field gets the legacy marker 1 (Section
/// 7.2), whatever the source body held.
fn emit(out: &mut [u8], items: &[Item<'_>], at: usize, edit: &Edit<'_>) -> Result<usize, Error> {
    let mut w = BodyWriter::new(out);
    for (i, it) in items.iter().enumerate() {
        w.entry_suffixed(it.name, it.suffix).map_err(user)?;
        let hit = |k: &[u8]| match edit {
            Edit::Set(key, ..) | Edit::Unset(key) | Edit::Rename(key, _) => {
                i == at && k.eq_ignore_ascii_case(key)
            }
            Edit::None => false,
        };
        let mut done = false;
        for f in it.src.iter().flat_map(|e| e.fields.clone()) {
            let r = match edit {
                _ if !hit(f.key) => w.field(f.key, true, f.value),
                Edit::Set(_, v) => w.field(f.key, true, v),
                Edit::Rename(_, new) => w.field(new, true, f.value),
                Edit::Unset(_) | Edit::None => Ok(()),
            };
            r.map_err(user)?;
            done |= hit(f.key);
        }
        if let (Edit::Set(k, v), true, false) = (edit, i == at, done) {
            w.field(k, true, v).map_err(user)?;
        }
    }
    w.finish().map_err(user)
}

// ---- Session codes (Section 9.3, "Session codes").

/// Number of entry codes: three letters `a` to `z`.
pub const ENTRY_CODES: usize = 17_576;
/// Number of field numbers in each entry: two digits.
pub const FIELD_NUMBERS: usize = 100;

/// The session code of an entry: three letters, `aaa` to `zzz`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Code(u16);

impl Code {
    /// The code with index `i` (`0..ENTRY_CODES`, in letter order).
    #[must_use]
    pub fn from_index(i: usize) -> Option<Code> {
        u16::try_from(i).ok().filter(|_| i < ENTRY_CODES).map(Code)
    }

    /// Its index, `0..ENTRY_CODES`.
    #[must_use]
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// The three letters, lower case.
    #[must_use]
    pub fn letters(self) -> [u8; 3] {
        let i = self.0;
        let letter = |v: u16| b'a' + u8::try_from(v % 26).unwrap_or(0);
        [letter(i / 676), letter(i / 26), letter(i)]
    }

    /// Parses three ASCII letters, in either case.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Code> {
        let [a, b, c] = text else {
            return None;
        };
        let mut i = 0u16;
        for &l in [a, b, c] {
            if !l.is_ascii_alphabetic() {
                return None;
            }
            i = i * 26 + u16::from(l.to_ascii_lowercase() - b'a');
        }
        Some(Code(i))
    }
}

/// The session number of a field within its entry: `00` to `99`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Num(u8);

impl Num {
    /// The number `i` (`0..FIELD_NUMBERS`).
    #[must_use]
    pub fn from_index(i: usize) -> Option<Num> {
        u8::try_from(i).ok().filter(|_| i < FIELD_NUMBERS).map(Num)
    }

    /// Its value, `0..FIELD_NUMBERS`.
    #[must_use]
    pub fn index(self) -> usize {
        usize::from(self.0)
    }

    /// The two digits.
    #[must_use]
    pub fn digits(self) -> [u8; 2] {
        [b'0' + self.0 / 10 % 10, b'0' + self.0 % 10]
    }

    /// Parses exactly two ASCII digits.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Num> {
        match text {
            [a, b] if a.is_ascii_digit() && b.is_ascii_digit() => {
                Some(Num((a - b'0') * 10 + (b - b'0')))
            }
            _ => None,
        }
    }
}

/// A source of random bytes for session codes: the OS CSPRNG in
/// production ([`crypto::fill_random`]), a seeded generator in tests. A
/// closure, not a trait (Section 17, rule 7); `vault` may not use `gen`,
/// which is in the same layer.
pub type Random = Box<dyn FnMut(&mut [u8]) -> Result<(), crypto::Error>>;

/// Most 32-bit draws for one index before giving up. Each is rejected with
/// probability below 2^-17 (`n` is at most 17,576), so all 16 are rejected
/// with probability below 2^-272: selection ends after a fixed number of
/// draws, never by chance.
const DRAWS: usize = 16;

/// An unbiased index in `0..n` (`n >= 1`): a 32-bit draw `v` is accepted
/// below the largest multiple of `n`, and then `v mod n` is uniform.
fn pick(
    n: usize,
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), crypto::Error>,
) -> Result<usize, Error> {
    let n = u64::try_from(n)
        .ok()
        .filter(|&n| n >= 1)
        .ok_or(crypto::Error::Random)?;
    let range = 1u64 << 32;
    let limit = range - range % n;
    for _ in 0..DRAWS {
        let mut b = [0u8; 4];
        rng(&mut b)?;
        let v = u64::from(u32::from_le_bytes(b));
        if v < limit {
            return usize::try_from(v % n).map_err(|_| crypto::Error::Random.into());
        }
    }
    Err(crypto::Error::Random.into())
}

/// Marks a fresh code in `used` (a bit set; set bits are taken, and the
/// bits past the scope are set) and returns it: the `k`-th clear bit, for
/// a uniform `k` among the clear bits, so every fresh code is equally
/// likely.
fn fresh(
    used: &mut [u64],
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), crypto::Error>,
) -> Result<usize, Error> {
    let free: u32 = used.iter().map(|w| w.count_zeros()).sum();
    if free == 0 {
        return Err(Error::CodesExhausted);
    }
    let mut k = pick(free as usize, rng)?;
    for (i, w) in used.iter_mut().enumerate() {
        let zeros = w.count_zeros() as usize;
        if k < zeros {
            let mut clear = !*w;
            for _ in 0..k {
                clear &= clear - 1;
            }
            let bit = clear.trailing_zeros();
            *w |= 1 << bit;
            return Ok(i * 64 + bit as usize);
        }
        k -= zeros;
    }
    Err(Error::CodesExhausted)
}

/// A bit set over `0..n` with the bits from `n` to the end of the last
/// word set, so that only `0..n` is ever free.
fn scope(n: usize) -> Vec<u64> {
    let mut v = vec![0u64; n.div_ceil(64)];
    if let (Some(last), r @ 1..) = (v.last_mut(), n % 64) {
        *last = !0 << r;
    }
    v
}

/// The codes of one entry: its code, its fields' numbers in field order,
/// and the numbers ever assigned in it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Coded {
    code: Code,
    nums: Vec<Num>,
    used: [u64; 2],
}

/// The field numbers of a new entry: none used; bits 100 to 127 set.
const FIELD_SCOPE: [u64; 2] = [0, !0 << (FIELD_NUMBERS - 64)];

impl Coded {
    /// Appends a fresh number for a new last field.
    fn push(
        &mut self,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), crypto::Error>,
    ) -> Result<(), Error> {
        let n = fresh(&mut self.used, rng)?;
        self.nums
            .push(Num::from_index(n).ok_or(Error::CodesExhausted)?);
        Ok(())
    }
}

/// The code table (Section 9.3): per entry, in name order, its codes; and
/// the entry codes ever assigned in this session.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Codes {
    entries: Vec<Coded>,
    used: Vec<u64>,
}

impl Codes {
    /// An entry with a fresh code and `fields` fresh numbers.
    fn entry(
        &mut self,
        fields: usize,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), crypto::Error>,
    ) -> Result<Coded, Error> {
        let c = fresh(&mut self.used, rng)?;
        let mut e = Coded {
            code: Code::from_index(c).ok_or(Error::CodesExhausted)?,
            nums: Vec::new(),
            used: FIELD_SCOPE,
        };
        for _ in 0..fields {
            e.push(rng)?;
        }
        Ok(e)
    }

    /// Entry `i`'s codes. The table always has one row per entry, so a
    /// missing row is reported as a missing entry (never expected).
    fn row(&mut self, i: usize) -> Result<&mut Coded, Error> {
        self.entries.get_mut(i).ok_or(Error::NoEntry)
    }

    fn insert(&mut self, i: usize, e: Coded) -> Result<(), Error> {
        if i > self.entries.len() {
            return Err(Error::NoEntry);
        }
        self.entries.insert(i, e);
        Ok(())
    }

    fn remove(&mut self, i: usize) -> Result<Coded, Error> {
        if i >= self.entries.len() {
            return Err(Error::NoEntry);
        }
        Ok(self.entries.remove(i))
    }
}

/// The model: the live canonical body, the scratch half, and an index of
/// entry offsets (not secret) for lookups. Names, keys, and values are
/// only ever borrowed from the slots.
pub struct Model<'a> {
    live: SecretSlot<'a>,
    scratch: SecretSlot<'a>,
    index: Vec<usize>,
    /// The session codes, one row per entry of `index`.
    codes: Codes,
    rng: Random,
}

impl<'a> Model<'a> {
    /// Takes the two vault halves. `live` holds a decrypted body (unlock),
    /// or is empty for a new vault (init). Every entry gets a fresh code,
    /// and every field a fresh number, from the OS CSPRNG.
    ///
    /// # Errors
    /// [`Error::Format`] if `live` is not a valid body;
    /// [`crypto::Error::Random`] if no random bytes are available.
    pub fn new(live: SecretSlot<'a>, scratch: SecretSlot<'a>) -> Result<Self, Error> {
        Model::with_random(live, scratch, Box::new(crypto::fill_random))
    }

    /// [`Model::new`] with the session codes drawn from `rng` (tests
    /// inject a seeded source).
    ///
    /// # Errors
    /// As [`Model::new`].
    pub fn with_random(
        live: SecretSlot<'a>,
        scratch: SecretSlot<'a>,
        rng: Random,
    ) -> Result<Self, Error> {
        let mut m = Model {
            live,
            scratch,
            index: Vec::new(),
            codes: Codes {
                entries: Vec::new(),
                used: scope(ENTRY_CODES),
            },
            rng,
        };
        if m.live.is_empty() {
            let r = emit(room(&mut m.scratch, format::BLOCK)?, &[], 0, &Edit::None);
            m.adopt(r)?;
        } else {
            m.reindex()?;
        }
        let mut codes = m.codes.clone();
        for e in format::parse_body(m.live.expose())? {
            let row = codes.entry(e.fields.count(), m.rng.as_mut())?;
            codes.entries.push(row);
        }
        m.codes = codes;
        Ok(m)
    }

    /// The live canonical body (padded), for saving and comparison.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.live.expose()
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether the vault has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The entries in name order, borrowed from the live half.
    pub fn entries(&self) -> impl Iterator<Item = EntryRef<'_>> {
        let body = self.live.expose();
        self.index
            .iter()
            .filter_map(move |&o| format::entry_at(body, o))
    }

    /// The entry named exactly `name` (binary search over the index).
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<EntryRef<'_>> {
        self.at(self.position(name)?)
    }

    /// The name-order position of the entry named exactly `name`.
    fn position(&self, name: &[u8]) -> Option<usize> {
        let body = self.live.expose();
        let cmp =
            |&o: &usize| format::entry_at(body, o).map_or(Ordering::Less, |e| e.name.cmp(name));
        self.index.binary_search_by(cmp).ok()
    }

    fn at(&self, i: usize) -> Option<EntryRef<'_>> {
        format::entry_at(self.live.expose(), *self.index.get(i)?)
    }

    /// The entries in name order with their session codes.
    pub fn coded(&self) -> impl Iterator<Item = (Code, EntryRef<'_>)> {
        self.codes
            .entries
            .iter()
            .map(|c| c.code)
            .zip(self.entries())
    }

    /// The session code of the entry named exactly `name`, and the numbers
    /// of its fields, in field order.
    #[must_use]
    pub fn codes(&self, name: &[u8]) -> Option<(Code, &[Num])> {
        let c = self.codes.entries.get(self.position(name)?)?;
        Some((c.code, &c.nums))
    }

    /// The entry whose session code is `code`.
    ///
    /// # Errors
    /// [`Error::NoCode`].
    pub fn by_code(&self, code: Code) -> Result<EntryRef<'_>, Error> {
        let i = self.codes.entries.iter().position(|c| c.code == code);
        i.and_then(|i| self.at(i)).ok_or(Error::NoCode)
    }

    /// The entry whose session code is `code`, and its field numbered `num`.
    ///
    /// # Errors
    /// [`Error::NoCode`]; [`Error::NoNumber`].
    pub fn by_number(
        &self,
        code: Code,
        num: Num,
    ) -> Result<(EntryRef<'_>, format::FieldRef<'_>), Error> {
        let i = self.codes.entries.iter().position(|c| c.code == code);
        let (i, row) = i
            .and_then(|i| Some((i, self.codes.entries.get(i)?)))
            .ok_or(Error::NoCode)?;
        let e = self.at(i).ok_or(Error::NoCode)?;
        let f = row.nums.iter().position(|&n| n == num);
        let f = f
            .and_then(|f| e.fields.clone().nth(f))
            .ok_or(Error::NoNumber)?;
        Ok((e, f))
    }

    /// The scratch half. `import` reads its input from here (Section 12.2:
    /// stdin is read into the scratch half); every operation overwrites it
    /// and leaves it empty.
    pub fn scratch(&mut self) -> &mut SecretSlot<'a> {
        &mut self.scratch
    }

    /// [`Model::adopt`], then the code table `next`, if the operation
    /// changed it: on any error the table stays as it was.
    fn commit(&mut self, written: Result<usize, Error>, next: Option<Codes>) -> Result<(), Error> {
        self.adopt(written)?;
        if let Some(t) = next {
            self.codes = t;
        }
        Ok(())
    }

    /// Makes a body written into scratch the live half; zeroizes the old
    /// one. On error, wipes scratch and keeps live.
    fn adopt(&mut self, written: Result<usize, Error>) -> Result<(), Error> {
        let res = written.and_then(|l| self.scratch.set_len(l).map_err(|_| Error::Capacity));
        if res.is_ok() {
            core::mem::swap(&mut self.live, &mut self.scratch);
        }
        self.scratch.clear();
        res.and_then(|()| self.reindex())
    }

    fn reindex(&mut self) -> Result<(), Error> {
        let entries = format::parse_body(self.live.expose())?;
        self.index = entries.map(|e| e.offset).collect();
        Ok(())
    }

    /// `add`: a new entry without fields, with a fresh code.
    ///
    /// # Errors
    /// [`Error::Invalid`] (name rules, 10,000 entries);
    /// [`Error::EntryExists`]; [`Error::CodesExhausted`];
    /// [`Error::Capacity`].
    pub fn add(&mut self, name: &[u8]) -> Result<(), Error> {
        format::check_name(name, 0).map_err(Error::Invalid)?;
        let (codes, rng, mut next) = (&self.codes, &mut self.rng, None);
        let r = rewrite(self.live.expose(), &mut self.scratch, &mut |it| {
            let pos = find(it, name).err().ok_or(Error::EntryExists)?;
            if it.len() >= format::MAX_ENTRIES as usize {
                return Err(Error::Invalid(format::Error::EntryCount));
            }
            let mut t = codes.clone();
            let row = t.entry(0, rng.as_mut())?;
            t.insert(pos, row)?;
            next = Some(t);
            it.insert(pos, item(name, b"", None));
            Ok((usize::MAX, Edit::None))
        });
        self.commit(r, next)
    }

    /// `set`: replaces the value of the field matching `key` (ASCII
    /// case-insensitive; its position, spelling, and number are kept), or
    /// appends a new field with a fresh number.
    ///
    /// # Errors
    /// [`Error::Invalid`] (key and value rules, 64 fields);
    /// [`Error::NoEntry`]; [`Error::CodesExhausted`]; [`Error::Capacity`].
    pub fn set(&mut self, name: &[u8], key: &[u8], value: &[u8]) -> Result<(), Error> {
        format::check_key(key, 0).map_err(Error::Invalid)?;
        format::check_value(value, 0).map_err(Error::Invalid)?;
        let (codes, rng, mut next) = (&self.codes, &mut self.rng, None);
        let r = rewrite(self.live.expose(), &mut self.scratch, &mut |it| {
            let (i, f) = field(it, name, key)?;
            let n = it
                .get(i)
                .and_then(|x| x.src.as_ref())
                .map_or(0, |e| e.fields.clone().count());
            if f.is_none() && n >= usize::from(format::MAX_FIELDS) {
                return Err(Error::Invalid(format::Error::FieldCount(0)));
            }
            // A new field is appended, with a fresh number; a replaced one
            // keeps its own.
            if f.is_none() {
                let mut t = codes.clone();
                t.row(i)?.push(rng.as_mut())?;
                next = Some(t);
            }
            Ok((i, Edit::Set(key, value)))
        });
        self.commit(r, next)
    }

    /// `unset`: removes the field matching `key` (ASCII case-insensitive);
    /// its number is retired.
    ///
    /// # Errors
    /// [`Error::NoEntry`]; [`Error::NoField`].
    pub fn unset(&mut self, name: &[u8], key: &[u8]) -> Result<(), Error> {
        let (codes, mut next) = (&self.codes, None);
        let r = rewrite(
            self.live.expose(),
            &mut self.scratch,
            &mut |it| match field(it, name, key)? {
                (i, Some(f)) => {
                    let mut t = codes.clone();
                    let row = t.row(i)?;
                    if f >= row.nums.len() {
                        return Err(Error::NoField);
                    }
                    row.nums.remove(f);
                    next = Some(t);
                    Ok((i, Edit::Unset(key)))
                }
                (_, None) => Err(Error::NoField),
            },
        );
        self.commit(r, next)
    }

    /// `mv`: renames an entry, which keeps its code. Refuses a `new` name
    /// held by another entry (B4); renaming an entry to its own name
    /// changes nothing.
    ///
    /// # Errors
    /// [`Error::Invalid`]; [`Error::NoEntry`]; [`Error::EntryExists`];
    /// [`Error::Capacity`].
    pub fn mv(&mut self, old: &[u8], new: &[u8]) -> Result<(), Error> {
        format::check_name(new, 0).map_err(Error::Invalid)?;
        let (codes, mut next) = (&self.codes, None);
        let r = rewrite(self.live.expose(), &mut self.scratch, &mut |it| {
            let i = find(it, old).map_err(|_| Error::NoEntry)?;
            let mut item = it.remove(i);
            let pos = find(it, new).err().ok_or(Error::EntryExists)?;
            item.name = new;
            it.insert(pos, item);
            // The entry keeps its code at its new position.
            let mut t = codes.clone();
            let row = t.remove(i)?;
            t.insert(pos, row)?;
            next = Some(t);
            Ok((usize::MAX, Edit::None))
        });
        self.commit(r, next)
    }

    /// `mvfield`: renames the field matching `old`, which keeps its
    /// number. Refuses a `new` key
    /// that matches another field of the entry under ASCII case-folding
    /// (B4); a case-only rename of the field itself is allowed.
    ///
    /// # Errors
    /// [`Error::Invalid`]; [`Error::NoEntry`]; [`Error::NoField`];
    /// [`Error::FieldExists`]; [`Error::Capacity`].
    pub fn mvfield(&mut self, name: &[u8], old: &[u8], new: &[u8]) -> Result<(), Error> {
        format::check_key(new, 0).map_err(Error::Invalid)?;
        let r = rewrite(self.live.expose(), &mut self.scratch, &mut |it| {
            let (i, f) = field(it, name, old)?;
            let f = f.ok_or(Error::NoField)?;
            let (_, g) = field(it, name, new)?;
            if g.is_some_and(|g| g != f) {
                return Err(Error::FieldExists);
            }
            Ok((i, Edit::Rename(old, new)))
        });
        self.adopt(r)
    }

    /// `rm`: deletes an entry; its code and numbers are retired.
    ///
    /// # Errors
    /// [`Error::NoEntry`].
    pub fn rm(&mut self, name: &[u8]) -> Result<(), Error> {
        let (codes, mut next) = (&self.codes, None);
        let r = rewrite(self.live.expose(), &mut self.scratch, &mut |it| {
            let i = find(it, name).map_err(|_| Error::NoEntry)?;
            it.remove(i);
            let mut t = codes.clone();
            t.remove(i)?;
            next = Some(t);
            Ok((usize::MAX, Edit::None))
        });
        self.commit(r, next)
    }

    /// `import` (Section 12.2): merges the body the caller read into the
    /// scratch half. With `suffix`, an imported name equal to an existing
    /// one gets [`IMPORT_SUFFIX`]; any remaining collision (without
    /// `suffix`, or a suffixed name that is taken) is refused. The import
    /// is moved to the top of scratch and merged into the bottom, so the
    /// merged body plus the import must fit the slot. Returns the number
    /// of imported entries. Merged entries get fresh codes; existing ones
    /// keep theirs. The scratch half is empty afterwards.
    ///
    /// # Errors
    /// [`Error::Invalid`] (the import's exact constraint and entry index;
    /// a suffixed name over 256 bytes; 10,000 entries);
    /// [`Error::EntryExists`]; [`Error::CodesExhausted`];
    /// [`Error::Capacity`].
    pub fn import(&mut self, suffix: bool) -> Result<usize, Error> {
        let (mut n, mut next) = (0, None);
        let r = self.merge(suffix, &mut n, &mut next);
        self.commit(r, next).map(|()| n)
    }

    fn merge(
        &mut self,
        suffix: bool,
        n: &mut usize,
        next: &mut Option<Codes>,
    ) -> Result<usize, Error> {
        let len = self.scratch.len();
        format::parse_body(self.scratch.expose()).map_err(Error::Invalid)?;
        // The merge adds at most the import's content (< len) and a suffix
        // (11 bytes) per imported entry (each at least 5 bytes): < 4 * len.
        let buf = room(&mut self.scratch, self.live.len() + 5 * len + format::BLOCK)?;
        let at = buf.len() - len;
        buf.copy_within(..len, at);
        let (out, top) = buf.split_at_mut(at);
        out.fill(0);
        let mut it = items(self.live.expose())?;
        let live = it.len();
        for (i, e) in format::parse_body(top)?.enumerate() {
            let clash = it.get(..live).is_some_and(|l| find(l, e.name).is_ok());
            if clash && !suffix {
                return Err(Error::EntryExists);
            }
            let sfx = if clash { IMPORT_SUFFIX } else { b"" };
            if e.name.len() + sfx.len() > format::MAX_NAME {
                let i = u32::try_from(i).map_err(|_| format::Error::EntryCount)?;
                return Err(Error::Invalid(format::Error::NameLength(i)));
            }
            it.push(item(e.name, sfx, Some(e)));
        }
        *n = it.len() - live;
        it.sort_by(|a, b| a.full().cmp(b.full()));
        if it
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.full().eq(b.full())))
        {
            return Err(Error::EntryExists);
        }
        if it.len() > format::MAX_ENTRIES as usize {
            return Err(Error::Invalid(format::Error::EntryCount));
        }
        // Existing entries keep their codes; merged ones get fresh codes
        // and numbers.
        let mut t = Codes {
            entries: Vec::with_capacity(it.len()),
            used: self.codes.used.clone(),
        };
        for x in &it {
            let row = if let Some(i) = x.from {
                self.codes.entries.get(i).cloned().ok_or(Error::NoEntry)?
            } else {
                let fields = x.src.as_ref().map_or(0, |e| e.fields.clone().count());
                t.entry(fields, self.rng.as_mut())?
            };
            t.entries.push(row);
        }
        *next = Some(t);
        emit(out, &it, usize::MAX, &Edit::None)
    }

    /// Seals the live body for saving (Section 4, save data flow): copies
    /// it into the scratch half, encrypts it there with [`save`], copies
    /// the ciphertext out, and wipes scratch. The live half is unchanged.
    ///
    /// # Errors
    /// As [`save`].
    pub fn seal(&mut self, dek: &[u8], h: &mut Header) -> Result<Vec<u8>, Error> {
        let r = self
            .scratch
            .set_len(self.live.len())
            .map_err(|_| Error::Capacity);
        let r = r.and_then(|()| {
            self.scratch
                .expose_mut()
                .copy_from_slice(self.live.expose());
            save(dek, h, self.scratch.expose_mut())
        });
        self.scratch.clear();
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::{Rng, SeedableRng};

    /// A seeded `ChaCha20Rng` as a code source (`rand_chacha` 0.10.0:
    /// `Rng` and `SeedableRng` from its re-exported `rand_core` 0.10.1).
    fn seeded(seed: u64) -> impl FnMut(&mut [u8]) -> Result<(), crypto::Error> {
        let mut r = ChaCha20Rng::seed_from_u64(seed);
        move |b| {
            r.fill_bytes(b);
            Ok(())
        }
    }

    /// Pearson's statistic of `counts` against equal expected counts.
    fn chi_square(counts: &[u32]) -> f64 {
        let total: f64 = counts.iter().map(|&c| f64::from(c)).sum();
        let want = total / f64::from(u32::try_from(counts.len()).unwrap());
        counts
            .iter()
            .map(|&c| (f64::from(c) - want).powi(2) / want)
            .sum()
    }

    /// `n` first assignments, each from a fresh copy of `start`.
    fn first_codes(start: &[u64], cells: usize, n: usize, seed: u64) -> Vec<u32> {
        let mut rng = seeded(seed);
        let mut counts = vec![0u32; cells];
        for _ in 0..n {
            let mut used = start.to_vec();
            let c = fresh(&mut used, &mut rng).unwrap();
            counts[c] += 1;
        }
        counts
    }

    /// T-VAULT-5: over 10^5 assignments from a seeded source, the first
    /// entry code (from an empty table) and the first field number pass a
    /// chi-square test at alpha = 1e-6: critical values 18,480.628 for
    /// 17,575 degrees of freedom and 180.792 for 99 (the regularized
    /// upper incomplete gamma, solved by bisection; the same method gives
    /// T-GEN-3's 172.747 for 93). With half the numbers taken, only free
    /// numbers come out, uniformly (49 degrees of freedom: 111.136).
    #[test]
    fn t_vault_5_fresh_codes_are_uniform() {
        let counts = first_codes(&scope(ENTRY_CODES), ENTRY_CODES, 100_000, 5);
        let x = chi_square(&counts);
        assert!(x < 18_480.628, "entry codes: chi-square {x:.1}");
        let counts = first_codes(&FIELD_SCOPE, FIELD_NUMBERS, 100_000, 6);
        let x = chi_square(&counts);
        assert!(x < 180.792, "field numbers: chi-square {x:.1}");
        // Even numbers taken: every draw is odd, and the odd ones uniform.
        let mut half = FIELD_SCOPE;
        for n in (0..FIELD_NUMBERS).step_by(2) {
            half[n / 64] |= 1 << (n % 64);
        }
        let counts = first_codes(&half, FIELD_NUMBERS, 100_000, 7);
        assert!(counts.iter().step_by(2).all(|&c| c == 0), "a taken number");
        let odd: Vec<u32> = counts.iter().skip(1).step_by(2).copied().collect();
        let x = chi_square(&odd);
        assert!(x < 111.136, "free field numbers: chi-square {x:.1}");
    }

    /// Fresh codes run out exactly at the scope's size, each code once,
    /// and `pick` gives up after `DRAWS` rejected draws instead of looping.
    #[test]
    fn fresh_codes_exhaust_the_scope_and_pick_is_bounded() {
        let mut rng = seeded(8);
        let mut used = FIELD_SCOPE;
        let mut seen: Vec<usize> = (0..FIELD_NUMBERS)
            .map(|_| fresh(&mut used, &mut rng).unwrap())
            .collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..FIELD_NUMBERS).collect::<Vec<_>>());
        assert_eq!(fresh(&mut used, &mut rng), Err(Error::CodesExhausted));
        assert_eq!(used, [!0, !0]);
        // 2^32 - 1 is rejected for n = 3 (limit 2^32 - 1): every draw.
        let mut calls = 0;
        let mut high = |b: &mut [u8]| {
            calls += 1;
            b.fill(0xff);
            Ok(())
        };
        assert_eq!(pick(3, &mut high), Err(crypto::Error::Random.into()));
        assert_eq!(calls, DRAWS);
        // A failing source is passed on at once.
        let mut broken = |_: &mut [u8]| Err(crypto::Error::Random);
        assert_eq!(pick(3, &mut broken), Err(crypto::Error::Random.into()));
        assert_eq!(pick(0, &mut seeded(9)), Err(crypto::Error::Random.into()));
        // The bits past the scope are taken.
        let s = scope(ENTRY_CODES);
        assert_eq!(s.len(), 275);
        assert_eq!(s.iter().map(|w| w.count_zeros()).sum::<u32>(), 17_576);
        assert_eq!(scope(128), vec![0, 0]);
    }

    /// The code table refuses a row outside it as a missing entry and is
    /// then unchanged: `insert` accepts `0..=len`, `remove` only `0..len`.
    #[test]
    fn code_table_refuses_rows_out_of_range() {
        let mut rng = seeded(10);
        let mut t = Codes {
            entries: Vec::new(),
            used: scope(ENTRY_CODES),
        };
        let e = t.entry(2, &mut rng).unwrap();
        assert_eq!(t.remove(0), Err(Error::NoEntry));
        assert_eq!(t.insert(1, e.clone()), Err(Error::NoEntry));
        assert!(t.entries.is_empty());
        assert_eq!(t.insert(0, e.clone()), Ok(()));
        assert_eq!(t.insert(2, e.clone()), Err(Error::NoEntry));
        assert_eq!(t.remove(1), Err(Error::NoEntry));
        assert_eq!(t.entries, vec![e.clone()]);
        assert_eq!(t.remove(0), Ok(e));
        assert!(t.entries.is_empty());
    }

    /// `unset` refuses with `NoField`, and changes neither the body nor
    /// the code table, when the table has no number for the field: a table
    /// out of step with the body (never expected) fails closed instead of
    /// panicking. With the table restored, the same `unset` succeeds.
    #[test]
    fn unset_refuses_a_field_without_a_number() {
        let mut a = crate::secmem::SecureArena::new(crate::secmem::MIN_ARENA, true).expect("arena");
        let s = a.slots().expect("slots");
        let mut m = Model::with_random(s.vault_a, s.vault_b, Box::new(seeded(11))).expect("model");
        m.add(b"a").unwrap();
        m.set(b"a", b"k", b"v").unwrap();
        let body = m.body().to_vec();
        let good = m.codes.clone();
        m.codes.entries[0].nums.clear();
        let bad = m.codes.clone();
        assert_eq!(m.unset(b"a", b"K"), Err(Error::NoField));
        assert_eq!(m.body(), &body[..]);
        assert_eq!(m.codes, bad);
        m.codes = good;
        assert_eq!(m.unset(b"a", b"K"), Ok(()));
        assert_eq!(m.codes(b"a").map(|(_, n)| n.len()), Some(0));
    }
}
