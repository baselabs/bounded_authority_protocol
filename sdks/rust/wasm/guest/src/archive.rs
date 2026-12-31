//! Dedicated archive slot and closed borrowed preflight; no trust is read from archive bytes.
use super::abi::{Limits, Reader, Writer, REQUEST_SLOT};
use bap::facts::{AnchoredExportFacts, NotEvaluated};
#[cfg(target_arch = "wasm32")]
use bap::types::ArchivedObject;
use bap::types::{
    ExpectedAnchor, ExpectedAnchoredExport, ExpectedChain, ExpectedKeyTransition,
    HistoricalKeyChain, HistoricalPublicKey, ValidityUpperBound,
};
use bap::{Bounds, Invalid, Result};
use bounded_authority_protocol as bap;
pub const ARCHIVE_SLOT: usize = 12_582_912;
#[derive(Clone, Copy)]
struct Anchor<'a> {
    id: &'a str,
    time: i64,
    hash: [u8; 32],
    chain: &'a str,
    fingerprint: [u8; 32],
    kid: &'a str,
    sequence: i64,
}
struct Key<'a> {
    id: &'a str,
    public: [u8; 32],
    from: i64,
    before: ValidityUpperBound,
}
struct Transition<'a> {
    id: &'a str,
    chain: &'a str,
    time: i64,
    current: &'a str,
    current_fp: [u8; 32],
    next: &'a str,
    next_fp: [u8; 32],
}
pub struct Request<'a> {
    bytes: &'a [u8],
    observed: &'a str,
    keys_at: usize,
    keys: u32,
    chain: &'a str,
    first: i64,
    last: i64,
    rows: i64,
    previous: [u8; 32],
    head: [u8; 32],
    start: Anchor<'a>,
    transitions_at: usize,
    transitions: u32,
    end: Anchor<'a>,
    digest: [u8; 32],
    version: &'a str,
    limits: Limits<'a>,
}
fn hash(r: &mut Reader<'_>) -> Result<[u8; 32]> {
    r.take(32)?.try_into().map_err(|_| Invalid)
}
fn text<'a>(r: &mut Reader<'a>, limits: &Limits<'_>, name: &str) -> Result<&'a str> {
    let s = r.text(limits.get(name))?;
    if s.is_empty() {
        Err(Invalid)
    } else {
        Ok(s)
    }
}
fn number(r: &mut Reader<'_>, limits: &Limits<'_>) -> Result<i64> {
    let n = r.i64()?;
    if n.unsigned_abs() > limits.get("integer_magnitude") {
        Err(Invalid)
    } else {
        Ok(n)
    }
}
fn key<'a>(r: &mut Reader<'a>, l: &Limits<'_>) -> Result<Key<'a>> {
    let id = text(r, l, "kid_bytes")?;
    let public = hash(r)?;
    let from = number(r, l)?;
    let before = match r.byte()? {
        0 => ValidityUpperBound::Unbounded,
        1 => ValidityUpperBound::Bounded(number(r, l)?),
        _ => return Err(Invalid),
    };
    Ok(Key {
        id,
        public,
        from,
        before,
    })
}
fn anchor<'a>(r: &mut Reader<'a>, l: &Limits<'_>) -> Result<Anchor<'a>> {
    Ok(Anchor {
        id: text(r, l, "identifier_bytes")?,
        time: number(r, l)?,
        hash: hash(r)?,
        chain: text(r, l, "identifier_bytes")?,
        fingerprint: hash(r)?,
        kid: text(r, l, "kid_bytes")?,
        sequence: number(r, l)?,
    })
}
fn transition<'a>(r: &mut Reader<'a>, l: &Limits<'_>) -> Result<Transition<'a>> {
    Ok(Transition {
        id: text(r, l, "identifier_bytes")?,
        chain: text(r, l, "identifier_bytes")?,
        time: number(r, l)?,
        current: text(r, l, "kid_bytes")?,
        current_fp: hash(r)?,
        next: text(r, l, "kid_bytes")?,
        next_fp: hash(r)?,
    })
}
fn parse<'a>(bytes: &'a [u8], l: Limits<'a>) -> Result<Request<'a>> {
    let mut r = Reader::new(bytes);
    let observed = text(&mut r, &l, "object_version_bytes")?;
    let keys = r.u32()?;
    if keys == 0 || u64::from(keys) > l.get("key_transitions") + 1 {
        return Err(Invalid);
    }
    let keys_at = r.at;
    for _ in 0..keys {
        key(&mut r, &l)?;
    }
    let chain = text(&mut r, &l, "identifier_bytes")?;
    let first = number(&mut r, &l)?;
    let last = number(&mut r, &l)?;
    let rows = number(&mut r, &l)?;
    if first < 1 || last < first || rows < 1 || rows as u64 > l.get("chain_rows") {
        return Err(Invalid);
    }
    let previous = hash(&mut r)?;
    let head = hash(&mut r)?;
    let start = anchor(&mut r, &l)?;
    let transitions = r.u32()?;
    if u64::from(transitions) > l.get("key_transitions") || keys != transitions + 1 {
        return Err(Invalid);
    }
    let transitions_at = r.at;
    for _ in 0..transitions {
        transition(&mut r, &l)?;
    }
    let end = anchor(&mut r, &l)?;
    let digest = hash(&mut r)?;
    let version = text(&mut r, &l, "object_version_bytes")?;
    let limits = Limits::read(&mut r)?;
    r.end()?;
    Ok(Request {
        bytes,
        observed,
        keys_at,
        keys,
        chain,
        first,
        last,
        rows,
        previous,
        head,
        start,
        transitions_at,
        transitions,
        end,
        digest,
        version,
        limits,
    })
}
/// Both complete walks borrow all input fields. Tightened bounds are applied before allocation.
pub fn preflight(bytes: &[u8]) -> Result<Request<'_>> {
    if bytes.is_empty() || bytes.len() > REQUEST_SLOT {
        return Err(Invalid);
    }
    let first = parse(bytes, Limits::maximum())?;
    parse(bytes, first.limits)
}
fn native_anchor(a: Anchor<'_>, b: Bounds) -> ExpectedAnchor {
    ExpectedAnchor {
        anchor_id: a.id.into(),
        anchored_at: a.time,
        chain_hash: a.hash,
        chain_id: a.chain.into(),
        key_fingerprint: a.fingerprint,
        key_id: a.kid.into(),
        sequence: a.sequence,
        bounds: Some(b),
    }
}
impl Request<'_> {
    pub fn native(&self) -> Result<(HistoricalKeyChain, ExpectedAnchoredExport, Bounds)> {
        let b = self.limits.native()?;
        let mut r = Reader::new(self.bytes);
        r.at = self.keys_at;
        let mut keys = Vec::with_capacity(self.keys as usize);
        for _ in 0..self.keys {
            let k = key(&mut r, &self.limits)?;
            keys.push(HistoricalPublicKey {
                key_id: k.id.into(),
                public_key: k.public,
                valid_from: k.from,
                valid_before: k.before,
            });
        }
        r.at = self.transitions_at;
        let mut transitions = Vec::with_capacity(self.transitions as usize);
        for _ in 0..self.transitions {
            let t = transition(&mut r, &self.limits)?;
            transitions.push(ExpectedKeyTransition {
                transition_id: t.id.into(),
                chain_id: t.chain.into(),
                effective_at: t.time,
                current_key_id: t.current.into(),
                current_key_fingerprint: t.current_fp,
                next_key_id: t.next.into(),
                next_key_fingerprint: t.next_fp,
                bounds: Some(b),
            });
        }
        let expected = ExpectedAnchoredExport {
            chain: ExpectedChain {
                chain_id: self.chain.into(),
                first_sequence: self.first,
                last_sequence: self.last,
                row_count: self.rows,
                previous_hash: self.previous,
                head_hash: self.head,
                bounds: Some(b),
            },
            start_anchor: native_anchor(self.start, b),
            end_anchor: native_anchor(self.end, b),
            transitions,
            digest: self.digest,
            object_version: self.version.into(),
            bounds: Some(b),
        };
        Ok((HistoricalKeyChain { keys }, expected, b))
    }
}
#[cfg(target_arch = "wasm32")]
pub fn verify(request: &Request<'_>, archive: &[u8], output: &mut [u8]) -> Result<usize> {
    if archive.is_empty()
        || archive.len() > ARCHIVE_SLOT
        || archive.len() as u64 > request.limits.get("archive_bytes")
    {
        return Err(Invalid);
    }
    let (keys, expected, _) = request.native()?;
    let object = ArchivedObject {
        chunks: vec![archive.to_vec()],
        version: request.observed.into(),
    };
    let (facts, count) = bap::v1::verify_offline_anchored_export(&object, &keys, &expected)?;
    response(&facts, count, &expected, output)
}
fn write_anchor(w: &mut Writer<'_>, a: &ExpectedAnchor, b: &Bounds) -> Result<()> {
    w.text(&a.anchor_id, b.identifier_bytes())?;
    w.i64(a.anchored_at)?;
    w.raw(&a.chain_hash)?;
    w.text(&a.chain_id, b.identifier_bytes())?;
    w.raw(&a.key_fingerprint)?;
    w.text(&a.key_id, b.kid_bytes())?;
    w.i64(a.sequence)
}
fn same_bounds(value: Option<Bounds>, b: &Bounds) -> bool {
    value.is_none_or(|v| v == *b)
}
/// The host serializes only explicit expected context and separately trusted public keys.
pub fn encode(
    observed: &str,
    keys: &HistoricalKeyChain,
    e: &ExpectedAnchoredExport,
    b: &Bounds,
    out: &mut [u8],
) -> Result<usize> {
    if keys.keys.is_empty()
        || keys.keys.len() as u64 > b.key_transitions() + 1
        || e.transitions.len() as u64 > b.key_transitions()
        || !same_bounds(e.bounds, b)
        || !same_bounds(e.chain.bounds, b)
        || !same_bounds(e.start_anchor.bounds, b)
        || !same_bounds(e.end_anchor.bounds, b)
        || e.transitions.iter().any(|t| !same_bounds(t.bounds, b))
    {
        return Err(Invalid);
    }
    let mut w = Writer::new(out);
    w.text(observed, b.object_version_bytes())?;
    w.u32(keys.keys.len() as u32)?;
    for k in &keys.keys {
        w.text(&k.key_id, b.kid_bytes())?;
        w.raw(&k.public_key)?;
        w.i64(k.valid_from)?;
        match k.valid_before {
            ValidityUpperBound::Unbounded => w.byte(0)?,
            ValidityUpperBound::Bounded(end) => {
                w.byte(1)?;
                w.i64(end)?;
            }
        }
    }
    let c = &e.chain;
    w.text(&c.chain_id, b.identifier_bytes())?;
    w.i64(c.first_sequence)?;
    w.i64(c.last_sequence)?;
    w.i64(c.row_count)?;
    w.raw(&c.previous_hash)?;
    w.raw(&c.head_hash)?;
    write_anchor(&mut w, &e.start_anchor, b)?;
    w.u32(e.transitions.len() as u32)?;
    for t in &e.transitions {
        w.text(&t.transition_id, b.identifier_bytes())?;
        w.text(&t.chain_id, b.identifier_bytes())?;
        w.i64(t.effective_at)?;
        w.text(&t.current_key_id, b.kid_bytes())?;
        w.raw(&t.current_key_fingerprint)?;
        w.text(&t.next_key_id, b.kid_bytes())?;
        w.raw(&t.next_key_fingerprint)?;
    }
    write_anchor(&mut w, &e.end_anchor, b)?;
    w.raw(&e.digest)?;
    w.text(&e.object_version, b.object_version_bytes())?;
    w.bounds(b)?;
    let n = w.at;
    preflight(&out[..n])?;
    Ok(n)
}
pub fn response(
    f: &AnchoredExportFacts,
    count: i64,
    e: &ExpectedAnchoredExport,
    out: &mut [u8],
) -> Result<usize> {
    let b = e.bounds.unwrap_or_else(Bounds::maximum);
    let mut w = Writer::new(out);
    w.text(&f.chain_id, b.identifier_bytes())?;
    for n in [f.first_sequence, f.last_sequence, f.row_count] {
        w.i64(n)?;
    }
    w.raw(&f.previous_hash)?;
    w.raw(&f.head_hash)?;
    w.raw(&f.digest)?;
    for a in [&e.start_anchor, &e.end_anchor] {
        w.text(&a.anchor_id, b.identifier_bytes())?;
        w.i64(a.anchored_at)?;
        w.raw(&a.key_fingerprint)?;
    }
    w.u32(u32::try_from(f.transition_count).map_err(|_| Invalid)?)?;
    w.i64(count)?;
    w.byte(0)?;
    Ok(w.at)
}
pub fn read_response(
    bytes: &[u8],
    e: &ExpectedAnchoredExport,
) -> Result<(AnchoredExportFacts, i64)> {
    let b = e.bounds.unwrap_or_else(Bounds::maximum);
    let mut r = Reader::new(bytes);
    let chain = r.text(b.identifier_bytes())?;
    let first = r.i64()?;
    let last = r.i64()?;
    let rows = r.i64()?;
    let previous = hash(&mut r)?;
    let head = hash(&mut r)?;
    let digest = hash(&mut r)?;
    if chain != e.chain.chain_id
        || first != e.chain.first_sequence
        || last != e.chain.last_sequence
        || rows != e.chain.row_count
        || previous != e.chain.previous_hash
        || head != e.chain.head_hash
        || digest != e.digest
    {
        return Err(Invalid);
    }
    for a in [&e.start_anchor, &e.end_anchor] {
        if r.text(b.identifier_bytes())? != a.anchor_id
            || r.i64()? != a.anchored_at
            || hash(&mut r)? != a.key_fingerprint
        {
            return Err(Invalid);
        }
    }
    let transitions = i64::from(r.u32()?);
    let count = r.i64()?;
    if transitions != e.transitions.len() as i64 || count < 0 || count > rows || r.byte()? != 0 {
        return Err(Invalid);
    }
    r.end()?;
    Ok((
        AnchoredExportFacts {
            // The archive route verifies contract-major 1, fixed by the ABI.
            version: 1,
            chain_id: chain.into(),
            first_sequence: first,
            last_sequence: last,
            row_count: rows,
            previous_hash: previous,
            head_hash: head,
            digest,
            transition_count: transitions,
            object_version: e.object_version.clone(),
            trust: NotEvaluated,
            authorization: NotEvaluated,
        },
        count,
    ))
}
