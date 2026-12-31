//! Pure projection of already-coerced query descriptors.
//! No schema discovery, coercion inference, predicate execution, or authority.
use crate::{Bounds, Invalid, JsonValue as V, Result};
use std::collections::BTreeSet;

/// Exact source kind and payload, supplied by the real engine's schema adapter.
#[derive(Clone, PartialEq)]
pub enum SourceValue {
    /// The explicit source null value.
    Null,
    /// A source boolean with its native tag.
    Boolean(bool),
    /// A source integer; the tag is preserved in projection.
    Integer(i64),
    /// A source floating-point number; it remains distinct from an integer.
    Float(f64),
    /// An exact source UTF-8 string.
    String(String),
    /// A schema enumeration identifier after engine coercion.
    Enumeration(String),
    /// An ordered list of coerced source values.
    List(Vec<SourceValue>),
    /// Named coerced source members; duplicates are refused.
    Object(Vec<(String, SourceValue)>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Direction for this profile; no operational authority is granted.
pub enum Direction {
    /// Ascending order.
    Asc,
    /// Descending order.
    Desc,
}
#[derive(Clone, Default, PartialEq, Eq)]
/// Page for this profile; no operational authority is granted.
pub struct Page {
    /// Limit supplied as explicit profile context.
    pub limit: Option<i64>,
    /// Offset supplied as explicit profile context.
    pub offset: Option<i64>,
}
#[derive(Clone, PartialEq)]
/// Filter for this profile; no operational authority is granted.
pub enum Filter {
    /// An always-true filter.
    True,
    /// An always-false filter.
    False,
    /// Conjunction of the complete child filter list.
    And(Vec<Filter>),
    /// Disjunction of the complete child filter list.
    Or(Vec<Filter>),
    /// Negation of one filter.
    Not(Box<Filter>),
    /// Equality at the exact field path.
    Eq(Vec<String>, SourceValue),
    /// Inequality at the exact field path.
    Ne(Vec<String>, SourceValue),
    /// Strict upper comparison at the field path.
    Lt(Vec<String>, SourceValue),
    /// Inclusive upper comparison at the field path.
    Lte(Vec<String>, SourceValue),
    /// Strict lower comparison at the field path.
    Gt(Vec<String>, SourceValue),
    /// Inclusive lower comparison at the field path.
    Gte(Vec<String>, SourceValue),
    /// Membership in the explicit value set at the field path.
    In(Vec<String>, Vec<SourceValue>),
    /// The explicit null predicate at the field path.
    IsNull(Vec<String>),
}
/// Exactly the client query after schema coercion/defaults, before server policy.
#[derive(Clone, PartialEq)]
pub struct NormalizedQuery {
    /// Resource supplied as explicit profile context.
    pub resource: String,
    /// Field supplied as explicit profile context.
    pub field: String,
    /// Arguments supplied as explicit profile context.
    pub arguments: Vec<(String, SourceValue)>,
    /// Filter supplied as explicit profile context.
    pub filter: Filter,
    /// Selections supplied as explicit profile context.
    pub selections: Vec<Vec<String>>,
    /// Sort supplied as explicit profile context.
    pub sort: Vec<(Vec<String>, Direction)>,
    /// Page supplied as explicit profile context.
    pub page: Page,
}
const FIELDS: [&str; 7] = [
    "resource",
    "field",
    "arguments",
    "filter",
    "selections",
    "sort",
    "page",
];

/// Project the closed source algebra; unsupported engine features require a
/// different complete construction or refusal by the adapter, never omission.
pub fn project(query: &NormalizedQuery, bounds: &Bounds) -> Result<V> {
    let mut b = Builder { bounds, nodes: 0 };
    b.object(1, 7)?;
    for key in FIELDS {
        b.key(key)?;
    }
    let resource = b.text(&query.resource, 2)?;
    let field = b.text(&query.field, 2)?;
    let arguments = b.members(&query.arguments, 2)?;
    let filter = b.filter(&query.filter, 2)?;
    b.array(2, query.selections.len())?;
    let mut selections = Vec::with_capacity(query.selections.len());
    for path in &query.selections {
        selections.push(b.path(path, 3)?);
    }
    let selections = V::Array(ordered(selections, true, bounds)?);
    b.array(2, query.sort.len())?;
    let mut sort = Vec::with_capacity(query.sort.len());
    let mut seen = BTreeSet::new();
    for (path, direction) in &query.sort {
        b.array(3, 2)?;
        let path = b.path(path, 4)?;
        if !seen.insert(typed_bytes(&path, bounds)?) {
            return Err(Invalid);
        }
        let name = match direction {
            Direction::Asc => "asc",
            Direction::Desc => "desc",
        };
        sort.push(V::Array(vec![path, b.text(name, 4)?]));
    }
    let sort = V::Array(sort);
    let count = (query.page.limit.is_some() as usize) + (query.page.offset.is_some() as usize);
    b.object(2, count)?;
    let mut page = Vec::with_capacity(count);
    for (key, value) in [("limit", query.page.limit), ("offset", query.page.offset)] {
        if let Some(value) = value {
            if value < 0 {
                return Err(Invalid);
            }
            b.key(key)?;
            page.push((key.into(), b.integer(value, 3)?));
        }
    }
    let value = object(vec![
        ("resource".into(), resource),
        ("field".into(), field),
        ("arguments".into(), arguments),
        ("filter".into(), filter),
        ("selections".into(), selections),
        ("sort".into(), sort),
        ("page".into(), object(page)),
    ]);
    let _ = projected_wire(&value, bounds)?;
    Ok(value)
}
/// Canonical typed artifact for this table. This does not compute a digest.
pub fn artifact(arguments: &V, bounds: &Bounds) -> Result<Vec<u8>> {
    output_wire(arguments, bounds)
}
/// Canonical bytes and exact tags first; the decoded query must satisfy every
/// closed output rule, including collection order and duplicate policy.
pub fn decode(raw: &[u8], bounds: &Bounds) -> Result<V> {
    if raw.len() as u64 > bounds.artifact_bytes() {
        return Err(Invalid);
    }
    let wire = crate::json::json_decode(raw, bounds)?;
    if crate::jcs::jcs_encode(&wire, bounds)? != raw {
        return Err(Invalid);
    }
    let value = inverse(&wire, bounds)?;
    if output_wire(&value, bounds)? != raw {
        return Err(Invalid);
    }
    Ok(value)
}

// Reuse the actual P owner and its transformed-tree/JCS bounds. A one-byte
// legal operation is only the NECESSARY minimum. It does not validate the
// host's configured operation or prove that the real operation's P fits.
// P is exactly ["q",typed(value)]; remove only that fixed outer framing. This
// obtains the existing typed form without copying its recursive tag formula.
fn typed_bytes(value: &V, bounds: &Bounds) -> Result<Vec<u8>> {
    let preimage = crate::digest::canonical_request_preimage("q", value, bounds)?;
    let body = preimage
        .strip_prefix(b"[\"q\",")
        .and_then(|v| v.strip_suffix(b"]"))
        .ok_or(Invalid)?;
    Ok(body.to_vec())
}
fn projected_wire(value: &V, bounds: &Bounds) -> Result<Vec<u8>> {
    // P bounds the complete raw/output tree before grammar recursion and before
    // canonical sorting. Its owner also rejects duplicates and bad numbers.
    let wire = typed_bytes(value, bounds)?;
    let m = members(value)?;
    if m.len() != 7 || !m.iter().all(|(k, _)| FIELDS.contains(&k.as_str())) {
        return Err(Invalid);
    }
    if !matches!(get(m, "resource")?, V::String(s) if !s.is_empty())
        || !matches!(get(m, "field")?, V::String(s) if !s.is_empty())
    {
        return Err(Invalid);
    }
    let _ = members(get(m, "arguments")?)?;
    validate_filter(get(m, "filter")?, bounds)?;
    let selections = array(get(m, "selections")?)?;
    for path in selections {
        validate_path(path, bounds)?;
    }
    check_order(selections, true, bounds)?;
    let mut paths = BTreeSet::new();
    for pair in array(get(m, "sort")?)? {
        let pair = array(pair)?;
        if pair.len() != 2 || !matches!(&pair[1],V::String(v)if v=="asc"||v=="desc") {
            return Err(Invalid);
        }
        validate_path(&pair[0], bounds)?;
        if !paths.insert(typed_bytes(&pair[0], bounds)?) {
            return Err(Invalid);
        }
    }
    for (key, value) in members(get(m, "page")?)? {
        if !matches!(key.as_str(), "limit" | "offset") || !matches!(value,V::Int(n)if *n>=0) {
            return Err(Invalid);
        }
    }
    Ok(wire)
}
fn output_wire(value: &V, bounds: &Bounds) -> Result<Vec<u8>> {
    let wire = projected_wire(value, bounds)?;
    if wire.len() as u64 > bounds.json_bytes() || wire.len() as u64 > bounds.artifact_bytes() {
        return Err(Invalid);
    }
    // Also enforce the decoder's raw numeric-lexeme limits on the canonical
    // artifact. In particular, an integral float renders as an integer lexeme.
    // This same-bounds closure is an explicit integration discriminator.
    let _ = crate::json::json_decode(&wire, bounds)?;
    Ok(wire)
}
fn object(mut m: Vec<(String, V)>) -> V {
    m.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    V::Object(m)
}
fn members(value: &V) -> Result<&[(String, V)]> {
    if let V::Object(m) = value {
        Ok(m)
    } else {
        Err(Invalid)
    }
}
fn array(value: &V) -> Result<&[V]> {
    if let V::Array(a) = value {
        Ok(a)
    } else {
        Err(Invalid)
    }
}
fn get<'a>(m: &'a [(String, V)], key: &str) -> Result<&'a V> {
    m.iter()
        .find_map(|(k, v)| (k == key).then_some(v))
        .ok_or(Invalid)
}
fn ordered(values: Vec<V>, deduplicate: bool, bounds: &Bounds) -> Result<Vec<V>> {
    let mut keyed = Vec::with_capacity(values.len());
    for value in values {
        keyed.push((typed_bytes(&value, bounds)?, value));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if deduplicate {
        keyed.dedup_by(|a, b| a.0 == b.0);
    }
    Ok(keyed.into_iter().map(|(_, v)| v).collect())
}
fn check_order(values: &[V], strict: bool, bounds: &Bounds) -> Result<()> {
    let mut previous: Option<Vec<u8>> = None;
    for value in values {
        let current = typed_bytes(value, bounds)?;
        if previous
            .as_ref()
            .is_some_and(|p| p > &current || (strict && p == &current))
        {
            return Err(Invalid);
        }
        previous = Some(current);
    }
    Ok(())
}
fn validate_path(value: &V, bounds: &Bounds) -> Result<()> {
    let path = array(value)?;
    if path.is_empty() || path.len() as u64 > bounds.path_segments() {
        return Err(Invalid);
    }
    for segment in path {
        if !matches!(segment,V::String(s)if !s.is_empty()&&s.len()as u64<=bounds.string_bytes()) {
            return Err(Invalid);
        }
    }
    Ok(())
}
fn validate_filter(value: &V, bounds: &Bounds) -> Result<()> {
    let a = array(value)?;
    let Some(V::String(op)) = a.first() else {
        return Err(Invalid);
    };
    match op.as_str() {
        "true" | "false" if a.len() == 1 => Ok(()),
        "and" | "or" if a.len() == 2 => {
            let children = array(&a[1])?;
            if children.is_empty() {
                return Err(Invalid);
            }
            for child in children {
                validate_filter(child, bounds)?;
            }
            check_order(children, false, bounds)
        }
        "not" if a.len() == 2 => validate_filter(&a[1], bounds),
        "is_null" if a.len() == 2 => validate_path(&a[1], bounds),
        "eq" | "ne" | "lt" | "lte" | "gt" | "gte" if a.len() == 3 => {
            validate_path(&a[1], bounds)?;
            if matches!(op.as_str(), "eq" | "ne") && matches!(a[2], V::Null) {
                return Err(Invalid);
            }
            Ok(())
        }
        "in" if a.len() == 3 => {
            validate_path(&a[1], bounds)?;
            let values = array(&a[2])?;
            if values.is_empty() || values.iter().any(|value| matches!(value, V::Null)) {
                return Err(Invalid);
            }
            check_order(values, true, bounds)
        }
        _ => Err(Invalid),
    }
}
fn inverse(wire: &V, bounds: &Bounds) -> Result<V> {
    let a = array(wire)?;
    let Some(V::String(tag)) = a.first() else {
        return Err(Invalid);
    };
    if tag == "null" {
        return if a.len() == 1 {
            Ok(V::Null)
        } else {
            Err(Invalid)
        };
    }
    if a.len() != 2 {
        return Err(Invalid);
    }
    Ok(match (tag.as_str(), &a[1]) {
        ("boolean", V::Bool(b)) => V::Bool(*b),
        ("integer", V::Int(n)) if n.unsigned_abs() <= bounds.integer_magnitude() => V::Int(*n),
        ("float", V::Int(n)) => {
            let f = *n as f64;
            if f.abs() > bounds.float_magnitude() as f64 {
                return Err(Invalid);
            }
            V::Float(f)
        }
        ("float", V::Float(f)) if f.is_finite() && f.abs() <= bounds.float_magnitude() as f64 => {
            V::Float(*f)
        }
        ("string", V::String(s)) => V::String(s.clone()),
        ("array", V::Array(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for v in values {
                out.push(inverse(v, bounds)?);
            }
            V::Array(out)
        }
        ("object", V::Object(values)) => {
            let mut out = Vec::with_capacity(values.len());
            for (k, v) in values {
                out.push((k.clone(), inverse(v, bounds)?));
            }
            V::Object(out)
        }
        _ => return Err(Invalid),
    })
}

// The physical DTO has no callback, generic runtime-object, unknown operator,
// ordinal enumeration, or unresolved-default variant. Count the semantic
// pre-normalization source tree (including duplicates) before each allocation.
// Enum discriminants are types, not extra JSON string members in this budget.
struct Builder<'a> {
    bounds: &'a Bounds,
    nodes: u64,
}
impl Builder<'_> {
    fn node(&mut self) -> Result<()> {
        self.nodes = self.nodes.checked_add(1).ok_or(Invalid)?;
        if self.nodes > self.bounds.total_nodes() {
            Err(Invalid)
        } else {
            Ok(())
        }
    }
    fn array(&mut self, depth: u64, len: usize) -> Result<()> {
        self.node()?;
        if depth > self.bounds.depth() || len as u64 > self.bounds.array_items() {
            Err(Invalid)
        } else {
            Ok(())
        }
    }
    fn object(&mut self, depth: u64, len: usize) -> Result<()> {
        self.node()?;
        if depth > self.bounds.depth() || len as u64 > self.bounds.object_members() {
            Err(Invalid)
        } else {
            Ok(())
        }
    }
    fn key(&self, key: &str) -> Result<()> {
        if key.len() as u64 > self.bounds.key_bytes() {
            Err(Invalid)
        } else {
            Ok(())
        }
    }
    fn text(&mut self, s: &str, _depth: u64) -> Result<V> {
        self.node()?;
        if s.len() as u64 > self.bounds.string_bytes() {
            return Err(Invalid);
        }
        Ok(V::String(s.into()))
    }
    fn integer(&mut self, n: i64, _depth: u64) -> Result<V> {
        self.node()?;
        if n.unsigned_abs() > self.bounds.integer_magnitude() {
            return Err(Invalid);
        }
        Ok(V::Int(n))
    }
    fn members(&mut self, m: &[(String, SourceValue)], depth: u64) -> Result<V> {
        self.object(depth, m.len())?;
        let mut seen = BTreeSet::new();
        for (k, _) in m {
            self.key(k)?;
            if !seen.insert(k) {
                return Err(Invalid);
            }
        }
        let mut out = Vec::with_capacity(m.len());
        for (k, v) in m {
            out.push((k.clone(), self.value(v, depth + 1)?));
        }
        Ok(object(out))
    }
    fn value(&mut self, value: &SourceValue, depth: u64) -> Result<V> {
        match value {
            SourceValue::Null => {
                self.node()?;
                Ok(V::Null)
            }
            SourceValue::Boolean(v) => {
                self.node()?;
                Ok(V::Bool(*v))
            }
            SourceValue::Integer(v) => self.integer(*v, depth),
            SourceValue::Float(v) => {
                self.node()?;
                if !v.is_finite() || v.abs() > self.bounds.float_magnitude() as f64 {
                    return Err(Invalid);
                }
                Ok(V::Float(*v))
            }
            SourceValue::String(v) => self.text(v, depth),
            SourceValue::Enumeration(v) => {
                if v.is_empty() {
                    return Err(Invalid);
                }
                self.text(v, depth)
            }
            SourceValue::List(values) => {
                self.array(depth, values.len())?;
                let mut out = Vec::with_capacity(values.len());
                for v in values {
                    out.push(self.value(v, depth + 1)?);
                }
                Ok(V::Array(out))
            }
            SourceValue::Object(m) => self.members(m, depth),
        }
    }
    fn path(&mut self, path: &[String], depth: u64) -> Result<V> {
        self.array(depth, path.len())?;
        if path.is_empty() || path.len() as u64 > self.bounds.path_segments() {
            return Err(Invalid);
        }
        let mut out = Vec::with_capacity(path.len());
        for part in path {
            if part.is_empty() {
                return Err(Invalid);
            }
            out.push(self.text(part, depth + 1)?);
        }
        Ok(V::Array(out))
    }
    fn filter(&mut self, filter: &Filter, depth: u64) -> Result<V> {
        match filter {
            Filter::True | Filter::False => {
                self.array(depth, 1)?;
                let op = if matches!(filter, Filter::True) {
                    "true"
                } else {
                    "false"
                };
                Ok(V::Array(vec![self.text(op, depth + 1)?]))
            }
            Filter::And(children) | Filter::Or(children) => {
                self.array(depth, 2)?;
                let op = if matches!(filter, Filter::And(_)) {
                    "and"
                } else {
                    "or"
                };
                let op = self.text(op, depth + 1)?;
                self.array(depth + 1, children.len())?;
                if children.is_empty() {
                    return Err(Invalid);
                }
                let mut out = Vec::with_capacity(children.len());
                for child in children {
                    out.push(self.filter(child, depth + 2)?);
                }
                Ok(V::Array(vec![
                    op,
                    V::Array(ordered(out, false, self.bounds)?),
                ]))
            }
            Filter::Not(child) => {
                self.array(depth, 2)?;
                Ok(V::Array(vec![
                    self.text("not", depth + 1)?,
                    self.filter(child, depth + 1)?,
                ]))
            }
            Filter::IsNull(path) => {
                self.array(depth, 2)?;
                Ok(V::Array(vec![
                    self.text("is_null", depth + 1)?,
                    self.path(path, depth + 1)?,
                ]))
            }
            Filter::In(path, values) => {
                self.array(depth, 3)?;
                let op = self.text("in", depth + 1)?;
                let path = self.path(path, depth + 1)?;
                self.array(depth + 1, values.len())?;
                if values.is_empty() {
                    return Err(Invalid);
                }
                let mut out = Vec::with_capacity(values.len());
                for value in values {
                    out.push(self.value(value, depth + 2)?);
                }
                Ok(V::Array(vec![
                    op,
                    path,
                    V::Array(ordered(out, true, self.bounds)?),
                ]))
            }
            Filter::Eq(path, value)
            | Filter::Ne(path, value)
            | Filter::Lt(path, value)
            | Filter::Lte(path, value)
            | Filter::Gt(path, value)
            | Filter::Gte(path, value) => {
                let op = match filter {
                    Filter::Eq(..) => "eq",
                    Filter::Ne(..) => "ne",
                    Filter::Lt(..) => "lt",
                    Filter::Lte(..) => "lte",
                    Filter::Gt(..) => "gt",
                    Filter::Gte(..) => "gte",
                    _ => return Err(Invalid),
                };
                if matches!(op, "eq" | "ne") && matches!(value, SourceValue::Null) {
                    return Err(Invalid);
                }
                self.array(depth, 3)?;
                Ok(V::Array(vec![
                    self.text(op, depth + 1)?,
                    self.path(path, depth + 1)?,
                    self.value(value, depth + 1)?,
                ]))
            }
        }
    }
}
