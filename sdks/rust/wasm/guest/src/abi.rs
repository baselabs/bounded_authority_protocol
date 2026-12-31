//! Bounded framing shared by the guest and its reference host. Preflight borrows every field.
use bounded_authority_protocol::detached_artifact::ArtifactFacts;
#[cfg(target_arch = "wasm32")]
use bounded_authority_protocol::detached_artifact::ExpectedArtifact;
use bounded_authority_protocol::facts::{EnvelopeFacts, GrantFacts, NotEvaluated};
#[cfg(target_arch = "wasm32")]
use bounded_authority_protocol::types::{
    Credentials, ExpectedGrant, ExpectedRequest, NonceMode, TrustedIssuer,
};
use bounded_authority_protocol::{Bounds, Invalid, JsonValue, Result};

#[path = "bounds_preflight.rs"]
mod bounds_preflight;
pub const REQUEST_SLOT: usize = 262_144;
pub const RESPONSE_SLOT: usize = 16_384;
pub const MEMORY_MAXIMUM: usize = 67_108_864;
include!(concat!(env!("OUT_DIR"), "/bound_names.rs"));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Grant(u32),
    Http(u32),
    Loopback,
    Artifact,
    Archive,
}
impl Route {
    pub fn major(self) -> Result<u32> {
        match self {
            Self::Grant(m) | Self::Http(m) if (1..=3).contains(&m) => Ok(m),
            Self::Loopback | Self::Archive => Ok(1),
            Self::Artifact => Ok(2),
            _ => Err(Invalid),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Grant(_) => "bap_verify_grant",
            Self::Http(_) => "bap_check_http_envelope",
            Self::Loopback => "bap_check_loopback_envelope",
            Self::Artifact => "bap_check_artifact_envelope",
            Self::Archive => "bap_verify_offline_anchored_export",
        }
    }
}
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    pub at: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Invalid)?;
        let v = self.bytes.get(self.at..end).ok_or(Invalid)?;
        self.at = end;
        Ok(v)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| Invalid)?,
        ))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Invalid)?,
        ))
    }
    pub fn i64(&mut self) -> Result<i64> {
        Ok(i64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Invalid)?,
        ))
    }
    pub fn field(&mut self, max: u64) -> Result<&'a [u8]> {
        let n = self.u32()?;
        if u64::from(n) > max {
            return Err(Invalid);
        }
        self.take(n as usize)
    }
    pub fn text(&mut self, max: u64) -> Result<&'a str> {
        std::str::from_utf8(self.field(max)?).map_err(|_| Invalid)
    }
    pub fn end(&self) -> Result<()> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Invalid)
        }
    }
}
#[derive(Clone, Copy)]
pub struct Limits<'a> {
    overrides: [Option<(&'a str, u64)>; 64],
    count: usize,
}
impl<'a> Limits<'a> {
    pub fn maximum() -> Self {
        Self {
            overrides: [None; 64],
            count: 0,
        }
    }
    pub(crate) fn read(r: &mut Reader<'a>) -> Result<Self> {
        let count = r.u32()? as usize;
        if count > BOUND_NAMES.len() {
            return Err(Invalid);
        }
        let mut this = Self {
            overrides: [None; 64],
            count,
        };
        let mut previous = "";
        for slot in &mut this.overrides[..count] {
            let name = r.text(128)?;
            let value = r.u64()?;
            if name <= previous || !name.is_ascii() || name == "artifact_bytes" {
                return Err(Invalid);
            }
            let max = bound_value(&Bounds::maximum(), name).ok_or(Invalid)?;
            if value == 0
                || value > max
                || value > i64::MAX as u64
                || (matches!(
                    name,
                    "digest_bytes" | "public_key_bytes" | "signature_bytes"
                ) && value != max)
            {
                return Err(Invalid);
            }
            *slot = Some((name, value));
            previous = name;
        }
        Ok(this)
    }
    pub fn get(&self, name: &str) -> u64 {
        self.overrides[..self.count]
            .iter()
            .flatten()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| *v)
            .unwrap_or_else(|| bound_value(&Bounds::maximum(), name).expect("compiled bound name"))
    }
    pub fn native(&self) -> Result<Bounds> {
        let values = self.overrides[..self.count]
            .iter()
            .flatten()
            .map(|(name, value)| (name.to_string(), JsonValue::Int(*value as i64)))
            .collect();
        Bounds::new(Some(&JsonValue::Object(values)))
    }
}
#[derive(Clone, Copy)]
pub enum Target<'a> {
    Grant,
    Http {
        method: &'a str,
        uri: &'a str,
    },
    Artifact {
        digest: &'a [u8; 32],
        format: &'a str,
    },
}
pub struct Request<'a> {
    pub route: Route,
    pub grant: &'a [u8],
    pub proof: &'a [u8],
    pub key_id: &'a str,
    pub public_key: &'a [u8],
    pub issuer: &'a str,
    pub audience: &'a str,
    pub target: Target<'a>,
    pub invocation: &'a str,
    pub operation: &'a str,
    pub arguments: &'a [u8],
    pub time: i64,
    pub skew: u32,
    pub age: u32,
    pub nonce: Option<&'a str>,
    pub limits: Limits<'a>,
}
fn nonempty(value: &str, max: u64) -> Result<()> {
    if value.is_empty() || value.len() as u64 > max {
        Err(Invalid)
    } else {
        Ok(())
    }
}
fn operation(value: &str, max: u64) -> Result<()> {
    nonempty(value, max)?;
    if value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Ok(())
    } else {
        Err(Invalid)
    }
}
fn walk(r: &mut Reader<'_>, limits: &Limits<'_>, depth: u64, nodes: &mut u64) -> Result<()> {
    *nodes = nodes.checked_add(1).ok_or(Invalid)?;
    if *nodes > limits.get("total_nodes") {
        return Err(Invalid);
    }
    match r.byte()? {
        0..=2 => {}
        3 => {
            let n = r.i64()?;
            if n.unsigned_abs() > limits.get("integer_magnitude") {
                return Err(Invalid);
            }
        }
        4 => {
            let n = f64::from_bits(r.u64()?);
            if !n.is_finite() || n.abs() > limits.get("float_magnitude") as f64 {
                return Err(Invalid);
            }
        }
        5 => {
            r.text(limits.get("string_bytes"))?;
        }
        6 => {
            if depth > limits.get("depth") {
                return Err(Invalid);
            }
            let n = r.u32()?;
            if u64::from(n) > limits.get("array_items") {
                return Err(Invalid);
            }
            for _ in 0..n {
                walk(r, limits, depth + 1, nodes)?;
            }
        }
        7 => {
            if depth > limits.get("depth") {
                return Err(Invalid);
            }
            let n = r.u32()? as usize;
            if n as u64 > limits.get("object_members") || n > 64 {
                return Err(Invalid);
            }
            let mut names: [Option<&str>; 64] = [None; 64];
            for index in 0..n {
                let name = r.text(limits.get("key_bytes"))?;
                if names[..index].contains(&Some(name)) {
                    return Err(Invalid);
                }
                names[index] = Some(name);
                walk(r, limits, depth + 1, nodes)?;
            }
        }
        _ => return Err(Invalid),
    }
    Ok(())
}
/// No allocation occurs in this complete framing/structure/width walk.
pub fn preflight(route: Route, bytes: &[u8]) -> Result<Request<'_>> {
    if bytes.is_empty() || bytes.len() > REQUEST_SLOT {
        return Err(Invalid);
    }
    if matches!(route, Route::Archive) {
        return Err(Invalid);
    }
    let major = route.major()?;
    let max = Bounds::maximum();
    let mut r = Reader::new(bytes);
    let grant = r.field(max.compact_bytes())?;
    let proof = if matches!(route, Route::Grant(_)) {
        &[][..]
    } else {
        r.field(max.compact_bytes())?
    };
    let key_id = r.text(max.kid_bytes())?;
    let public_key = r.field(65)?;
    if (major == 3 && (public_key.len() != 65 || public_key[0] != 4))
        || (major != 3 && public_key.len() != 32)
    {
        return Err(Invalid);
    }
    let issuer = r.text(max.identifier_bytes())?;
    let audience = r.text(max.identifier_bytes())?;
    let target = match route {
        Route::Grant(_) => Target::Grant,
        Route::Artifact => {
            let digest: &[u8; 32] = r.field(32)?.try_into().map_err(|_| Invalid)?;
            if digest.iter().all(|b| *b == 0) {
                return Err(Invalid);
            }
            Target::Artifact {
                digest,
                format: r.text(max.operation_bytes())?,
            }
        }
        _ => Target::Http {
            method: r.text(max.method_bytes())?,
            uri: r.text(max.uri_bytes())?,
        },
    };
    let (invocation, operation_name, arguments) = if matches!(route, Route::Grant(_)) {
        ("", "", &[][..])
    } else {
        (
            r.text(36)?,
            r.text(max.operation_bytes())?,
            r.field(REQUEST_SLOT as u64)?,
        )
    };
    let time = r.i64()?;
    let skew = r.u32()?;
    let age = if matches!(route, Route::Grant(_)) {
        0
    } else {
        r.u32()?
    };
    let nonce = if matches!(route, Route::Grant(_)) {
        None
    } else {
        match r.byte()? {
            0 => None,
            1 => Some(r.text(max.nonce_bytes())?),
            _ => return Err(Invalid),
        }
    };
    let limits = Limits::read(&mut r)?;
    r.end()?;
    for (value, name) in [
        (key_id, "kid_bytes"),
        (issuer, "identifier_bytes"),
        (audience, "identifier_bytes"),
    ] {
        nonempty(value, limits.get(name))?;
    }
    if grant.is_empty()
        || grant.len() as u64 > limits.get("compact_bytes")
        || proof.len() as u64 > limits.get("compact_bytes")
        || u64::from(skew) > limits.get("clock_skew")
    {
        return Err(Invalid);
    }
    bounds_preflight::compact(grant, &limits)?;
    if !proof.is_empty() {
        bounds_preflight::compact(proof, &limits)?;
    }
    if !matches!(route, Route::Grant(_)) {
        if proof.is_empty()
            || age == 0
            || u64::from(age) > limits.get("proof_max_age")
            || invocation.len() != 36
        {
            return Err(Invalid);
        }
        operation(operation_name, limits.get("operation_bytes"))?;
        if let Some(n) = nonce {
            nonempty(n, limits.get("nonce_bytes"))?;
        }
        if matches!(route, Route::Loopback) && nonce.is_none() {
            return Err(Invalid);
        }
        match target {
            Target::Http { method, uri } => {
                nonempty(method, limits.get("method_bytes"))?;
                nonempty(uri, limits.get("uri_bytes"))?;
            }
            Target::Artifact { format, .. } => operation(format, limits.get("operation_bytes"))?,
            _ => return Err(Invalid),
        }
        let mut arg = Reader::new(arguments);
        walk(&mut arg, &limits, 1, &mut 0)?;
        arg.end()?;
    }
    Ok(Request {
        route,
        grant,
        proof,
        key_id,
        public_key,
        issuer,
        audience,
        target,
        invocation,
        operation: operation_name,
        arguments,
        time,
        skew,
        age,
        nonce,
        limits,
    })
}
fn owned_value(r: &mut Reader<'_>) -> Result<JsonValue> {
    Ok(match r.byte()? {
        0 => JsonValue::Null,
        1 => JsonValue::Bool(false),
        2 => JsonValue::Bool(true),
        3 => JsonValue::Int(r.i64()?),
        4 => JsonValue::Float(f64::from_bits(r.u64()?)),
        5 => JsonValue::String(r.text(u64::MAX)?.to_string()),
        6 => {
            let n = r.u32()?;
            let mut v = Vec::with_capacity(n as usize);
            for _ in 0..n {
                v.push(owned_value(r)?)
            }
            JsonValue::Array(v)
        }
        7 => {
            let n = r.u32()?;
            let mut v = Vec::with_capacity(n as usize);
            for _ in 0..n {
                v.push((r.text(u64::MAX)?.to_string(), owned_value(r)?));
            }
            JsonValue::Object(v)
        }
        _ => return Err(Invalid),
    })
}
/// Called only after the complete borrowed preflight succeeds.
pub fn arguments(request: &Request<'_>) -> Result<JsonValue> {
    let mut r = Reader::new(request.arguments);
    let value = owned_value(&mut r)?;
    r.end()?;
    Ok(value)
}

pub struct Writer<'a> {
    bytes: &'a mut [u8],
    pub at: usize,
}
impl<'a> Writer<'a> {
    pub fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    pub fn raw(&mut self, value: &[u8]) -> Result<()> {
        let end = self.at.checked_add(value.len()).ok_or(Invalid)?;
        self.bytes
            .get_mut(self.at..end)
            .ok_or(Invalid)?
            .copy_from_slice(value);
        self.at = end;
        Ok(())
    }
    pub fn byte(&mut self, value: u8) -> Result<()> {
        self.raw(&[value])
    }
    pub fn i64(&mut self, value: i64) -> Result<()> {
        self.raw(&value.to_be_bytes())
    }
    pub fn u32(&mut self, value: u32) -> Result<()> {
        self.raw(&value.to_be_bytes())
    }
    pub fn u64(&mut self, value: u64) -> Result<()> {
        self.raw(&value.to_be_bytes())
    }
    pub fn field(&mut self, value: &[u8], max: u64) -> Result<()> {
        if value.len() as u64 > max {
            return Err(Invalid);
        }
        self.u32(u32::try_from(value.len()).map_err(|_| Invalid)?)?;
        self.raw(value)
    }
    pub fn text(&mut self, value: &str, max: u64) -> Result<()> {
        self.field(value.as_bytes(), max)
    }
    pub fn value(
        &mut self,
        value: &JsonValue,
        depth: u64,
        nodes: &mut u64,
        bounds: &Bounds,
    ) -> Result<()> {
        *nodes = nodes.checked_add(1).ok_or(Invalid)?;
        if *nodes > bounds.total_nodes() {
            return Err(Invalid);
        }
        match value {
            JsonValue::Null => self.byte(0)?,
            JsonValue::Bool(false) => self.byte(1)?,
            JsonValue::Bool(true) => self.byte(2)?,
            JsonValue::Int(n) => {
                if n.unsigned_abs() > bounds.integer_magnitude() {
                    return Err(Invalid);
                }
                self.byte(3)?;
                self.i64(*n)?;
            }
            JsonValue::Float(n) => {
                if !n.is_finite() || n.abs() > bounds.float_magnitude() as f64 {
                    return Err(Invalid);
                }
                self.byte(4)?;
                self.u64(n.to_bits())?;
            }
            JsonValue::String(s) => {
                self.byte(5)?;
                self.text(s, bounds.string_bytes())?;
            }
            JsonValue::Array(items) => {
                if depth > bounds.depth() || items.len() as u64 > bounds.array_items() {
                    return Err(Invalid);
                }
                self.byte(6)?;
                self.u32(items.len() as u32)?;
                for item in items {
                    self.value(item, depth + 1, nodes, bounds)?;
                }
            }
            JsonValue::Object(items) => {
                if depth > bounds.depth() || items.len() as u64 > bounds.object_members() {
                    return Err(Invalid);
                }
                self.byte(7)?;
                self.u32(items.len() as u32)?;
                for (index, (key, value)) in items.iter().enumerate() {
                    if items[..index].iter().any(|(k, _)| k == key) {
                        return Err(Invalid);
                    }
                    self.text(key, bounds.key_bytes())?;
                    self.value(value, depth + 1, nodes, bounds)?;
                }
            }
        }
        Ok(())
    }
    pub fn bounds(&mut self, bounds: &Bounds) -> Result<()> {
        let maximum = Bounds::maximum();
        let mut count = 0u32;
        for name in BOUND_NAMES {
            if bound_value(bounds, name) != bound_value(&maximum, name) {
                if *name == "artifact_bytes" {
                    return Err(Invalid);
                }
                count += 1;
            }
        }
        self.u32(count)?;
        for name in BOUND_NAMES {
            let value = bound_value(bounds, name).ok_or(Invalid)?;
            if Some(value) != bound_value(&maximum, name) {
                self.text(name, 128)?;
                self.u64(value)?;
            }
        }
        Ok(())
    }
}
#[cfg(target_arch = "wasm32")]
fn grant_response(w: &mut Writer<'_>, facts: &GrantFacts) -> Result<()> {
    w.i64(facts.version)?;
    w.text(&facts.issuer, 512)?;
    w.text(&facts.grant_id, 512)?;
    w.raw(&facts.issuer_key_fingerprint)?;
    w.raw(&facts.holder_thumbprint)?;
    w.text(&facts.matched_audience, 512)?;
    w.i64(facts.iat)?;
    w.i64(facts.nbf)?;
    w.i64(facts.exp)?;
    w.byte(0)
}
#[cfg(target_arch = "wasm32")]
pub fn verify(request: &Request<'_>, output: &mut [u8]) -> Result<usize> {
    let bounds = request.limits.native()?;
    let eg = ExpectedGrant {
        issuer: request.issuer.to_string(),
        audience: request.audience.to_string(),
        evaluation_time: request.time,
        skew: u64::from(request.skew),
        bounds,
    };
    let key_id = request.key_id.to_string();
    if let Route::Grant(major) = request.route {
        let facts = match major {
            1 => bounded_authority_protocol::verify_grant(
                request.grant,
                &TrustedIssuer {
                    key_id,
                    public_key: request.public_key.try_into().map_err(|_| Invalid)?,
                },
                &eg,
            )?,
            2 => bounded_authority_protocol::v2::verify_grant(
                request.grant,
                &TrustedIssuer {
                    key_id,
                    public_key: request.public_key.try_into().map_err(|_| Invalid)?,
                },
                &eg,
            )?,
            3 => bounded_authority_protocol::v3::verify_grant(
                request.grant,
                &bounded_authority_protocol::v3::TrustedIssuer {
                    key_id,
                    public_key: request.public_key.try_into().map_err(|_| Invalid)?,
                },
                &eg,
            )?,
            _ => return Err(Invalid),
        };
        let mut w = Writer::new(output);
        grant_response(&mut w, &facts)?;
        return Ok(w.at);
    }
    let credentials = Credentials {
        grant: request.grant.to_vec(),
        proof: request.proof.to_vec(),
    };
    let args = arguments(request)?;
    let nonce_mode = request.nonce.map_or(NonceMode::NotRequired, |n| {
        NonceMode::Required(n.to_string())
    });
    match request.target {
        Target::Http { method, uri } => {
            let facts = if matches!(request.route, Route::Http(3)) {
                let expected = bounded_authority_protocol::v3::ExpectedRequest {
                    issuer: eg.issuer,
                    audience: eg.audience,
                    evaluation_time: request.time,
                    skew: u64::from(request.skew),
                    bounds,
                    method: method.to_string(),
                    target_uri: uri.to_string(),
                    invocation_id: request.invocation.to_string(),
                    operation: request.operation.to_string(),
                    cast_arguments: args,
                    proof_max_age: u64::from(request.age),
                    nonce_mode,
                    trusted_issuer: bounded_authority_protocol::v3::TrustedIssuer {
                        key_id,
                        public_key: request.public_key.try_into().map_err(|_| Invalid)?,
                    },
                };
                bounded_authority_protocol::v3::check_envelope(&credentials, &expected)?
            } else {
                let expected = ExpectedRequest {
                    issuer: eg.issuer,
                    audience: eg.audience,
                    evaluation_time: request.time,
                    skew: u64::from(request.skew),
                    bounds,
                    method: method.to_string(),
                    target_uri: uri.to_string(),
                    invocation_id: request.invocation.to_string(),
                    operation: request.operation.to_string(),
                    cast_arguments: args,
                    proof_max_age: u64::from(request.age),
                    nonce_mode,
                    trusted_issuer: TrustedIssuer {
                        key_id,
                        public_key: request.public_key.try_into().map_err(|_| Invalid)?,
                    },
                };
                match request.route {
                    Route::Http(1) => {
                        bounded_authority_protocol::check_envelope(&credentials, &expected)?
                    }
                    Route::Http(2) => {
                        bounded_authority_protocol::v2::check_envelope(&credentials, &expected)?
                    }
                    Route::Loopback => {
                        bounded_authority_protocol::check_local_loopback_http_envelope(
                            &credentials,
                            &expected,
                        )?
                    }
                    _ => return Err(Invalid),
                }
            };
            let mut w = Writer::new(output);
            grant_response(&mut w, &facts.grant)?;
            w.text(&facts.proof_id, 512)?;
            w.text(&facts.invocation_id, 36)?;
            w.text(&facts.operation, 128)?;
            w.text(&facts.normalized_uri, 8192)?;
            w.raw(&facts.grant_hash)?;
            w.raw(&facts.request_hash)?;
            w.i64(facts.proof_iat)?;
            w.byte(0)?;
            Ok(w.at)
        }
        Target::Artifact { digest, format } => {
            let expected = ExpectedArtifact {
                trusted_issuer: TrustedIssuer {
                    key_id,
                    public_key: request.public_key.try_into().map_err(|_| Invalid)?,
                },
                issuer: eg.issuer,
                audience: eg.audience,
                invocation_id: request.invocation.to_string(),
                operation: request.operation.to_string(),
                cast_arguments: args,
                artifact_digest: *digest,
                artifact_format: format.to_string(),
                evaluation_time: request.time,
                clock_skew: u64::from(request.skew),
                proof_max_age: u64::from(request.age),
                nonce: request.nonce.map(str::to_string),
                bounds,
            };
            let f =
                bounded_authority_protocol::detached_artifact::check_detached_artifact_envelope(
                    &credentials,
                    &expected,
                )?;
            let grant = GrantFacts {
                version: f.version,
                issuer: f.issuer,
                grant_id: f.grant_id,
                issuer_key_fingerprint: f.issuer_key_fingerprint,
                holder_thumbprint: f.holder_thumbprint,
                matched_audience: f.matched_audience,
                iat: f.issued_at,
                nbf: f.not_before,
                exp: f.expires_at,
                authorization: NotEvaluated,
            };
            let mut w = Writer::new(output);
            grant_response(&mut w, &grant)?;
            w.text(&f.proof_id, 512)?;
            w.text(&f.invocation_id, 36)?;
            w.text(&f.operation, 128)?;
            w.raw(&f.grant_hash)?;
            w.raw(&f.request_hash)?;
            w.i64(f.proof_issued_at)?;
            w.raw(&f.artifact_digest)?;
            w.text(&f.artifact_format, 128)?;
            Ok(w.at)
        }
        _ => Err(Invalid),
    }
}
pub fn read_grant(r: &mut Reader<'_>, major: u32) -> Result<GrantFacts> {
    let version = r.i64()?;
    if version != i64::from(major) {
        return Err(Invalid);
    }
    let issuer = r.text(512)?.to_string();
    let grant_id = r.text(512)?.to_string();
    let issuer_key_fingerprint = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let holder_thumbprint = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let matched_audience = r.text(512)?.to_string();
    let iat = r.i64()?;
    let nbf = r.i64()?;
    let exp = r.i64()?;
    if r.byte()? != 0 {
        return Err(Invalid);
    }
    Ok(GrantFacts {
        version,
        issuer,
        grant_id,
        issuer_key_fingerprint,
        holder_thumbprint,
        matched_audience,
        iat,
        nbf,
        exp,
        authorization: NotEvaluated,
    })
}
pub fn read_envelope(bytes: &[u8], major: u32) -> Result<EnvelopeFacts> {
    let mut r = Reader::new(bytes);
    let grant = read_grant(&mut r, major)?;
    let proof_id = r.text(512)?.to_string();
    let invocation_id = r.text(36)?.to_string();
    let operation = r.text(128)?.to_string();
    let normalized_uri = r.text(8192)?.to_string();
    let grant_hash = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let request_hash = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let proof_iat = r.i64()?;
    if r.byte()? != 0 {
        return Err(Invalid);
    }
    r.end()?;
    Ok(EnvelopeFacts {
        grant,
        proof_id,
        invocation_id,
        operation,
        normalized_uri,
        grant_hash,
        request_hash,
        proof_iat,
        authorization: NotEvaluated,
    })
}
pub fn read_artifact(bytes: &[u8]) -> Result<ArtifactFacts> {
    let mut r = Reader::new(bytes);
    let g = read_grant(&mut r, 2)?;
    let proof_id = r.text(512)?.to_string();
    let invocation_id = r.text(36)?.to_string();
    let operation = r.text(128)?.to_string();
    let grant_hash = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let request_hash = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let proof_issued_at = r.i64()?;
    let artifact_digest = r.take(32)?.try_into().map_err(|_| Invalid)?;
    let artifact_format = r.text(128)?.to_string();
    r.end()?;
    Ok(ArtifactFacts {
        version: g.version,
        issuer: g.issuer,
        grant_id: g.grant_id,
        issuer_key_fingerprint: g.issuer_key_fingerprint,
        holder_thumbprint: g.holder_thumbprint,
        matched_audience: g.matched_audience,
        issued_at: g.iat,
        not_before: g.nbf,
        expires_at: g.exp,
        authorization: NotEvaluated,
        proof_id,
        invocation_id,
        operation,
        grant_hash,
        request_hash,
        proof_issued_at,
        artifact_digest,
        artifact_format,
    })
}
