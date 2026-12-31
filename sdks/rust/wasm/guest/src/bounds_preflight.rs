//! Allocation-free compact/JSON bound checks before owned verifier inputs are built.
use super::Limits;
use bounded_authority_protocol::{Invalid, Result};
fn sextet(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(Invalid),
    }
}
fn decode(input: &[u8], output: &mut [u8]) -> Result<usize> {
    if input.is_empty() || input.len() % 4 == 1 {
        return Err(Invalid);
    }
    let mut bits = 0u32;
    let mut width = 0;
    let mut at = 0;
    for byte in input {
        bits = (bits << 6) | u32::from(sextet(*byte)?);
        width += 6;
        if width >= 8 {
            width -= 8;
            let out = output.get_mut(at).ok_or(Invalid)?;
            *out = (bits >> width) as u8;
            at += 1;
            bits &= (1 << width) - 1;
        }
    }
    if bits != 0 {
        return Err(Invalid);
    }
    Ok(at)
}
pub fn compact(bytes: &[u8], limits: &Limits<'_>) -> Result<()> {
    let mut parts = bytes.split(|byte| *byte == b'.');
    let protected = parts.next().ok_or(Invalid)?;
    let payload = parts.next().ok_or(Invalid)?;
    let signature = parts.next().ok_or(Invalid)?;
    if parts.next().is_some() {
        return Err(Invalid);
    }
    let mut buffer = [0u8; 24_576];
    for segment in [protected, payload] {
        if segment.len() as u64 > limits.get("encoded_segment_bytes") {
            return Err(Invalid);
        }
        let projected = segment.len().checked_mul(3).ok_or(Invalid)? / 4;
        if projected as u64 > limits.get("decoded_segment_bytes")
            || projected as u64 > limits.get("json_bytes")
        {
            return Err(Invalid);
        }
        let len = decode(segment, &mut buffer)?;
        let mut parser = Json {
            bytes: &buffer[..len],
            at: 0,
            limits,
            nodes: 0,
        };
        parser.value(1)?;
        parser.ws();
        if parser.at != len {
            return Err(Invalid);
        }
    }
    if signature.len() as u64 > limits.get("encoded_segment_bytes") {
        return Err(Invalid);
    }
    let mut sig = [0u8; 64];
    if decode(signature, &mut sig)? != 64 {
        return Err(Invalid);
    }
    Ok(())
}
struct Json<'a, 'b, 'c> {
    bytes: &'a [u8],
    at: usize,
    limits: &'b Limits<'c>,
    nodes: u64,
}
impl Json<'_, '_, '_> {
    fn ws(&mut self) {
        while self
            .bytes
            .get(self.at)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.at += 1;
        }
    }
    fn byte(&mut self) -> Result<u8> {
        let value = *self.bytes.get(self.at).ok_or(Invalid)?;
        self.at += 1;
        Ok(value)
    }
    fn literal(&mut self, tail: &[u8]) -> Result<()> {
        let end = self.at.checked_add(tail.len()).ok_or(Invalid)?;
        if self.bytes.get(self.at..end) != Some(tail) {
            return Err(Invalid);
        }
        self.at = end;
        Ok(())
    }
    fn hex(&mut self) -> Result<u32> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = match self.byte()? {
                b'0'..=b'9' => self.bytes[self.at - 1] - b'0',
                b'a'..=b'f' => self.bytes[self.at - 1] - b'a' + 10,
                b'A'..=b'F' => self.bytes[self.at - 1] - b'A' + 10,
                _ => return Err(Invalid),
            };
            value = value * 16 + u32::from(digit);
        }
        Ok(value)
    }
    fn string(&mut self, max: u64, out: &mut [u8]) -> Result<usize> {
        if self.byte() != Ok(b'"') {
            return Err(Invalid);
        }
        let mut len = 0;
        loop {
            let byte = self.byte()?;
            if byte == b'"' {
                std::str::from_utf8(&out[..len]).map_err(|_| Invalid)?;
                return Ok(len);
            }
            if byte < 0x20 {
                return Err(Invalid);
            }
            let mut encoded = [0u8; 4];
            let bytes = if byte == b'\\' {
                match self.byte()? {
                    b'"' => {
                        encoded[0] = b'"';
                        &encoded[..1]
                    }
                    b'\\' => {
                        encoded[0] = b'\\';
                        &encoded[..1]
                    }
                    b'/' => {
                        encoded[0] = b'/';
                        &encoded[..1]
                    }
                    b'b' => {
                        encoded[0] = 8;
                        &encoded[..1]
                    }
                    b'f' => {
                        encoded[0] = 12;
                        &encoded[..1]
                    }
                    b'n' => {
                        encoded[0] = 10;
                        &encoded[..1]
                    }
                    b'r' => {
                        encoded[0] = 13;
                        &encoded[..1]
                    }
                    b't' => {
                        encoded[0] = 9;
                        &encoded[..1]
                    }
                    b'u' => {
                        let mut cp = self.hex()?;
                        if (0xd800..=0xdbff).contains(&cp) {
                            if self.byte() != Ok(b'\\') || self.byte() != Ok(b'u') {
                                return Err(Invalid);
                            }
                            let low = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&low) {
                                return Err(Invalid);
                            }
                            cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                        }
                        let value = char::from_u32(cp).ok_or(Invalid)?;
                        value.encode_utf8(&mut encoded).as_bytes()
                    }
                    _ => return Err(Invalid),
                }
            } else {
                encoded[0] = byte;
                &encoded[..1]
            };
            let end = len.checked_add(bytes.len()).ok_or(Invalid)?;
            if end as u64 > max {
                return Err(Invalid);
            }
            out.get_mut(len..end).ok_or(Invalid)?.copy_from_slice(bytes);
            len = end;
        }
    }
    fn value(&mut self, depth: u64) -> Result<()> {
        self.nodes = self.nodes.checked_add(1).ok_or(Invalid)?;
        if self.nodes > self.limits.get("total_nodes") {
            return Err(Invalid);
        }
        self.ws();
        match self.bytes.get(self.at).copied().ok_or(Invalid)? {
            b'n' => {
                self.at += 1;
                self.literal(b"ull")?;
            }
            b't' => {
                self.at += 1;
                self.literal(b"rue")?;
            }
            b'f' => {
                self.at += 1;
                self.literal(b"alse")?;
            }
            b'"' => {
                let mut text = [0u8; 8192];
                self.string(self.limits.get("string_bytes"), &mut text)?;
            }
            b'[' => {
                if depth > self.limits.get("depth") {
                    return Err(Invalid);
                }
                self.at += 1;
                self.ws();
                if self.bytes.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(());
                }
                let mut count = 0u64;
                loop {
                    count += 1;
                    if count > self.limits.get("array_items") {
                        return Err(Invalid);
                    }
                    self.value(depth + 1)?;
                    self.ws();
                    match self.byte()? {
                        b']' => break,
                        b',' => {}
                        _ => return Err(Invalid),
                    }
                }
            }
            b'{' => {
                if depth > self.limits.get("depth") {
                    return Err(Invalid);
                }
                self.at += 1;
                self.ws();
                if self.bytes.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(());
                }
                let mut names = [[0u8; 128]; 64];
                let mut lengths = [0usize; 64];
                let mut count = 0usize;
                loop {
                    if count >= 64 || count as u64 >= self.limits.get("object_members") {
                        return Err(Invalid);
                    }
                    self.ws();
                    let length = self.string(self.limits.get("key_bytes"), &mut names[count])?;
                    for previous in 0..count {
                        if names[previous][..lengths[previous]] == names[count][..length] {
                            return Err(Invalid);
                        }
                    }
                    lengths[count] = length;
                    count += 1;
                    self.ws();
                    if self.byte() != Ok(b':') {
                        return Err(Invalid);
                    }
                    self.value(depth + 1)?;
                    self.ws();
                    match self.byte()? {
                        b'}' => break,
                        b',' => {}
                        _ => return Err(Invalid),
                    }
                }
            }
            b'-' | b'0'..=b'9' => {
                let start = self.at;
                while self
                    .bytes
                    .get(self.at)
                    .is_some_and(|b| matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
                {
                    self.at += 1;
                }
                let bytes = &self.bytes[start..self.at];
                if bytes.len() as u64 > self.limits.get("number_lexeme_bytes") {
                    return Err(Invalid);
                }
                let text = std::str::from_utf8(bytes).map_err(|_| Invalid)?;
                if bytes.iter().any(|b| matches!(b, b'.' | b'e' | b'E')) {
                    let n = text.parse::<f64>().map_err(|_| Invalid)?;
                    if !n.is_finite() || n.abs() > self.limits.get("float_magnitude") as f64 {
                        return Err(Invalid);
                    }
                } else {
                    let n = text.parse::<i64>().map_err(|_| Invalid)?;
                    if n.unsigned_abs() > self.limits.get("integer_magnitude") {
                        return Err(Invalid);
                    }
                }
            }
            _ => return Err(Invalid),
        }
        Ok(())
    }
}
