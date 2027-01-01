//! Minimal zero-dependency recursive-descent JSON parser (RFC 8259).

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        // 2^64 is exactly representable in f64; any finite f64 strictly less than 2^64
        // and >= 0.0 with fract() == 0.0 converts to u64 without saturating.
        const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;
        match self {
            Self::Number(n)
                if n.is_finite() && *n >= 0.0 && *n < TWO_POW_64 && n.fract() == 0.0 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object()?.get(key)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub message: String,
    pub position: usize,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON parse error at byte {}: {}", self.position, self.message)
    }
}

impl std::error::Error for ParseError {}

const MAX_DEPTH: usize = 64;

pub fn parse(input: &str) -> Result<Value, ParseError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.err("unexpected trailing characters"));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn err(&self, message: impl Into<String>) -> ParseError {
        ParseError {
            message: message.into(),
            position: self.pos,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), ParseError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(self.err("unexpected token"))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b'[') => self.parse_array(depth + 1).map(Value::Array),
            Some(b'{') => self.parse_object(depth + 1).map(Value::Object),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(Value::Number),
            Some(_) => Err(self.err("unexpected character")),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Vec<Value>, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting depth exceeded"));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(items),
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<BTreeMap<String, Value>, ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting depth exceeded"));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(map),
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        let mut start = self.pos;
        while let Some(b) = self.next() {
            if b == b'"' {
                let slice = std::str::from_utf8(&self.bytes[start..self.pos - 1])
                    .map_err(|_| self.err("invalid utf-8 in string"))?;
                out.push_str(slice);
                return Ok(out);
            }
            if b == b'\\' {
                let slice = std::str::from_utf8(&self.bytes[start..self.pos - 1])
                    .map_err(|_| self.err("invalid utf-8 in string"))?;
                out.push_str(slice);
                let esc = self.next().ok_or_else(|| self.err("unterminated escape"))?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.bytes[self.pos..].starts_with(b"\\u") {
                                return Err(self.err("missing low surrogate after high surrogate"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate"));
                            }
                            let combined = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| self.err("invalid unicode scalar"))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(self.err("unexpected low surrogate"));
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| self.err("invalid unicode escape"))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err("invalid escape sequence")),
                }
                start = self.pos;
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in string"));
            }
        }
        Err(self.err("unterminated string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("short unicode escape"));
        }
        let mut value = 0u16;
        for _ in 0..4 {
            let b = self.next().unwrap();
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(self.err("invalid hex digit in unicode escape")),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<f64, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(self.err("invalid fractional part in number"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(self.err("invalid exponent in number"));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number encoding"))?;
        let n = s.parse::<f64>().map_err(|_| self.err("number out of range"))?;
        if !n.is_finite() {
            return Err(self.err("non-finite number"));
        }
        Ok(n)
    }
}

pub fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_objects_escapes_surrogates_and_null() {
        let v = parse(
            r#"{"version":"1.2.3","notes":"Fixes \"version\": \"9.9.9\" \u003cscript\u003e \uD83D\uDE80","extra":null,"critical":true,"count":42,"arr":[1,false,"a\/b"]}"#,
        )
        .unwrap();
        assert_eq!(v.get_str("version"), Some("1.2.3"));
        assert_eq!(
            v.get_str("notes"),
            Some("Fixes \"version\": \"9.9.9\" <script> \u{1F680}")
        );
        assert_eq!(v.get("extra"), Some(&Value::Null));
        assert_eq!(v.get("critical").and_then(Value::as_bool), Some(true));
        assert_eq!(v.get("count").and_then(Value::as_u64), Some(42));
        assert_eq!(v.get("arr").and_then(Value::as_array).unwrap().len(), 3);
    }

    #[test]
    fn rejects_invalid_json_and_trailing_tokens() {
        assert!(parse(r#"{"a":1} trailing"#).is_err());
        assert!(parse(r#"{"a":"\uD800"}"#).is_err());
        assert!(parse(r#"{"a":01}"#).is_err());
        assert!(parse(r#"[1,]"#).is_err());
    }

    #[test]
    fn rejects_excessive_nesting_depth() {
        let ok_arrays = format!("{}{}", "[".repeat(64), "]".repeat(64));
        assert!(parse(&ok_arrays).is_ok());

        let deep_empty_arrays = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(parse(&deep_empty_arrays).is_err());

        let deep_arrays_with_val = format!("{}1{}", "[".repeat(65), "]".repeat(65));
        assert!(parse(&deep_arrays_with_val).is_err());

        let deep_objects = format!("{}{}", "{\"a\":".repeat(65), "}".repeat(65));
        assert!(parse(&deep_objects).is_err());
    }

    #[test]
    fn rejects_float_overflow_and_u64_saturation() {
        assert!(parse("1e309").is_err());
        assert!(parse("-1e309").is_err());

        let huge = parse("1e20").unwrap();
        assert_eq!(huge.as_u64(), None);

        let two_pow_64 = parse("18446744073709551616").unwrap();
        assert_eq!(two_pow_64.as_u64(), None);

        let neg = parse("-1").unwrap();
        assert_eq!(neg.as_u64(), None);

        let frac = parse("42.5").unwrap();
        assert_eq!(frac.as_u64(), None);

        let valid = parse("9007199254740991").unwrap();
        assert_eq!(valid.as_u64(), Some(9_007_199_254_740_991));
    }
}
