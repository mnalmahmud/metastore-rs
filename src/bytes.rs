//! Raw byte strings and their one canonical text form.
//!
//! Paths, account names, ACL entries, xattr keys and xattr values are raw
//! bytes. In the snapshot and in terminal output they are written as text,
//! with `%XX` escapes for exactly the bytes and characters listed in
//! `must_escape`. Each byte string has one spelling, and no other is read.

use std::{ffi::OsStr, fmt};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use thiserror::Error;

/// An arbitrary byte string.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RawBytes(Vec<u8>);

/// Why a text form was rejected by [`RawBytes::decode`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EscapeError {
    #[error("`%` must be followed by two hex digits")]
    BadEscape,
    #[error("noncanonical byte escape")]
    Noncanonical,
}

impl RawBytes {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The canonical text form.
    pub fn encode(&self) -> String {
        encode(&self.0)
    }

    /// Parses the canonical text form and refuses every other spelling.
    pub fn decode(text: &str) -> Result<Self, EscapeError> {
        let src = text.as_bytes();
        let mut out = Vec::with_capacity(src.len());
        let mut i = 0;
        while i < src.len() {
            if src[i] == b'%' {
                let digit = |i: usize| src.get(i).and_then(|&b| char::from(b).to_digit(16));
                match (digit(i + 1), digit(i + 2)) {
                    (Some(hi), Some(lo)) => out.push((hi << 4 | lo) as u8),
                    _ => return Err(EscapeError::BadEscape),
                }
                i += 3;
            } else {
                out.push(src[i]);
                i += 1;
            }
        }
        let bytes = Self(out);
        if bytes.encode() != text {
            return Err(EscapeError::Noncanonical);
        }
        Ok(bytes)
    }
}

/// A file name from its bytes. On Unix that is every sequence of bytes, on
/// Windows only text. `OsStr::as_encoded_bytes` is the way back.
#[cfg(unix)]
pub fn os_str(raw: &[u8]) -> Result<&OsStr, std::str::Utf8Error> {
    Ok(std::os::unix::ffi::OsStrExt::from_bytes(raw))
}
#[cfg(windows)]
pub fn os_str(raw: &[u8]) -> Result<&OsStr, std::str::Utf8Error> {
    str::from_utf8(raw).map(OsStr::new)
}

impl From<&[u8]> for RawBytes {
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl From<&str> for RawBytes {
    fn from(text: &str) -> Self {
        Self(text.as_bytes().to_vec())
    }
}

impl From<String> for RawBytes {
    fn from(text: String) -> Self {
        Self(text.into_bytes())
    }
}

impl From<Vec<u8>> for RawBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Serialize for RawBytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.encode())
    }
}
impl<'de> Deserialize<'de> for RawBytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::decode(&text).map_err(D::Error::custom)
    }
}

/// An account, project, attribute or principal name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawBytes")]
pub struct Name(RawBytes);

#[derive(Debug, Error)]
#[error("empty name or NUL in a name")]
pub struct InvalidName;

impl TryFrom<RawBytes> for Name {
    type Error = InvalidName;
    fn try_from(bytes: RawBytes) -> Result<Self, InvalidName> {
        if bytes.0.is_empty() || bytes.0.contains(&0) {
            return Err(InvalidName);
        }
        Ok(Self(bytes))
    }
}
impl std::ops::Deref for Name {
    type Target = RawBytes;
    fn deref(&self) -> &RawBytes {
        &self.0
    }
}

/// Always the escaped form, so file names can't hide text, reorder a line or
/// send terminal control sequences.
impl fmt::Display for RawBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

impl fmt::Debug for RawBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.encode())
    }
}

/// Characters that are written as `%XX` escapes of their UTF-8 bytes.
pub fn must_escape(c: char) -> bool {
    matches!(
        c,
        '%'
            // C0 controls, DEL, C1 controls
            | '\u{00}'..='\u{1F}'
            | '\u{7F}'..='\u{9F}'
            // bidi overrides, isolates and marks
            | '\u{2028}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            // zero-width characters
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'
            | '\u{FEFF}'
    )
}

fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if must_escape(c) {
                let mut buf = [0; 4];
                for &b in c.encode_utf8(&mut buf).as_bytes() {
                    push_escape(&mut out, b);
                }
            } else {
                out.push(c);
            }
        }
        for &b in chunk.invalid() {
            push_escape(&mut out, b);
        }
    }
    out
}

fn push_escape(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(HEX[usize::from(b >> 4)] as char);
    out.push(HEX[usize::from(b & 0xF)] as char);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(b: &[u8]) -> String {
        RawBytes::from(b).encode()
    }

    #[test]
    fn design_examples() {
        assert_eq!(enc(b"odd/\xff"), "odd/%FF");
        assert_eq!(enc(b"100% done"), "100%25 done");
        assert_eq!(
            enc(b"system_u:object_r:bin_t:s0\0"),
            "system_u:object_r:bin_t:s0%00"
        );
        assert_eq!(
            enc("invoice\u{202E}fdp.exe".as_bytes()),
            "invoice%E2%80%AEfdp.exe"
        );
    }

    #[test]
    fn plain_text_and_non_ascii_are_kept() {
        assert_eq!(enc("café/日本".as_bytes()), "café/日本");
        assert_eq!(enc(b"a \"quoted\" \\ path"), "a \"quoted\" \\ path");
    }

    #[test]
    fn controls_and_invisible_characters_are_escaped() {
        assert_eq!(enc(b"a\nb\tc\x7f"), "a%0Ab%09c%7F");
        assert_eq!(enc("\u{85}".as_bytes()), "%C2%85");
        assert_eq!(enc("x\u{200B}y\u{FEFF}".as_bytes()), "x%E2%80%8By%EF%BB%BF");
        assert_eq!(enc("\u{061C}".as_bytes()), "%D8%9C");
    }

    #[test]
    fn decode_round_trips() {
        for s in [
            &b"odd/\xff"[..],
            b"100% done",
            b"\0\x01",
            b"",
            "é".as_bytes(),
        ] {
            let raw = RawBytes::from(s);
            assert_eq!(RawBytes::decode(&raw.encode()).unwrap(), raw);
        }
    }

    #[test]
    fn decode_refuses_every_other_spelling() {
        for text in ["%F", "50%", "%GG"] {
            assert_eq!(RawBytes::decode(text), Err(EscapeError::BadEscape));
        }
        for text in ["%ff", "%41", "%C3%A9", "a\nb", "a\u{202E}b"] {
            assert_eq!(RawBytes::decode(text), Err(EscapeError::Noncanonical));
        }
    }
}
