//! Just enough ASN.1 for node attestation: a BER reader (cloud signers
//! emit indefinite lengths and constructed strings, so plain DER is not
//! enough) and a DER writer for the few structures built here (public keys,
//! and the test fixtures).
//!
//! Only low tag numbers (< 31) are supported, which covers CMS and X.509.

use std::borrow::Cow;

/// Why a BER encoding could not be read.
#[derive(Debug, thiserror::Error)]
pub enum DerError {
    #[error("truncated ASN.1 encoding")]
    Truncated,
    #[error("malformed ASN.1 encoding: {0}")]
    Malformed(&'static str),
    #[error("expected ASN.1 tag {expected:#04x}, found {found:#04x}")]
    UnexpectedTag { expected: u8, found: u8 },
}

pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const UTF8_STRING: u8 = 0x0c;
pub const PRINTABLE_STRING: u8 = 0x13;
pub const UTC_TIME: u8 = 0x17;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;

/// The tag of a context-specific `[n]` element.
pub const fn context(n: u8, constructed: bool) -> u8 {
    0x80 | if constructed { 0x20 } else { 0 } | n
}

/// Object identifiers used here, as their encoded contents.
pub mod oid {
    pub const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    pub const SHA1_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
    pub const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    pub const SHA384_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
    pub const SHA512_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
    pub const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    pub const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub const ECDSA_WITH_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    pub const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
    pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    pub const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
    pub const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
    pub const PKCS7_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    pub const PKCS7_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    pub const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
    pub const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
    pub const SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
}

/// Nesting deeper than this is refused rather than recursed into.
const MAX_DEPTH: usize = 32;

/// One BER element.
#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    /// The contents, without the header (or a closing end-of-contents).
    pub contents: &'a [u8],
    /// The whole encoding: header, contents and any end-of-contents.
    pub raw: &'a [u8],
    /// Whether the length was indefinite (BER only).
    pub indefinite: bool,
}

impl<'a> Tlv<'a> {
    pub fn constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }

    /// A reader over the elements inside a constructed element.
    pub fn reader(&self) -> Reader<'a> {
        Reader {
            data: self.contents,
            depth: 1,
        }
    }

    /// Expect a primitive or constructed `OCTET STRING` (or an implicitly
    /// tagged one), and return its bytes, joining constructed segments.
    pub fn octets(&self) -> Result<Cow<'a, [u8]>, DerError> {
        if !self.constructed() {
            return Ok(Cow::Borrowed(self.contents));
        }
        let mut out = Vec::new();
        let mut reader = self.reader();
        while !reader.is_empty() {
            let segment = reader.read()?;
            if segment.tag & !0x20 != OCTET_STRING {
                return Err(DerError::Malformed(
                    "constructed string with a foreign segment",
                ));
            }
            out.extend_from_slice(&segment.octets()?);
        }
        Ok(Cow::Owned(out))
    }

    /// An `INTEGER`'s magnitude without leading zero bytes. Negative
    /// integers are refused.
    pub fn unsigned(&self) -> Result<&'a [u8], DerError> {
        if self.tag != INTEGER {
            return Err(DerError::UnexpectedTag {
                expected: INTEGER,
                found: self.tag,
            });
        }
        let bytes = self.contents;
        if bytes.is_empty() {
            return Err(DerError::Malformed("empty INTEGER"));
        }
        if bytes[0] & 0x80 != 0 {
            return Err(DerError::Malformed("negative INTEGER"));
        }
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        Ok(&bytes[start..])
    }

    /// A `BIT STRING` with no unused bits.
    pub fn bit_string(&self) -> Result<&'a [u8], DerError> {
        if self.tag != BIT_STRING {
            return Err(DerError::UnexpectedTag {
                expected: BIT_STRING,
                found: self.tag,
            });
        }
        match self.contents.split_first() {
            Some((0, bits)) => Ok(bits),
            _ => Err(DerError::Malformed("BIT STRING with unused bits")),
        }
    }
}

/// Reads consecutive BER elements from a buffer.
pub struct Reader<'a> {
    data: &'a [u8],
    depth: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, depth: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// The next element.
    pub fn read(&mut self) -> Result<Tlv<'a>, DerError> {
        let (tlv, used) = parse(self.data, self.depth)?;
        self.data = &self.data[used..];
        Ok(tlv)
    }

    /// The next element, which must have tag `tag`.
    pub fn expect(&mut self, tag: u8) -> Result<Tlv<'a>, DerError> {
        let tlv = self.read()?;
        if tlv.tag != tag {
            return Err(DerError::UnexpectedTag {
                expected: tag,
                found: tlv.tag,
            });
        }
        Ok(tlv)
    }

    /// The next element if it has tag `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, DerError> {
        if self.peek_tag() == Some(tag) {
            self.read().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Fail unless every element was read.
    pub fn finish(&self) -> Result<(), DerError> {
        if self.data.is_empty() {
            Ok(())
        } else {
            Err(DerError::Malformed("trailing data"))
        }
    }
}

/// Parse a whole buffer holding exactly one element.
pub fn parse_one(data: &[u8]) -> Result<Tlv<'_>, DerError> {
    let mut reader = Reader::new(data);
    let tlv = reader.read()?;
    reader.finish()?;
    Ok(tlv)
}

/// Parse the element at the start of `data`; returns it and the bytes used.
fn parse(data: &[u8], depth: usize) -> Result<(Tlv<'_>, usize), DerError> {
    if depth > MAX_DEPTH {
        return Err(DerError::Malformed("nested too deeply"));
    }
    let (&tag, rest) = data.split_first().ok_or(DerError::Truncated)?;
    if tag & 0x1f == 0x1f {
        return Err(DerError::Malformed("high tag numbers are not supported"));
    }
    let (&first, rest) = rest.split_first().ok_or(DerError::Truncated)?;
    let header_len;
    let len = match first {
        0x80 => {
            if tag & 0x20 == 0 {
                return Err(DerError::Malformed("indefinite length on a primitive"));
            }
            // Contents run until the end-of-contents octets.
            let mut offset = 0;
            loop {
                let remaining = &rest[offset..];
                if remaining.len() < 2 {
                    return Err(DerError::Truncated);
                }
                if remaining[0] == 0 && remaining[1] == 0 {
                    break;
                }
                let (_, used) = parse(remaining, depth + 1)?;
                offset += used;
            }
            let tlv = Tlv {
                tag,
                contents: &rest[..offset],
                raw: &data[..2 + offset + 2],
                indefinite: true,
            };
            return Ok((tlv, 2 + offset + 2));
        }
        n if n & 0x80 == 0 => {
            header_len = 2;
            n as usize
        }
        n => {
            let count = (n & 0x7f) as usize;
            if count > 4 {
                return Err(DerError::Malformed("length too large"));
            }
            if rest.len() < count {
                return Err(DerError::Truncated);
            }
            header_len = 2 + count;
            rest[..count]
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | b as usize)
        }
    };
    let end = header_len.checked_add(len).ok_or(DerError::Truncated)?;
    if data.len() < end {
        return Err(DerError::Truncated);
    }
    let tlv = Tlv {
        tag,
        contents: &data[header_len..end],
        raw: &data[..end],
        indefinite: false,
    };
    Ok((tlv, end))
}

/// DER-encode one element.
pub fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contents.len() + 6);
    out.push(tag);
    let len = contents.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(contents);
    out
}

/// DER-encode a constructed element from already-encoded parts.
pub fn constructed(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    tlv(tag, &parts.concat())
}

/// DER `SEQUENCE` of already-encoded parts.
pub fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    constructed(SEQUENCE, parts)
}

/// DER `INTEGER` holding the unsigned big-endian `magnitude`.
pub fn unsigned(magnitude: &[u8]) -> Vec<u8> {
    let start = magnitude.iter().position(|&b| b != 0);
    let trimmed = match start {
        Some(start) => &magnitude[start..],
        None => &[0u8][..],
    };
    if trimmed[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(trimmed.len() + 1);
        padded.push(0);
        padded.extend_from_slice(trimmed);
        tlv(INTEGER, &padded)
    } else {
        tlv(INTEGER, trimmed)
    }
}

/// DER `BIT STRING` with no unused bits.
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut contents = Vec::with_capacity(bytes.len() + 1);
    contents.push(0);
    contents.extend_from_slice(bytes);
    tlv(BIT_STRING, &contents)
}

/// The DER `SubjectPublicKeyInfo` of an RSA public key.
pub fn rsa_spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
    let algorithm = sequence(&[&tlv(OID, oid::RSA_ENCRYPTION), &tlv(NULL, &[])]);
    let key = sequence(&[&unsigned(modulus), &unsigned(exponent)]);
    sequence(&[&algorithm, &bit_string(&key)])
}

/// The DER `SubjectPublicKeyInfo` of an uncompressed EC point on `curve`.
pub fn ec_spki(curve: &[u8], point: &[u8]) -> Vec<u8> {
    let algorithm = sequence(&[&tlv(OID, oid::EC_PUBLIC_KEY), &tlv(OID, curve)]);
    sequence(&[&algorithm, &bit_string(point)])
}

/// A public key, as read from a `SubjectPublicKeyInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    Ec { curve: Vec<u8>, point: Vec<u8> },
}

impl PublicKey {
    /// Read a DER `SubjectPublicKeyInfo`.
    pub fn from_spki(spki: &[u8]) -> Result<Self, DerError> {
        let outer = parse_one(spki)?;
        let mut fields = outer.reader();
        let algorithm = fields.expect(SEQUENCE)?;
        let key = fields.expect(BIT_STRING)?.bit_string()?;
        fields.finish()?;
        let mut algorithm = algorithm.reader();
        let id = algorithm.expect(OID)?;
        match id.contents {
            oid::RSA_ENCRYPTION => {
                let key = parse_one(key)?;
                let mut numbers = key.reader();
                let modulus = numbers.read()?.unsigned()?.to_vec();
                let exponent = numbers.read()?.unsigned()?.to_vec();
                numbers.finish()?;
                Ok(Self::Rsa { modulus, exponent })
            }
            oid::EC_PUBLIC_KEY => {
                let curve = algorithm.expect(OID)?.contents.to_vec();
                Ok(Self::Ec {
                    curve,
                    point: key.to_vec(),
                })
            }
            _ => Err(DerError::Malformed("unsupported public key algorithm")),
        }
    }

    /// The canonical DER `SubjectPublicKeyInfo`.
    pub fn to_spki(&self) -> Vec<u8> {
        match self {
            Self::Rsa { modulus, exponent } => rsa_spki(modulus, exponent),
            Self::Ec { curve, point } => ec_spki(curve, point),
        }
    }

    /// The key as `ring` verifies it: a DER `RSAPublicKey`, or the
    /// uncompressed EC point.
    pub fn ring_bytes(&self) -> Vec<u8> {
        match self {
            Self::Rsa { modulus, exponent } => sequence(&[&unsigned(modulus), &unsigned(exponent)]),
            Self::Ec { point, .. } => point.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definite_and_indefinite_lengths_read_alike() {
        // SEQUENCE { INTEGER 5, OCTET STRING "ab" }, both ways.
        let definite = [0x30, 0x07, 0x02, 0x01, 0x05, 0x04, 0x02, b'a', b'b'];
        let indefinite = [
            0x30, 0x80, 0x02, 0x01, 0x05, 0x24, 0x80, 0x04, 0x01, b'a', 0x04, 0x01, b'b', 0x00,
            0x00, 0x00, 0x00,
        ];
        for data in [&definite[..], &indefinite[..]] {
            let outer = parse_one(data).unwrap();
            assert_eq!(outer.raw.len(), data.len());
            let mut inner = outer.reader();
            assert_eq!(inner.read().unwrap().unsigned().unwrap(), &[5]);
            assert_eq!(&*inner.read().unwrap().octets().unwrap(), b"ab");
            inner.finish().unwrap();
        }
    }

    #[test]
    fn truncated_and_malformed_input_is_refused() {
        assert!(parse_one(&[0x30, 0x05, 0x02]).is_err());
        assert!(parse_one(&[0x04, 0x80, 0x00, 0x00]).is_err());
        assert!(parse_one(&[0x30, 0x80, 0x02, 0x01]).is_err());
        assert!(parse_one(&[0x1f, 0x01, 0x00]).is_err());
        assert!(parse_one(&[0x02, 0x01, 0x05, 0x00]).is_err());
        assert!(parse_one(&[0x02, 0x01, 0xff]).unwrap().unsigned().is_err());
        // Deep nesting is refused, not recursed into.
        let mut deep = vec![];
        for _ in 0..64 {
            deep.extend_from_slice(&[0x30, 0x80]);
        }
        assert!(parse_one(&deep).is_err());
    }

    #[test]
    fn integers_and_lengths_encode_as_der() {
        assert_eq!(unsigned(&[0x00, 0x7f]), vec![0x02, 0x01, 0x7f]);
        assert_eq!(unsigned(&[0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(unsigned(&[]), vec![0x02, 0x01, 0x00]);
        let long = tlv(OCTET_STRING, &[0u8; 300]);
        assert_eq!(&long[..4], &[0x04, 0x82, 0x01, 0x2c]);
        assert_eq!(
            &*parse_one(&long).unwrap().octets().unwrap(),
            &[0u8; 300][..]
        );
    }

    #[test]
    fn rsa_public_keys_round_trip_through_spki() {
        let key = PublicKey::Rsa {
            modulus: vec![0xc0; 256],
            exponent: vec![0x01, 0x00, 0x01],
        };
        let spki = key.to_spki();
        assert_eq!(PublicKey::from_spki(&spki).unwrap(), key);
    }
}
