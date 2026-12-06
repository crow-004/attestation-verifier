//! Reading the signature algorithm out of a `COSE_Sign1` envelope, and checking it against an allowlist.
//!
//! Why this exists: the Nitro verification path used to assume ES384 (ECDSA
//! P-384 with SHA-384) implicitly -- whatever the document said, it was checked as ES384. When AWS moves the
//! attestation signature to another algorithm (a post-quantum one is the expected direction; nothing is
//! announced), a verifier that never looked at the document's own claim would either break in an unclear
//! way or, worse, be tempted to accept anything. This module makes the claim explicit and checked:
//!
//! 1. the algorithm is read from the **protected** header (label 1), the only header the signature covers;
//!    an `alg` in the unprotected header is ignored on purpose (an attacker can set it freely);
//! 2. it must be on the caller's allowlist (default: ES384 only);
//! 3. only then does the cryptographic check run, and the caller of this module decides which of the
//!    allowed algorithms the build can actually verify (see `nitro::VERIFIABLE_ALGORITHMS`).
//!
//! The parser is deliberately small and strict, because it runs on bytes **before** any signature check:
//! definite lengths only, no recursion beyond a fixed depth, every length checked against the bytes left,
//! a duplicate `alg` label is an error (RFC 9052 section 3: labels must be unique), trailing bytes inside the
//! protected header are an error. It never panics; anything it does not understand is an error, not a guess.
//! It reads a `COSE_Sign1` (CBOR tag 18 or untagged, array of four); a multi-signature `COSE_Sign` (tag 98) is
//! reported as such, not parsed (Nitro does not produce one; if it ever does this is where it gets added).

use std::fmt;

/// COSE algorithm identifiers (IANA "COSE Algorithms" registry) that have a name here.
pub const COSE_ES256: i64 = -7;
pub const COSE_EDDSA: i64 = -8;
pub const COSE_ES384: i64 = -35;
pub const COSE_ES512: i64 = -36;

/// The header label of the signature algorithm (RFC 9052 section 3.1).
const LABEL_ALG: u64 = 1;
/// How deep `skip_item` may descend while skipping a header value; a protected header is flat in practice.
const MAX_SKIP_DEPTH: u32 = 8;
const TAG_COSE_SIGN1: u64 = 18;
const TAG_COSE_SIGN: u64 = 98;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoseHeaderError {
    #[error("not a COSE_Sign1 envelope: {0}")]
    Malformed(&'static str),
    #[error("a multi-signature COSE_Sign (tag 98) is not supported, only COSE_Sign1")]
    MultiSignature,
    #[error("the protected header carries no algorithm (label 1); an algorithm in the unprotected header is not trusted")]
    AlgorithmMissing,
    #[error("the protected header names the algorithm more than once")]
    AlgorithmDuplicated,
    #[error("the protected header names the algorithm as a string or other non-integer value, only integer identifiers are accepted")]
    AlgorithmNotInteger,
}

/// Which COSE signature algorithms a verifier will accept from a document.
///
/// The default is ES384 only: what Nitro attestation documents use today. Adding an identifier here only
/// widens what is *allowed*; whether the build can *verify* it is a separate question the caller answers
/// (a document using an allowed but unimplemented algorithm is refused with its own error, never accepted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmPolicy {
    allowed: Vec<i64>,
}

impl Default for AlgorithmPolicy {
    fn default() -> Self {
        Self { allowed: vec![COSE_ES384] }
    }
}

impl AlgorithmPolicy {
    /// An allowlist from identifiers; empty is refused (it would reject every document, which is a
    /// misconfiguration, not a policy).
    ///
    /// # Errors
    ///
    /// Returns `Err` if the list is empty.
    pub fn new(mut allowed: Vec<i64>) -> Result<Self, String> {
        if allowed.is_empty() {
            return Err("the list of accepted COSE algorithms is empty".into());
        }
        allowed.sort_unstable();
        allowed.dedup();
        Ok(Self { allowed })
    }

    /// Parses a comma-separated list of names (`ES256`, `ES384`, `ES512`, `EdDSA`) and/or integer COSE
    /// identifiers (`-35`, or any registered number, which is how a post-quantum identifier is added
    /// without a new release). Whitespace around items is ignored.
    ///
    /// # Errors
    ///
    /// Returns `Err` if an entry is neither a known algorithm name nor an integer COSE identifier, or if the list is empty.
    pub fn parse(list: &str) -> Result<Self, String> {
        let mut allowed = Vec::new();
        for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let id = match item {
                "ES256" => COSE_ES256,
                "ES384" => COSE_ES384,
                "ES512" => COSE_ES512,
                "EdDSA" => COSE_EDDSA,
                other => other.parse::<i64>().map_err(|_| format!("{other:?} is neither a known COSE algorithm name (ES256, ES384, ES512, EdDSA) nor an integer identifier"))?,
            };
            allowed.push(id);
        }
        Self::new(allowed)
    }

    #[must_use]
    pub fn allows(&self, alg: i64) -> bool {
        self.allowed.contains(&alg)
    }

    #[must_use]
    pub fn allowed(&self) -> &[i64] {
        &self.allowed
    }
}

impl fmt::Display for AlgorithmPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<String> = self.allowed.iter().map(|a| algorithm_name(*a)).collect();
        write!(f, "{}", names.join(", "))
    }
}

/// `ES384 (-35)` for a known identifier, the bare number otherwise.
#[must_use]
pub fn algorithm_name(alg: i64) -> String {
    match alg {
        COSE_ES256 => format!("ES256 ({alg})"),
        COSE_EDDSA => format!("EdDSA ({alg})"),
        COSE_ES384 => format!("ES384 ({alg})"),
        COSE_ES512 => format!("ES512 ({alg})"),
        other => other.to_string(),
    }
}

/// The signature algorithm the `COSE_Sign1` envelope claims in its protected header. Does not verify anything.
///
/// # Errors
///
/// Returns a [`CoseHeaderError`] if the document is not a well-formed `COSE_Sign1` envelope: not an array of four elements, a protected header that is not a byte string or not a valid map, a missing or duplicated algorithm label, or a multi-signature document.
pub fn protected_algorithm(document: &[u8]) -> Result<i64, CoseHeaderError> {
    let mut c = Cursor::new(document);
    let (mut major, mut arg) = c.head()?;
    if major == 6 {
        match arg {
            TAG_COSE_SIGN1 => (major, arg) = c.head()?,
            TAG_COSE_SIGN => return Err(CoseHeaderError::MultiSignature),
            _ => return Err(CoseHeaderError::Malformed("unexpected CBOR tag")),
        }
    }
    if major != 4 || arg != 4 {
        return Err(CoseHeaderError::Malformed("not an array of four elements"));
    }
    let (major, len) = c.head()?;
    if major != 2 {
        return Err(CoseHeaderError::Malformed("the protected header is not a byte string"));
    }
    let protected = c.take(len)?;
    alg_from_protected(protected)
}

fn alg_from_protected(protected: &[u8]) -> Result<i64, CoseHeaderError> {
    // RFC 9052: an empty protected header is a zero-length byte string, standing for an empty map.
    if protected.is_empty() {
        return Err(CoseHeaderError::AlgorithmMissing);
    }
    let mut c = Cursor::new(protected);
    let (major, pairs) = c.head()?;
    if major != 5 {
        return Err(CoseHeaderError::Malformed("the protected header is not a map"));
    }
    // Each pair is at least two bytes, so a count beyond that is a lie and must not drive a loop.
    if pairs > (c.remaining() / 2) as u64 {
        return Err(CoseHeaderError::Malformed("the protected header claims more entries than it has bytes"));
    }
    let mut alg: Option<i64> = None;
    for _ in 0..pairs {
        let (kmajor, karg) = c.head()?;
        let is_alg_label = kmajor == 0 && karg == LABEL_ALG;
        if kmajor == 4 || kmajor == 5 || kmajor == 6 {
            // A container or tagged key: rewind is not needed, skip its content to stay aligned.
            c.skip_content(kmajor, karg, 1)?;
        } else if kmajor == 2 || kmajor == 3 {
            c.take(karg)?;
        }
        if is_alg_label {
            if alg.is_some() {
                return Err(CoseHeaderError::AlgorithmDuplicated);
            }
            let (vmajor, varg) = c.head()?;
            alg = Some(match vmajor {
                0 => i64::try_from(varg).map_err(|_| CoseHeaderError::Malformed("the algorithm identifier is out of range"))?,
                1 => i64::try_from(varg).ok().and_then(|v| (-1i64).checked_sub(v)).ok_or(CoseHeaderError::Malformed("the algorithm identifier is out of range"))?,
                _ => return Err(CoseHeaderError::AlgorithmNotInteger),
            });
        } else {
            c.skip_item(0)?;
        }
    }
    if c.remaining() != 0 {
        return Err(CoseHeaderError::Malformed("trailing bytes after the protected header map"));
    }
    alg.ok_or(CoseHeaderError::AlgorithmMissing)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8], CoseHeaderError> {
        let n = usize::try_from(n).map_err(|_| CoseHeaderError::Malformed("length does not fit"))?;
        if n > self.remaining() {
            return Err(CoseHeaderError::Malformed("truncated"));
        }
        let out = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// Reads one item head: the major type and its argument (a length, a count, a tag number or an
    /// integer's value). Indefinite lengths and reserved encodings are refused.
    fn head(&mut self) -> Result<(u8, u64), CoseHeaderError> {
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 0x1f);
        let arg = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes"))),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes"))),
            27 => u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")),
            31 => return Err(CoseHeaderError::Malformed("indefinite length")),
            _ => return Err(CoseHeaderError::Malformed("reserved CBOR encoding")),
        };
        Ok((major, arg))
    }

    /// Skips one whole item.
    fn skip_item(&mut self, depth: u32) -> Result<(), CoseHeaderError> {
        let (major, arg) = self.head()?;
        self.skip_content(major, arg, depth + 1)
    }

    /// Skips what follows an already-read head.
    fn skip_content(&mut self, major: u8, arg: u64, depth: u32) -> Result<(), CoseHeaderError> {
        if depth > MAX_SKIP_DEPTH {
            return Err(CoseHeaderError::Malformed("nested too deeply"));
        }
        match major {
            0 | 1 | 7 => Ok(()),
            2 | 3 => self.take(arg).map(|_| ()),
            4 | 5 => {
                let items = if major == 5 { arg.checked_mul(2) } else { Some(arg) }.ok_or(CoseHeaderError::Malformed("count overflow"))?;
                // Every item is at least one byte; a larger count than bytes left cannot be genuine.
                if items > self.remaining() as u64 {
                    return Err(CoseHeaderError::Malformed("claims more items than it has bytes"));
                }
                for _ in 0..items {
                    self.skip_item(depth)?;
                }
                Ok(())
            }
            6 => self.skip_item(depth),
            _ => Err(CoseHeaderError::Malformed("reserved CBOR encoding")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bytes string head + content (lengths here stay below 24 or 256).
    fn bstr(content: &[u8]) -> Vec<u8> {
        let mut out = match content.len() {
            n if n < 24 => vec![0x40 | n as u8],
            n if n < 256 => vec![0x58, n as u8],
            n => vec![0x59, (n >> 8) as u8, n as u8],
        };
        out.extend_from_slice(content);
        out
    }

    /// `[protected, {}, payload, signature]`, optionally tagged 18.
    fn sign1(protected: &[u8], tagged: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if tagged {
            out.push(0xd2);
        }
        out.push(0x84);
        out.extend(bstr(protected));
        out.push(0xa0);
        out.extend(bstr(b"payload"));
        out.extend(bstr(b"signature"));
        out
    }

    const ES384_HEADER: [u8; 4] = [0xa1, 0x01, 0x38, 0x22]; // {1: -35}
    const ES256_HEADER: [u8; 3] = [0xa1, 0x01, 0x26]; // {1: -7}

    #[test]
    fn reads_the_algorithm_from_the_protected_header() {
        assert_eq!(protected_algorithm(&sign1(&ES384_HEADER, false)), Ok(COSE_ES384));
        assert_eq!(protected_algorithm(&sign1(&ES256_HEADER, false)), Ok(COSE_ES256));
        assert_eq!(protected_algorithm(&sign1(&[0xa1, 0x01, 0x27], false)), Ok(COSE_EDDSA));
    }

    #[test]
    fn a_tag_18_envelope_is_the_same_thing() {
        assert_eq!(protected_algorithm(&sign1(&ES384_HEADER, true)), Ok(COSE_ES384));
    }

    #[test]
    fn a_positive_and_a_large_identifier_are_read_as_integers() {
        // {1: 1000} and {1: -50} (a post-quantum identifier would look like one of these).
        assert_eq!(protected_algorithm(&sign1(&[0xa1, 0x01, 0x19, 0x03, 0xe8], false)), Ok(1000));
        assert_eq!(protected_algorithm(&sign1(&[0xa1, 0x01, 0x38, 0x31], false)), Ok(-50));
    }

    #[test]
    fn other_labels_before_and_after_alg_are_skipped_correctly() {
        // {4: h'aabb' (kid), 1: -35, 3: "x"}
        let header = [0xa3, 0x04, 0x42, 0xaa, 0xbb, 0x01, 0x38, 0x22, 0x03, 0x61, b'x'];
        assert_eq!(protected_algorithm(&sign1(&header, false)), Ok(COSE_ES384));
        // a nested array value for another label: {5: [1, [2, 3]], 1: -7}
        let nested = [0xa2, 0x05, 0x82, 0x01, 0x82, 0x02, 0x03, 0x01, 0x26];
        assert_eq!(protected_algorithm(&sign1(&nested, false)), Ok(COSE_ES256));
    }

    #[test]
    fn an_empty_or_algorithmless_protected_header_is_an_error() {
        assert_eq!(protected_algorithm(&sign1(&[], false)), Err(CoseHeaderError::AlgorithmMissing));
        assert_eq!(protected_algorithm(&sign1(&[0xa0], false)), Err(CoseHeaderError::AlgorithmMissing));
        assert_eq!(protected_algorithm(&sign1(&[0xa1, 0x04, 0x41, 0x01], false)), Err(CoseHeaderError::AlgorithmMissing));
    }

    #[test]
    fn an_algorithm_only_in_the_unprotected_header_is_not_trusted() {
        // [ h'' , {1: -35}, payload, sig ]
        let mut doc = vec![0x84];
        doc.extend(bstr(&[]));
        doc.extend([0xa1, 0x01, 0x38, 0x22]);
        doc.extend(bstr(b"payload"));
        doc.extend(bstr(b"signature"));
        assert_eq!(protected_algorithm(&doc), Err(CoseHeaderError::AlgorithmMissing));
        // and one in both places: the protected one decides
        let mut both = vec![0x84];
        both.extend(bstr(&ES256_HEADER));
        both.extend([0xa1, 0x01, 0x38, 0x22]);
        both.extend(bstr(b"payload"));
        both.extend(bstr(b"signature"));
        assert_eq!(protected_algorithm(&both), Ok(COSE_ES256));
    }

    #[test]
    fn a_duplicated_algorithm_label_is_an_error_even_with_equal_values() {
        let dup = [0xa2, 0x01, 0x38, 0x22, 0x01, 0x26];
        assert_eq!(protected_algorithm(&sign1(&dup, false)), Err(CoseHeaderError::AlgorithmDuplicated));
        let same = [0xa2, 0x01, 0x38, 0x22, 0x01, 0x38, 0x22];
        assert_eq!(protected_algorithm(&sign1(&same, false)), Err(CoseHeaderError::AlgorithmDuplicated));
    }

    #[test]
    fn a_string_algorithm_is_refused_not_guessed() {
        // {1: "ES384"}
        let header = [0xa1, 0x01, 0x65, b'E', b'S', b'3', b'8', b'4'];
        assert_eq!(protected_algorithm(&sign1(&header, false)), Err(CoseHeaderError::AlgorithmNotInteger));
    }

    #[test]
    fn a_multi_signature_envelope_is_named_as_such() {
        let mut doc = vec![0xd8, 98, 0x84];
        doc.extend(bstr(&[]));
        assert_eq!(protected_algorithm(&doc), Err(CoseHeaderError::MultiSignature));
        assert!(matches!(protected_algorithm(&[0xc1, 0x84]), Err(CoseHeaderError::Malformed(_))), "another tag");
    }

    #[test]
    fn structural_lies_are_errors_not_panics() {
        assert!(protected_algorithm(&[0x84, 0x60]).is_err(), "protected header as a text string");
        assert!(protected_algorithm(&[0x9f]).is_err(), "indefinite array");
        assert!(protected_algorithm(&[0x84, 0x41, 0xa1]).is_err(), "a map claiming a pair it has no bytes for");
        assert!(protected_algorithm(&[0x84, 0x42, 0xb9, 0xff]).is_err(), "truncated head");
        assert!(protected_algorithm(&[]).is_err());
        assert!(protected_algorithm(&[0x84, 0x41, 0xbf]).is_err());
        assert!(protected_algorithm(&[0x84, 0x58, 0xff, 0x00]).is_err());
        assert!(protected_algorithm(&[0x83, 0x40, 0xa0, 0x40]).is_err());
        // trailing byte after the header map
        assert!(protected_algorithm(&sign1(&[0xa1, 0x01, 0x26, 0x00], false)).is_err());
        // a count that cannot fit the bytes (would be a huge loop)
        assert!(protected_algorithm(&sign1(&[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], false)).is_err());
        // an array nested far deeper than the limit as another label's value
        let mut deep = vec![0xa2, 0x05];
        deep.extend(std::iter::repeat_n(0x81, 40));
        deep.push(0x00);
        deep.extend([0x01, 0x26]);
        assert!(protected_algorithm(&sign1(&deep, false)).is_err());
    }

    #[test]
    fn no_prefix_or_byte_flip_of_a_real_looking_document_panics() {
        let doc = sign1(&ES384_HEADER, true);
        for end in 0..=doc.len() {
            let _ = protected_algorithm(&doc[..end]);
        }
        for i in 0..doc.len() {
            for flip in [0x01u8, 0x80, 0xff] {
                let mut d = doc.clone();
                d[i] ^= flip;
                let _ = protected_algorithm(&d);
            }
        }
        // a cheap deterministic pseudo-random sweep
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 40) as usize;
            let bytes: Vec<u8> = (0..len).map(|i| (x >> (i % 8 * 8)) as u8 ^ (i as u8).wrapping_mul(31)).collect();
            let _ = protected_algorithm(&bytes);
        }
    }

    #[test]
    fn policy_default_is_es384_only() {
        let p = AlgorithmPolicy::default();
        assert!(p.allows(COSE_ES384));
        assert!(!p.allows(COSE_ES256) && !p.allows(COSE_ES512) && !p.allows(COSE_EDDSA) && !p.allows(-50));
        assert_eq!(p.to_string(), "ES384 (-35)");
    }

    #[test]
    fn policy_parses_names_numbers_and_rejects_nonsense() {
        let p = AlgorithmPolicy::parse(" ES384 , -50,ES384,1000 ").unwrap();
        assert!(p.allows(COSE_ES384) && p.allows(-50) && p.allows(1000));
        assert_eq!(p.allowed().len(), 3, "duplicates collapse");
        assert!(AlgorithmPolicy::parse("").is_err(), "empty list");
        assert!(AlgorithmPolicy::parse(" , ").is_err(), "only separators");
        assert!(AlgorithmPolicy::parse("RS256").is_err(), "unknown name");
        assert!(AlgorithmPolicy::parse("ES384, nope").is_err());
        assert!(AlgorithmPolicy::parse("99999999999999999999").is_err(), "out of i64");
        assert!(AlgorithmPolicy::new(vec![]).is_err());
    }
}
