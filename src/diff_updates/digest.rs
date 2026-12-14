use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::errors::{DiffDigestError, DiffDigestErrorKind};

use super::patch_model::{DiffDigestAlgorithm, DiffDirective, DiffField, DiffFieldRecord};

/// Hexadecimal spelling used for generated digest directive fields.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum DiffDigestHexCase {
    /// Emit lowercase hexadecimal digits.
    #[default]
    Lowercase,
    /// Emit uppercase hexadecimal digits.
    Uppercase,
}

/// An exact SHA-1 or SHA-256 digest value.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum DiffDigest {
    /// A 20-byte SHA-1 value.
    Sha1([u8; 20]),
    /// A 32-byte SHA-256 value.
    Sha256([u8; 32]),
}

impl DiffDigest {
    /// Calculates one digest over the exact supplied bytes.
    #[must_use]
    pub fn calculate(algorithm: DiffDigestAlgorithm, bytes: impl AsRef<[u8]>) -> Self {
        calculate_diff_digest(algorithm, bytes)
    }

    /// Parses a fixed-length case-insensitive hexadecimal digest.
    ///
    /// # Errors
    ///
    /// Returns [`DiffDigestError`] for a length that is wrong for the algorithm
    /// or for a non-ASCII-hexadecimal byte.
    pub fn parse(algorithm: DiffDigestAlgorithm, value: &str) -> Result<Self, DiffDigestError> {
        if value.len() != algorithm.hex_length() {
            return Err(DiffDigestError::new(
                DiffDigestErrorKind::InvalidLength,
                format!(
                    "{} digest must contain exactly {} hexadecimal bytes",
                    algorithm.field_name(),
                    algorithm.hex_length()
                ),
            ));
        }
        if !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DiffDigestError::new(
                DiffDigestErrorKind::InvalidHex,
                format!(
                    "{} digest contains a non-hexadecimal byte",
                    algorithm.field_name()
                ),
            ));
        }
        let bytes = value.as_bytes();
        match algorithm {
            DiffDigestAlgorithm::Sha1 => {
                let mut decoded = [0; 20];
                decode_hex(bytes, &mut decoded);
                Ok(Self::Sha1(decoded))
            }
            DiffDigestAlgorithm::Sha256 => {
                let mut decoded = [0; 32];
                decode_hex(bytes, &mut decoded);
                Ok(Self::Sha256(decoded))
            }
        }
    }

    /// Returns the digest algorithm.
    #[must_use]
    pub const fn algorithm(self) -> DiffDigestAlgorithm {
        match self {
            Self::Sha1(_) => DiffDigestAlgorithm::Sha1,
            Self::Sha256(_) => DiffDigestAlgorithm::Sha256,
        }
    }

    /// Returns the exact binary digest bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(value) => value,
            Self::Sha256(value) => value,
        }
    }

    /// Encodes the digest as lowercase hexadecimal.
    #[must_use]
    pub fn to_lower_hex(&self) -> String {
        encode_hex(self.as_bytes(), DiffDigestHexCase::Lowercase)
    }

    /// Encodes the digest as uppercase hexadecimal.
    #[must_use]
    pub fn to_upper_hex(&self) -> String {
        encode_hex(self.as_bytes(), DiffDigestHexCase::Uppercase)
    }

    /// Encodes the digest in the selected hexadecimal casing.
    #[must_use]
    pub fn to_hex(&self, case: DiffDigestHexCase) -> String {
        encode_hex(self.as_bytes(), case)
    }

    /// Constructs the matching verified semantic directive field.
    #[must_use]
    pub fn to_field(&self, case: DiffDigestHexCase) -> DiffField {
        let value = self.to_hex(case);
        match self {
            Self::Sha1(_) => DiffField::Checksum(value),
            Self::Sha256(_) => DiffField::Sha256(value),
        }
    }

    /// Constructs a canonical directive field record from this verified value.
    #[must_use]
    pub fn to_field_record(&self, case: DiffDigestHexCase) -> DiffFieldRecord {
        DiffFieldRecord::new(self.to_field(case))
    }
}

impl DiffDigestAlgorithm {
    /// Returns the number of hexadecimal bytes required in a directive field.
    #[must_use]
    pub const fn hex_length(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }

    /// Returns the directive field name for this algorithm.
    #[must_use]
    pub const fn field_name(self) -> &'static str {
        match self {
            Self::Sha1 => "checksum",
            Self::Sha256 => "sha256",
        }
    }
}

/// Typed digest expectations parsed from one differential-patch directive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffDigestExpectations {
    sha1: Option<DiffDigest>,
    sha256: Option<DiffDigest>,
}

impl DiffDigestExpectations {
    /// Parses and holds all digest expectations advertised by a directive.
    ///
    /// Absent digest fields are retained as absence. Any structurally invalid
    /// directive is rejected rather than silently bypassed.
    ///
    /// # Errors
    ///
    /// Returns [`DiffDigestError`] for malformed, retained-invalid, duplicate,
    /// incomplete, mistyped, or incorrectly ordered directive fields.
    pub fn from_directive(directive: &DiffDirective) -> Result<Self, DiffDigestError> {
        let mut expectations = Self::default();
        for record in directive.fields() {
            match record.field() {
                DiffField::Checksum(value) => {
                    expectations.insert(DiffDigest::parse(DiffDigestAlgorithm::Sha1, value)?)?;
                }
                DiffField::Sha256(value) => {
                    expectations.insert(DiffDigest::parse(DiffDigestAlgorithm::Sha256, value)?)?;
                }
                DiffField::Invalid { name, value } if name == "checksum" => {
                    return parse_invalid(DiffDigestAlgorithm::Sha1, value);
                }
                DiffField::Invalid { name, value } if name == "sha256" => {
                    return parse_invalid(DiffDigestAlgorithm::Sha256, value);
                }
                DiffField::Unknown { name, .. } if name == "checksum" || name == "sha256" => {
                    return Err(DiffDigestError::new(
                        DiffDigestErrorKind::InvalidField,
                        format!("{name} field was constructed with an untyped variant"),
                    ));
                }
                _ => {}
            }
        }
        if !directive.has_valid_fields() {
            return Err(DiffDigestError::new(
                DiffDigestErrorKind::InvalidField,
                "directive fields, values, duplicates, lines, or digest ordering are invalid",
            ));
        }
        Ok(expectations)
    }

    /// Returns the SHA-1 expectation, if advertised.
    #[must_use]
    pub fn sha1(&self) -> Option<&DiffDigest> {
        self.sha1.as_ref()
    }

    /// Returns the SHA-256 expectation, if advertised.
    #[must_use]
    pub fn sha256(&self) -> Option<&DiffDigest> {
        self.sha256.as_ref()
    }

    /// Returns the expectation for one algorithm, if advertised.
    #[must_use]
    pub const fn get(&self, algorithm: DiffDigestAlgorithm) -> Option<&DiffDigest> {
        match algorithm {
            DiffDigestAlgorithm::Sha1 => self.sha1.as_ref(),
            DiffDigestAlgorithm::Sha256 => self.sha256.as_ref(),
        }
    }

    /// Reports whether the directive advertises no digest expectations.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.sha1.is_none() && self.sha256.is_none()
    }

    /// Verifies every advertised digest against the candidate's exact bytes.
    #[must_use]
    pub fn verify(&self, candidate: impl AsRef<[u8]>) -> DiffDigestVerification {
        let bytes = candidate.as_ref();
        let mut comparisons = Vec::with_capacity(2);
        if let Some(expected) = self.sha1 {
            comparisons.push(DiffDigestComparison::new(
                expected,
                DiffDigest::calculate(DiffDigestAlgorithm::Sha1, bytes),
            ));
        }
        if let Some(expected) = self.sha256 {
            comparisons.push(DiffDigestComparison::new(
                expected,
                DiffDigest::calculate(DiffDigestAlgorithm::Sha256, bytes),
            ));
        }
        DiffDigestVerification { comparisons }
    }

    fn insert(&mut self, digest: DiffDigest) -> Result<(), DiffDigestError> {
        let slot = match digest {
            DiffDigest::Sha1(_) => &mut self.sha1,
            DiffDigest::Sha256(_) => &mut self.sha256,
        };
        if slot.replace(digest).is_some() {
            return Err(DiffDigestError::new(
                DiffDigestErrorKind::DuplicateField,
                format!(
                    "directive contains more than one {} field",
                    digest.algorithm().field_name()
                ),
            ));
        }
        Ok(())
    }
}

impl TryFrom<&DiffDirective> for DiffDigestExpectations {
    type Error = DiffDigestError;

    fn try_from(directive: &DiffDirective) -> Result<Self, Self::Error> {
        Self::from_directive(directive)
    }
}

/// Expected and actual values for one verified digest algorithm.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct DiffDigestComparison {
    expected: DiffDigest,
    actual: DiffDigest,
}

impl DiffDigestComparison {
    /// Returns the compared algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> DiffDigestAlgorithm {
        self.expected.algorithm()
    }

    /// Returns the advertised expected value.
    #[must_use]
    pub const fn expected(&self) -> &DiffDigest {
        &self.expected
    }

    /// Returns the value calculated from the exact candidate bytes.
    #[must_use]
    pub const fn actual(&self) -> &DiffDigest {
        &self.actual
    }

    /// Reports whether this comparison matches.
    #[must_use]
    pub fn matches(&self) -> bool {
        self.expected == self.actual
    }

    fn new(expected: DiffDigest, actual: DiffDigest) -> Self {
        Self { expected, actual }
    }
}

/// Typed result of checking every digest advertised by a directive.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiffDigestVerification {
    comparisons: Vec<DiffDigestComparison>,
}

impl DiffDigestVerification {
    /// Returns all comparisons in SHA-1, then SHA-256 order.
    #[must_use]
    pub fn comparisons(&self) -> &[DiffDigestComparison] {
        &self.comparisons
    }

    /// Reports whether at least one digest was advertised and every comparison
    /// matches.
    #[must_use]
    pub fn is_match(&self) -> bool {
        self.has_expectations() && self.comparisons.iter().all(DiffDigestComparison::matches)
    }

    /// Reports whether at least one digest was advertised.
    #[must_use]
    pub fn has_expectations(&self) -> bool {
        !self.comparisons.is_empty()
    }

    /// Iterates over every mismatched advertised digest.
    pub fn mismatches(&self) -> impl Iterator<Item = &DiffDigestComparison> {
        self.comparisons
            .iter()
            .filter(|comparison| !comparison.matches())
    }
}

/// Calculates one SHA digest over the exact candidate bytes.
#[must_use]
pub fn calculate_diff_digest(
    algorithm: DiffDigestAlgorithm,
    bytes: impl AsRef<[u8]>,
) -> DiffDigest {
    match algorithm {
        DiffDigestAlgorithm::Sha1 => {
            let digest = Sha1::digest(bytes.as_ref());
            let mut output = [0; 20];
            output.copy_from_slice(&digest);
            DiffDigest::Sha1(output)
        }
        DiffDigestAlgorithm::Sha256 => {
            let digest = Sha256::digest(bytes.as_ref());
            let mut output = [0; 32];
            output.copy_from_slice(&digest);
            DiffDigest::Sha256(output)
        }
    }
}

/// Parses all typed digest expectations from a directive.
///
/// # Errors
///
/// Returns [`DiffDigestError`] for malformed, retained-invalid, duplicate,
/// incomplete, mistyped, or incorrectly ordered directive fields.
pub fn parse_diff_digest_expectations(
    directive: &DiffDirective,
) -> Result<DiffDigestExpectations, DiffDigestError> {
    DiffDigestExpectations::from_directive(directive)
}

/// Parses and verifies every digest advertised by a directive.
///
/// Hashing uses the candidate buffer exactly as supplied. A directive without
/// digest fields produces no comparisons and therefore is not a match.
///
/// # Errors
///
/// Returns [`DiffDigestError`] when the directive cannot produce valid typed
/// expectations.
pub fn verify_diff_digests(
    directive: &DiffDirective,
    candidate: impl AsRef<[u8]>,
) -> Result<DiffDigestVerification, DiffDigestError> {
    Ok(DiffDigestExpectations::from_directive(directive)?.verify(candidate))
}

fn parse_invalid(
    algorithm: DiffDigestAlgorithm,
    value: &str,
) -> Result<DiffDigestExpectations, DiffDigestError> {
    match DiffDigest::parse(algorithm, value) {
        Err(error) => Err(error),
        Ok(_) => Err(DiffDigestError::new(
            DiffDigestErrorKind::InvalidField,
            format!(
                "{} directive field was retained as invalid",
                algorithm.field_name()
            ),
        )),
    }
}

fn decode_hex(encoded: &[u8], decoded: &mut [u8]) {
    let (pairs, remainder) = encoded.as_chunks::<2>();
    debug_assert!(remainder.is_empty());
    for (target, pair) in decoded.iter_mut().zip(pairs) {
        *target = (hex_value(pair[0]) << 4) | hex_value(pair[1]);
    }
}

const fn hex_value(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    }
}

fn encode_hex(bytes: &[u8], case: DiffDigestHexCase) -> String {
    let digits = match case {
        DiffDigestHexCase::Lowercase => b"0123456789abcdef",
        DiffDigestHexCase::Uppercase => b"0123456789ABCDEF",
    };
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(char::from(digits[usize::from(byte >> 4)]));
        output.push(char::from(digits[usize::from(byte & 0x0f)]));
    }
    output
}
