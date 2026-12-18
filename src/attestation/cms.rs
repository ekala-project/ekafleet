//! CMS (PKCS #7) `SignedData`, as AWS and Azure sign instance identity
//! documents with it: the document is the encapsulated content, signed by
//! one signer identified by issuer and serial number, with or without
//! signed attributes.
//!
//! Only what the cloud documents need is supported: RSA PKCS #1 v1.5 and
//! ECDSA (P-256, P-384) signatures over SHA-256/384/512. SHA-1 and DSA are
//! refused.

use std::borrow::Cow;

use super::der::{self, DerError, PublicKey, Tlv, oid};

/// Why a `SignedData` could not be read or verified.
#[derive(Debug, thiserror::Error)]
pub enum CmsError {
    #[error(transparent)]
    Der(#[from] DerError),
    #[error("not a CMS SignedData: {0}")]
    Format(&'static str),
    #[error("unsupported CMS algorithm: {0}")]
    Unsupported(&'static str),
    #[error("no signer matches the signing certificate")]
    NoSigner,
    #[error("the CMS signature does not verify: {0}")]
    BadSignature(&'static str),
}

/// A parsed `SignedData`.
pub struct SignedData<'a> {
    /// `eContentType` of the encapsulated content.
    pub content_type: &'a [u8],
    /// The encapsulated content (the signed document).
    pub content: Cow<'a, [u8]>,
    /// DER certificates carried along, in order.
    pub certificates: Vec<&'a [u8]>,
    pub signers: Vec<SignerInfo<'a>>,
}

/// How a `SignerInfo` names its certificate.
#[derive(Debug, PartialEq, Eq)]
pub enum SignerId<'a> {
    /// The certificate's raw DER issuer `Name` and serial magnitude.
    IssuerSerial { issuer: &'a [u8], serial: &'a [u8] },
    /// A subject key identifier.
    KeyId(&'a [u8]),
}

pub struct SignerInfo<'a> {
    pub sid: SignerId<'a>,
    digest_algorithm: &'a [u8],
    signed_attrs: Option<Tlv<'a>>,
    signature_algorithm: &'a [u8],
    signature: Cow<'a, [u8]>,
}

/// Parse a DER/BER `ContentInfo` holding a `SignedData`.
pub fn parse(data: &[u8]) -> Result<SignedData<'_>, CmsError> {
    let content_info = der::parse_one(data)?;
    if content_info.tag != der::SEQUENCE {
        return Err(CmsError::Format("ContentInfo is not a SEQUENCE"));
    }
    let mut fields = content_info.reader();
    if fields.expect(der::OID)?.contents != oid::PKCS7_SIGNED_DATA {
        return Err(CmsError::Format("content type is not signedData"));
    }
    let explicit = fields.expect(der::context(0, true))?;
    let mut explicit = explicit.reader();
    let signed_data = explicit.expect(der::SEQUENCE)?;
    explicit.finish()?;

    let mut fields = signed_data.reader();
    fields.expect(der::INTEGER)?; // version
    fields.expect(der::SET)?; // digestAlgorithms; each signer names its own
    let encap = fields.expect(der::SEQUENCE)?;
    let mut encap = encap.reader();
    let content_type = encap.expect(der::OID)?.contents;
    let content = match encap.optional(der::context(0, true))? {
        Some(explicit) => {
            let mut explicit = explicit.reader();
            let octets = explicit.read()?;
            if octets.tag & !0x20 != der::OCTET_STRING {
                return Err(CmsError::Format("eContent is not an OCTET STRING"));
            }
            explicit.finish()?;
            octets.octets()?
        }
        None => return Err(CmsError::Format("detached content is not supported")),
    };
    let mut certificates = Vec::new();
    if let Some(certs) = fields.optional(der::context(0, true))? {
        let mut certs = certs.reader();
        while !certs.is_empty() {
            let cert = certs.read()?;
            // Only X.509 certificates (SEQUENCE); skip other choices.
            if cert.tag == der::SEQUENCE {
                certificates.push(cert.raw);
            }
        }
    }
    fields.optional(der::context(1, true))?; // crls
    let signer_infos = fields.expect(der::SET)?;
    let mut signers = Vec::new();
    let mut infos = signer_infos.reader();
    while !infos.is_empty() {
        signers.push(parse_signer(infos.expect(der::SEQUENCE)?)?);
    }
    if signers.is_empty() {
        return Err(CmsError::Format("no SignerInfo"));
    }
    Ok(SignedData {
        content_type,
        content,
        certificates,
        signers,
    })
}

fn parse_signer(info: Tlv<'_>) -> Result<SignerInfo<'_>, CmsError> {
    let mut fields = info.reader();
    fields.expect(der::INTEGER)?; // version
    let sid = match fields.peek_tag() {
        Some(der::SEQUENCE) => {
            let issuer_serial = fields.read()?;
            let mut parts = issuer_serial.reader();
            let issuer = parts.expect(der::SEQUENCE)?.raw;
            let serial = parts.read()?.unsigned()?;
            SignerId::IssuerSerial { issuer, serial }
        }
        Some(tag) if tag == der::context(0, false) => SignerId::KeyId(fields.read()?.contents),
        _ => return Err(CmsError::Format("unknown SignerIdentifier")),
    };
    let digest_algorithm = algorithm(fields.expect(der::SEQUENCE)?)?;
    let signed_attrs = fields.optional(der::context(0, true))?;
    let signature_algorithm = algorithm(fields.expect(der::SEQUENCE)?)?;
    let signature = fields.read()?;
    if signature.tag & !0x20 != der::OCTET_STRING {
        return Err(CmsError::Format("signature is not an OCTET STRING"));
    }
    Ok(SignerInfo {
        sid,
        digest_algorithm,
        signed_attrs,
        signature_algorithm,
        signature: signature.octets()?,
    })
}

/// The OID of an `AlgorithmIdentifier`.
fn algorithm<'a>(identifier: Tlv<'a>) -> Result<&'a [u8], CmsError> {
    Ok(identifier.reader().expect(der::OID)?.contents)
}

impl<'a> SignedData<'a> {
    /// The signer that `cert` (DER X.509) identifies, by issuer and serial
    /// or subject key identifier.
    pub fn signer_for(&self, cert: &[u8]) -> Result<&SignerInfo<'a>, CmsError> {
        let (_, parsed) = x509_parser::parse_x509_certificate(cert)
            .map_err(|_| CmsError::Format("unreadable signing certificate"))?;
        let issuer = parsed.tbs_certificate.issuer.as_raw();
        let serial = strip_zeros(parsed.tbs_certificate.raw_serial());
        let key_id = parsed
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
                _ => None,
            });
        self.signers
            .iter()
            .find(|signer| match &signer.sid {
                SignerId::IssuerSerial {
                    issuer: i,
                    serial: s,
                } => *i == issuer && strip_zeros(s) == serial,
                SignerId::KeyId(id) => Some(*id) == key_id,
            })
            .ok_or(CmsError::NoSigner)
    }

    /// Verify the signature of the signer `cert` identifies, made with
    /// `cert`'s key. Trust in `cert` itself is the caller's business.
    pub fn verify_signed_by(&self, cert: &[u8]) -> Result<(), CmsError> {
        let signer = self.signer_for(cert)?;
        let (_, parsed) = x509_parser::parse_x509_certificate(cert)
            .map_err(|_| CmsError::Format("unreadable signing certificate"))?;
        let key = PublicKey::from_spki(parsed.tbs_certificate.subject_pki.raw)?;
        signer.verify(self.content_type, &self.content, &key)
    }
}

fn strip_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

/// The digest a signer used, from its digest algorithm OID (some signers,
/// Azure's among them, put the signature algorithm there).
fn digest_of(algorithm: &[u8]) -> Result<&'static ring::digest::Algorithm, CmsError> {
    match algorithm {
        oid::SHA256 | oid::SHA256_WITH_RSA | oid::ECDSA_WITH_SHA256 => Ok(&ring::digest::SHA256),
        oid::SHA384 | oid::SHA384_WITH_RSA | oid::ECDSA_WITH_SHA384 => Ok(&ring::digest::SHA384),
        oid::SHA512 | oid::SHA512_WITH_RSA => Ok(&ring::digest::SHA512),
        oid::SHA1 | oid::SHA1_WITH_RSA => Err(CmsError::Unsupported("SHA-1 digests")),
        _ => Err(CmsError::Unsupported("digest algorithm")),
    }
}

impl SignerInfo<'_> {
    /// Verify this signer's signature over `content` with `key`.
    pub fn verify(
        &self,
        content_type: &[u8],
        content: &[u8],
        key: &PublicKey,
    ) -> Result<(), CmsError> {
        let digest = digest_of(self.digest_algorithm)?;
        let signed: Cow<'_, [u8]> = match &self.signed_attrs {
            None => Cow::Borrowed(content),
            Some(attrs) => {
                check_signed_attrs(attrs, content_type, content, digest)?;
                if attrs.indefinite {
                    return Err(CmsError::Format("signed attributes are not DER"));
                }
                // Signed as an explicit SET OF, not the implicit [0].
                let mut encoded = attrs.raw.to_vec();
                encoded[0] = der::SET;
                Cow::Owned(encoded)
            }
        };
        let algorithm = verification_algorithm(key, self.signature_algorithm, digest)?;
        ring::signature::UnparsedPublicKey::new(algorithm, key.ring_bytes())
            .verify(&signed, &self.signature)
            .map_err(|_| CmsError::BadSignature("signature mismatch"))
    }
}

/// Check the `messageDigest` (and any `contentType`) signed attribute
/// against the content.
fn check_signed_attrs(
    attrs: &Tlv<'_>,
    content_type: &[u8],
    content: &[u8],
    digest: &'static ring::digest::Algorithm,
) -> Result<(), CmsError> {
    let mut message_digest = None;
    let mut reader = attrs.reader();
    while !reader.is_empty() {
        let attribute = reader.expect(der::SEQUENCE)?;
        let mut fields = attribute.reader();
        let kind = fields.expect(der::OID)?.contents;
        let values = fields.expect(der::SET)?;
        let mut values = values.reader();
        if kind == oid::MESSAGE_DIGEST {
            if message_digest.is_some() {
                return Err(CmsError::Format("repeated messageDigest attribute"));
            }
            message_digest = Some(values.expect(der::OCTET_STRING)?.contents);
        } else if kind == oid::CONTENT_TYPE && values.expect(der::OID)?.contents != content_type {
            return Err(CmsError::BadSignature("contentType attribute mismatch"));
        }
    }
    let expected = message_digest.ok_or(CmsError::Format("no messageDigest attribute"))?;
    if ring::digest::digest(digest, content).as_ref() != expected {
        return Err(CmsError::BadSignature(
            "messageDigest does not match the content",
        ));
    }
    Ok(())
}

fn verification_algorithm(
    key: &PublicKey,
    signature_algorithm: &[u8],
    digest: &'static ring::digest::Algorithm,
) -> Result<&'static dyn ring::signature::VerificationAlgorithm, CmsError> {
    use ring::digest::{SHA256, SHA384, SHA512};
    use ring::signature as sig;
    let is = |d: &'static ring::digest::Algorithm| digest == d;
    match key {
        PublicKey::Rsa { .. } => {
            match signature_algorithm {
                oid::RSA_ENCRYPTION
                | oid::SHA256_WITH_RSA
                | oid::SHA384_WITH_RSA
                | oid::SHA512_WITH_RSA => {}
                _ => return Err(CmsError::Unsupported("signature algorithm for an RSA key")),
            }
            Ok(if is(&SHA256) {
                &sig::RSA_PKCS1_2048_8192_SHA256
            } else if is(&SHA384) {
                &sig::RSA_PKCS1_2048_8192_SHA384
            } else {
                debug_assert!(is(&SHA512));
                &sig::RSA_PKCS1_2048_8192_SHA512
            })
        }
        PublicKey::Ec { curve, .. } => {
            match signature_algorithm {
                oid::ECDSA_WITH_SHA256 | oid::ECDSA_WITH_SHA384 | oid::EC_PUBLIC_KEY => {}
                _ => return Err(CmsError::Unsupported("signature algorithm for an EC key")),
            }
            match (curve.as_slice(), is(&SHA256), is(&SHA384)) {
                (oid::P256, true, _) => Ok(&sig::ECDSA_P256_SHA256_ASN1),
                (oid::P256, _, true) => Ok(&sig::ECDSA_P256_SHA384_ASN1),
                (oid::P384, true, _) => Ok(&sig::ECDSA_P384_SHA256_ASN1),
                (oid::P384, _, true) => Ok(&sig::ECDSA_P384_SHA384_ASN1),
                _ => Err(CmsError::Unsupported("EC curve or digest")),
            }
        }
    }
}

/// Builds signed `SignedData` for tests, in the shapes AWS and Azure use.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::testing::Signer;

    #[test]
    fn signatures_with_and_without_signed_attributes_verify() {
        let signer = Signer::self_signed("signer");
        for (attrs, include) in [(true, false), (false, true)] {
            let cms = signer.sign(b"{\"hello\":1}", attrs, include);
            let parsed = parse(&cms).unwrap();
            assert_eq!(&*parsed.content, b"{\"hello\":1}");
            assert_eq!(parsed.certificates.len(), usize::from(include));
            parsed.verify_signed_by(&signer.cert_der).unwrap();
        }
    }

    #[test]
    fn another_certificate_or_altered_content_fails() {
        let signer = Signer::self_signed("signer");
        let other = Signer::self_signed("signer");
        let cms = signer.sign(b"document", true, false);
        let parsed = parse(&cms).unwrap();
        assert!(matches!(
            parsed.verify_signed_by(&other.cert_der),
            Err(CmsError::NoSigner)
        ));

        // Flip one content byte: the messageDigest no longer matches.
        let mut tampered = cms.clone();
        let at = tampered.windows(8).position(|w| w == b"document").unwrap();
        tampered[at] ^= 1;
        let parsed = parse(&tampered).unwrap();
        assert!(matches!(
            parsed.verify_signed_by(&signer.cert_der),
            Err(CmsError::BadSignature(_))
        ));

        // Without signed attributes, the signature itself fails.
        let cms = signer.sign(b"document", false, true);
        let mut tampered = cms.clone();
        let at = tampered.windows(8).position(|w| w == b"document").unwrap();
        tampered[at] ^= 1;
        let parsed = parse(&tampered).unwrap();
        assert!(matches!(
            parsed.verify_signed_by(&signer.cert_der),
            Err(CmsError::BadSignature(_))
        ));
    }

    /// AWS's legacy `pkcs7` document: BER with indefinite lengths and a
    /// constructed content string, signed with DSA/SHA-1, which is read
    /// but refused.
    #[test]
    fn reads_the_aws_pkcs7_sample() {
        let cms = pem_body(include_str!(
            "../../tests/fixtures/attestation/aws-pkcs7-dsa.pem"
        ));
        let parsed = parse(&cms).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&parsed.content).unwrap();
        assert_eq!(document["instanceId"], "i-f79fe56c");
        assert_eq!(parsed.signers.len(), 1);
        assert!(matches!(
            parsed.signers[0].sid,
            SignerId::IssuerSerial { serial, .. } if serial == [0x96, 0xba, 0x48, 0xd9, 0xe5, 0x5e, 0x1a, 0x67]
        ));
        let key = PublicKey::Rsa {
            modulus: vec![0xc1; 256],
            exponent: vec![1, 0, 1],
        };
        assert!(matches!(
            parsed.signers[0].verify(parsed.content_type, &parsed.content, &key),
            Err(CmsError::Unsupported(_))
        ));
    }

    /// The attested-data sample from Azure's IMDS documentation: DER, no
    /// signed attributes, `sha256WithRSAEncryption` as the digest
    /// algorithm, the signing certificate included.
    #[test]
    fn reads_the_azure_attested_data_sample() {
        use base64::Engine;
        let cms = base64::engine::general_purpose::STANDARD
            .decode(
                include_str!("../../tests/fixtures/attestation/azure-attested.b64")
                    .split_whitespace()
                    .collect::<String>(),
            )
            .unwrap();
        let parsed = parse(&cms).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&parsed.content).unwrap();
        assert_eq!(document["nonce"], "1234566766");
        assert_eq!(parsed.certificates.len(), 1);
        // The sample's certificate is a 1024-bit key, below what is accepted.
        assert!(parsed.verify_signed_by(parsed.certificates[0]).is_err());
        parsed.signer_for(parsed.certificates[0]).unwrap();
    }

    fn pem_body(pem: &str) -> Vec<u8> {
        use base64::Engine;
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap()
    }
}
