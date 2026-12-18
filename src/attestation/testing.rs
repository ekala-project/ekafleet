//! Test fixtures for attestation: signers and cloud identity documents in
//! the providers' real formats, signed by keys the test makes.
//!
//! Shared with the integration tests, which include this file with
//! `#[path]` inside a module that re-exports `ekafleet::attestation::der`
//! as `crate::attestation::der`.

#![allow(dead_code)]

use aws_lc_rs::signature::KeyPair as _;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use crate::attestation::der::{self, oid};

/// A signing identity: an RSA key and a certificate for it.
pub struct Signer {
    pub key: aws_lc_rs::rsa::KeyPair,
    pub cert_der: Vec<u8>,
}

impl Signer {
    /// A self-signed signer (like AWS's per-region certificates).
    pub fn self_signed(common_name: &str) -> Self {
        let (key, key_pair) = rsa_key();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial()));
        let cert = params.self_signed(&key_pair).unwrap();
        Self {
            key,
            cert_der: cert.der().to_vec(),
        }
    }

    /// A CA that can issue leaf signers.
    pub fn ca(common_name: &str) -> (Self, rcgen::Certificate, rcgen::KeyPair) {
        let (key, key_pair) = rsa_key();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, common_name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key_pair).unwrap();
        let signer = Self {
            key,
            cert_der: cert.der().to_vec(),
        };
        (signer, cert, key_pair)
    }

    /// A TLS server leaf for `names`, issued by `issuer`.
    pub fn leaf(names: &[&str], issuer: &rcgen::Certificate, issuer_key: &rcgen::KeyPair) -> Self {
        let (key, key_pair) = rsa_key();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, names[0]);
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial()));
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key_pair, issuer, issuer_key).unwrap();
        Self {
            key,
            cert_der: cert.der().to_vec(),
        }
    }

    /// `ContentInfo{SignedData}` over `content`, AWS style (signed
    /// attributes, no certificates) or Azure style (no signed attributes,
    /// the signing certificate included).
    pub fn sign(&self, content: &[u8], signed_attrs: bool, include_cert: bool) -> Vec<u8> {
        let (_, cert) = x509_parser::parse_x509_certificate(&self.cert_der).unwrap();
        let issuer = cert.tbs_certificate.issuer.as_raw();
        let serial = cert.tbs_certificate.raw_serial();
        let sha256 = der::sequence(&[&der::tlv(der::OID, oid::SHA256), &der::tlv(der::NULL, &[])]);
        let rsa = der::sequence(&[
            &der::tlv(der::OID, oid::RSA_ENCRYPTION),
            &der::tlv(der::NULL, &[]),
        ]);
        let (attrs, message) = if signed_attrs {
            let digest = ring::digest::digest(&ring::digest::SHA256, content);
            let set = der::constructed(
                der::SET,
                &[
                    &der::sequence(&[
                        &der::tlv(der::OID, oid::CONTENT_TYPE),
                        &der::constructed(der::SET, &[&der::tlv(der::OID, oid::PKCS7_DATA)]),
                    ]),
                    &der::sequence(&[
                        &der::tlv(der::OID, oid::MESSAGE_DIGEST),
                        &der::constructed(
                            der::SET,
                            &[&der::tlv(der::OCTET_STRING, digest.as_ref())],
                        ),
                    ]),
                ],
            );
            let mut implicit = set.clone();
            implicit[0] = der::context(0, true);
            (implicit, set)
        } else {
            (Vec::new(), content.to_vec())
        };
        let signature = rsa_sign(&self.key, &message);
        let signer_info = der::sequence(&[
            &der::unsigned(&[1]),
            &der::sequence(&[issuer, &der::tlv(der::INTEGER, serial)]),
            &sha256,
            &attrs,
            &rsa,
            &der::tlv(der::OCTET_STRING, &signature),
        ]);
        let certs = if include_cert {
            der::constructed(der::context(0, true), &[&self.cert_der])
        } else {
            Vec::new()
        };
        let signed_data = der::sequence(&[
            &der::unsigned(&[1]),
            &der::constructed(der::SET, &[&sha256]),
            &der::sequence(&[
                &der::tlv(der::OID, oid::PKCS7_DATA),
                &der::constructed(
                    der::context(0, true),
                    &[&der::tlv(der::OCTET_STRING, content)],
                ),
            ]),
            &certs,
            &der::constructed(der::SET, &[&signer_info]),
        ]);
        der::sequence(&[
            &der::tlv(der::OID, oid::PKCS7_SIGNED_DATA),
            &der::constructed(der::context(0, true), &[&signed_data]),
        ])
    }

    pub fn cert_pem(&self) -> String {
        pem("CERTIFICATE", &self.cert_der)
    }
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn serial() -> [u8; 8] {
    use ring::rand::SecureRandom;
    let mut serial = [0u8; 8];
    ring::rand::SystemRandom::new().fill(&mut serial).unwrap();
    serial[0] &= 0x7f;
    serial[0] |= 0x10;
    serial
}

/// A fresh RSA-2048 key, as an aws-lc-rs key pair and an rcgen key pair.
pub fn rsa_key() -> (aws_lc_rs::rsa::KeyPair, rcgen::KeyPair) {
    use aws_lc_rs::encoding::AsDer;
    let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let pkcs8 = key.as_der().unwrap().as_ref().to_vec();
    let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8),
        &rcgen::PKCS_RSA_SHA256,
    )
    .unwrap();
    (key, key_pair)
}

fn rsa_sign(key: &aws_lc_rs::rsa::KeyPair, message: &[u8]) -> Vec<u8> {
    let mut signature = vec![0u8; key.public_modulus_len()];
    key.sign(
        &aws_lc_rs::signature::RSA_PKCS1_SHA256,
        &aws_lc_rs::rand::SystemRandom::new(),
        message,
        &mut signature,
    )
    .unwrap();
    signature
}

/// `2016-11-19T16:32:11Z` for Unix seconds.
fn iso8601(secs: u64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(secs as i64).unwrap();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// An EC2 instance identity document (the JSON the `rsa2048` PKCS #7
/// wraps), in `us-east-1a`.
pub fn aws_document(instance_id: &str, account: &str, pending_time: u64) -> Vec<u8> {
    serde_json::to_vec_pretty(&serde_json::json!({
        "accountId": account,
        "architecture": "x86_64",
        "availabilityZone": "us-east-1a",
        "billingProducts": null,
        "devpayProductCodes": null,
        "marketplaceProductCodes": null,
        "imageId": "ami-0123456789abcdef0",
        "instanceId": instance_id,
        "instanceType": "t3.micro",
        "kernelId": null,
        "pendingTime": iso8601(pending_time),
        "privateIp": "10.0.0.12",
        "ramdiskId": null,
        "region": "us-east-1",
        "version": "2017-09-30"
    }))
    .unwrap()
}

/// Google's side of GCP instance identity: an RS256 key published in a
/// JWKS, issuing tokens for instances of `my-project` in `us-central1-a`.
pub struct GoogleSigner {
    key: aws_lc_rs::rsa::KeyPair,
    pub kid: String,
}

impl Default for GoogleSigner {
    fn default() -> Self {
        Self::new()
    }
}

impl GoogleSigner {
    pub fn new() -> Self {
        let (key, _) = rsa_key();
        let kid = serial().iter().map(|b| format!("{b:02x}")).collect();
        Self { key, kid }
    }

    /// The JWKS publishing the key.
    pub fn jwks(&self) -> String {
        use aws_lc_rs::encoding::AsDer;
        let spki = self.key.public_key().as_der().unwrap();
        let der::PublicKey::Rsa { modulus, exponent } =
            der::PublicKey::from_spki(spki.as_ref()).unwrap()
        else {
            unreachable!("an RSA key")
        };
        let strip = |b: &[u8]| -> Vec<u8> {
            let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
            b[start..].to_vec()
        };
        serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "alg": "RS256",
                "use": "sig",
                "kid": self.kid,
                "n": URL_SAFE_NO_PAD.encode(strip(&modulus)),
                "e": URL_SAFE_NO_PAD.encode(strip(&exponent)),
            }]
        })
        .to_string()
    }

    /// A `format=full` identity token for `audience`, issued at `iat`.
    pub fn token(&self, audience: &str, instance_id: &str, iat: u64) -> String {
        self.token_with_kid(audience, instance_id, iat, &self.kid.clone())
    }

    pub fn token_with_kid(&self, audience: &str, instance_id: &str, iat: u64, kid: &str) -> String {
        let header = serde_json::json!({"alg": "RS256", "kid": kid, "typ": "JWT"});
        let payload = serde_json::json!({
            "aud": audience,
            "azp": "107517467455664443765",
            "email": "123456789-compute@developer.gserviceaccount.com",
            "email_verified": true,
            "exp": iat + 3600,
            "google": {
                "compute_engine": {
                    "instance_creation_timestamp": iat.saturating_sub(120),
                    "instance_id": instance_id,
                    "instance_name": "pool-worker-1",
                    "project_id": "my-project",
                    "project_number": 123456789,
                    "zone": "us-central1-a"
                }
            },
            "iat": iat,
            "iss": "https://accounts.google.com",
            "sub": "107517467455664443765"
        });
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(payload.to_string())
        );
        let signature = rsa_sign(&self.key, signed.as_bytes());
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

/// `11/20/18 22:07:39 -0000` (Azure attested data timestamps).
fn azure_time(secs: u64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(secs as i64).unwrap();
    format!(
        "{:02}/{:02}/{:02} {:02}:{:02}:{:02} -0000",
        u8::from(t.month()),
        t.day(),
        t.year() % 100,
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// The JSON Azure's attested-data content holds.
pub fn azure_content(nonce: &str, vm_id: &str, subscription: &str, created: u64) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "licenseType": "",
        "nonce": nonce,
        "plan": {"name": "", "product": "", "publisher": ""},
        "sku": "22_04-lts-gen2",
        "subscriptionId": subscription,
        "timeStamp": {
            "createdOn": azure_time(created),
            "expiresOn": azure_time(created + 6 * 3600)
        },
        "vmId": vm_id
    }))
    .unwrap()
}

/// The IMDS `/metadata/attested/document` response: `content` signed by
/// `signer` (whose certificate is included), base64 PKCS #7.
pub fn azure_document(signer: &Signer, content: &[u8]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "encoding": "pkcs7",
        "signature": STANDARD.encode(signer.sign(content, false, true)),
    }))
    .unwrap()
}

/// An Azure-like PKI: a root (to trust) and a `metadata.azure.com` leaf.
pub struct AzurePki {
    pub root: Signer,
    pub leaf: Signer,
}

impl Default for AzurePki {
    fn default() -> Self {
        Self::new()
    }
}

impl AzurePki {
    pub fn new() -> Self {
        Self::with_name("eastus.metadata.azure.com")
    }

    pub fn with_name(name: &str) -> Self {
        let (root, cert, key) = Signer::ca("Test Azure Root");
        let leaf = Signer::leaf(&[name], &cert, &key);
        Self { root, leaf }
    }

    /// A document for this join's nonce.
    pub fn document(&self, nonce: &str, vm_id: &str, subscription: &str, created: u64) -> Vec<u8> {
        azure_document(
            &self.leaf,
            &azure_content(nonce, vm_id, subscription, created),
        )
    }
}
