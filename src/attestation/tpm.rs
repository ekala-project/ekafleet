//! TPM 2.0 endorsement-key binding for join tokens.
//!
//! A join token can be pinned to a TPM's endorsement key (EK) with
//! `ekafleet token create --tpm-ek`. The pin is [`ek_fingerprint`]: the
//! SHA-256 of the EK's DER `SubjectPublicKeyInfo`, written `sha256:<hex>`.
//!
//! The node proves it holds that TPM by credential activation: it sends
//! its EK and a fresh attestation key (AK) public area, the server checks
//! the EK against the pin and runs `TPM2_MakeCredential` in software
//! ([`make_credential`]) for a random secret, bound to the AK's name and
//! encrypted to the EK. Only the TPM holding the EK's private key can
//! recover it (`TPM2_ActivateCredential`, run on the node with tpm2-tools),
//! and only for an AK loaded in that same TPM.
//!
//! RSA endorsement keys are supported end to end; ECC EKs can be pinned
//! (their fingerprint is computed) but not yet activated against.

use zeroize::Zeroizing;

use super::der;

/// Why a TPM structure was refused.
#[derive(Debug, thiserror::Error)]
pub enum TpmError {
    #[error("truncated TPM structure")]
    Truncated,
    #[error("invalid TPM public area: {0}")]
    Invalid(&'static str),
    #[error("unsupported TPM key: {0}")]
    Unsupported(&'static str),
    #[error("invalid EK pin: {0}")]
    Pin(String),
    #[error("credential creation failed: {0}")]
    Crypto(&'static str),
}

const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_ALG_SHA384: u16 = 0x000c;
const TPM_ALG_SHA512: u16 = 0x000d;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECDAA: u16 = 0x001a;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_ECC_NIST_P384: u16 = 0x0004;

/// `TPMA_OBJECT` bits.
pub mod attr {
    pub const FIXED_TPM: u32 = 1 << 1;
    pub const FIXED_PARENT: u32 = 1 << 4;
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    pub const USER_WITH_AUTH: u32 = 1 << 6;
    pub const ADMIN_WITH_POLICY: u32 = 1 << 7;
    pub const RESTRICTED: u32 = 1 << 16;
    pub const DECRYPT: u32 = 1 << 17;
    pub const SIGN: u32 = 1 << 18;
}

/// Magic and version tpm2-tools writes before a credential
/// (`tpm2_makecredential -o`, read by `tpm2_activatecredential -i`).
const CREDENTIAL_FILE_MAGIC: u32 = 0xBADC_C0DE;
const CREDENTIAL_FILE_VERSION: u32 = 1;

/// The OAEP label (with its terminating NUL) for credential seeds.
const IDENTITY_LABEL: &[u8] = b"IDENTITY\0";

/// A hash algorithm a TPM key names itself with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn from_id(id: u16) -> Result<Self, TpmError> {
        match id {
            TPM_ALG_SHA256 => Ok(Self::Sha256),
            TPM_ALG_SHA384 => Ok(Self::Sha384),
            TPM_ALG_SHA512 => Ok(Self::Sha512),
            TPM_ALG_SHA1 => Err(TpmError::Unsupported("SHA-1 name algorithm")),
            _ => Err(TpmError::Unsupported("name algorithm")),
        }
    }

    fn id(self) -> u16 {
        match self {
            Self::Sha256 => TPM_ALG_SHA256,
            Self::Sha384 => TPM_ALG_SHA384,
            Self::Sha512 => TPM_ALG_SHA512,
        }
    }

    fn digest(self) -> &'static ring::digest::Algorithm {
        match self {
            Self::Sha256 => &ring::digest::SHA256,
            Self::Sha384 => &ring::digest::SHA384,
            Self::Sha512 => &ring::digest::SHA512,
        }
    }

    fn hmac(self) -> ring::hmac::Algorithm {
        match self {
            Self::Sha256 => ring::hmac::HMAC_SHA256,
            Self::Sha384 => ring::hmac::HMAC_SHA384,
            Self::Sha512 => ring::hmac::HMAC_SHA512,
        }
    }

    fn oaep(self) -> &'static aws_lc_rs::rsa::OaepAlgorithm {
        match self {
            Self::Sha256 => &aws_lc_rs::rsa::OAEP_SHA256_MGF1SHA256,
            Self::Sha384 => &aws_lc_rs::rsa::OAEP_SHA384_MGF1SHA384,
            Self::Sha512 => &aws_lc_rs::rsa::OAEP_SHA512_MGF1SHA512,
        }
    }

    fn len(self) -> usize {
        self.digest().output_len()
    }
}

/// The key material of a TPM public area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TpmKey {
    Rsa { modulus: Vec<u8>, exponent: u32 },
    Ecc { curve: u16, x: Vec<u8>, y: Vec<u8> },
}

/// A parsed `TPMT_PUBLIC`.
#[derive(Debug, Clone)]
pub struct TpmPublic {
    pub name_alg: HashAlg,
    pub attributes: u32,
    /// `(algorithm, key bits, mode)` of the symmetric definition, if any.
    pub symmetric: Option<(u16, u16, u16)>,
    pub key: TpmKey,
    /// The marshaled `TPMT_PUBLIC` it was read from.
    raw: Vec<u8>,
}

/// Reads big-endian TPM marshaling.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TpmError> {
        if self.0.len() < n {
            return Err(TpmError::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u16(&mut self) -> Result<u16, TpmError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }

    fn u32(&mut self) -> Result<u32, TpmError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn sized(&mut self) -> Result<&'a [u8], TpmError> {
        let len = self.u16()? as usize;
        self.take(len)
    }
}

impl TpmPublic {
    /// Parse a `TPM2B_PUBLIC` (what `tpm2_createek -u` and
    /// `tpm2_createak -u` write).
    pub fn from_tpm2b(data: &[u8]) -> Result<Self, TpmError> {
        let mut cursor = Cursor(data);
        let inner = cursor.sized()?;
        if !cursor.0.is_empty() {
            return Err(TpmError::Invalid("trailing bytes after TPM2B_PUBLIC"));
        }
        Self::from_tpmt(inner)
    }

    /// Parse a marshaled `TPMT_PUBLIC`.
    pub fn from_tpmt(data: &[u8]) -> Result<Self, TpmError> {
        let mut c = Cursor(data);
        let kind = c.u16()?;
        let name_alg = HashAlg::from_id(c.u16()?)?;
        let attributes = c.u32()?;
        c.sized()?; // authPolicy
        let symmetric = match c.u16()? {
            TPM_ALG_NULL => None,
            alg => Some((alg, c.u16()?, c.u16()?)),
        };
        let key = match kind {
            TPM_ALG_RSA => {
                match c.u16()? {
                    TPM_ALG_NULL => {}
                    _ => {
                        c.u16()?; // scheme hash
                    }
                }
                let bits = c.u16()?;
                let exponent = match c.u32()? {
                    0 => 65537,
                    e => e,
                };
                let modulus = c.sized()?.to_vec();
                if modulus.len() * 8 != bits as usize {
                    return Err(TpmError::Invalid("RSA modulus does not match its key size"));
                }
                if bits < 2048 {
                    return Err(TpmError::Unsupported("RSA keys below 2048 bits"));
                }
                TpmKey::Rsa { modulus, exponent }
            }
            TPM_ALG_ECC => {
                match c.u16()? {
                    TPM_ALG_NULL => {}
                    TPM_ALG_ECDAA => return Err(TpmError::Unsupported("ECDAA scheme")),
                    _ => {
                        c.u16()?;
                    }
                }
                let curve = c.u16()?;
                match c.u16()? {
                    TPM_ALG_NULL => {}
                    _ => {
                        c.u16()?; // KDF hash
                    }
                }
                let x = c.sized()?.to_vec();
                let y = c.sized()?.to_vec();
                TpmKey::Ecc { curve, x, y }
            }
            _ => return Err(TpmError::Unsupported("key type")),
        };
        if !c.0.is_empty() {
            return Err(TpmError::Invalid("trailing bytes after TPMT_PUBLIC"));
        }
        Ok(Self {
            name_alg,
            attributes,
            symmetric,
            key,
            raw: data.to_vec(),
        })
    }

    /// The object's TPM name: its name algorithm, then the digest of its
    /// public area under that algorithm.
    pub fn name(&self) -> Vec<u8> {
        let mut name = self.name_alg.id().to_be_bytes().to_vec();
        name.extend_from_slice(ring::digest::digest(self.name_alg.digest(), &self.raw).as_ref());
        name
    }

    /// The DER `SubjectPublicKeyInfo` of the key.
    pub fn spki(&self) -> Result<Vec<u8>, TpmError> {
        match &self.key {
            TpmKey::Rsa { modulus, exponent } => {
                Ok(der::rsa_spki(modulus, &exponent.to_be_bytes()))
            }
            TpmKey::Ecc { curve, x, y } => {
                let (oid, size) = match *curve {
                    TPM_ECC_NIST_P256 => (der::oid::P256, 32),
                    TPM_ECC_NIST_P384 => (der::oid::P384, 48),
                    _ => return Err(TpmError::Unsupported("ECC curve")),
                };
                if x.len() > size || y.len() > size {
                    return Err(TpmError::Invalid("ECC point larger than its curve"));
                }
                let mut point = vec![0x04];
                point.extend(std::iter::repeat_n(0, size - x.len()));
                point.extend_from_slice(x);
                point.extend(std::iter::repeat_n(0, size - y.len()));
                point.extend_from_slice(y);
                Ok(der::ec_spki(oid, &point))
            }
        }
    }

    /// Check this is an endorsement key credentials can be made for: a
    /// restricted RSA decryption key that never leaves its TPM, with an
    /// AES-CFB symmetric definition.
    pub fn check_endorsement_key(&self) -> Result<(), TpmError> {
        let required = attr::FIXED_TPM
            | attr::FIXED_PARENT
            | attr::SENSITIVE_DATA_ORIGIN
            | attr::RESTRICTED
            | attr::DECRYPT;
        if self.attributes & required != required {
            return Err(TpmError::Invalid(
                "the EK is not a fixed, restricted decryption key",
            ));
        }
        if !matches!(self.key, TpmKey::Rsa { .. }) {
            return Err(TpmError::Unsupported(
                "only RSA endorsement keys can activate credentials",
            ));
        }
        match self.symmetric {
            Some((TPM_ALG_AES, 128 | 256, TPM_ALG_CFB)) => Ok(()),
            _ => Err(TpmError::Unsupported(
                "EK symmetric definition other than AES-CFB",
            )),
        }
    }

    /// Check this is an attestation key: a restricted signing key created
    /// in the TPM that cannot leave it.
    pub fn check_attestation_key(&self) -> Result<(), TpmError> {
        let required = attr::FIXED_TPM
            | attr::FIXED_PARENT
            | attr::SENSITIVE_DATA_ORIGIN
            | attr::RESTRICTED
            | attr::SIGN;
        if self.attributes & required != required || self.attributes & attr::DECRYPT != 0 {
            return Err(TpmError::Invalid(
                "the AK is not a fixed, restricted signing key",
            ));
        }
        Ok(())
    }

    /// `sha256:<hex>` of the key's `SubjectPublicKeyInfo`.
    pub fn fingerprint(&self) -> Result<String, TpmError> {
        Ok(spki_fingerprint(&self.spki()?))
    }
}

/// `sha256:<hex>` of a DER `SubjectPublicKeyInfo`.
pub fn spki_fingerprint(spki: &[u8]) -> String {
    format!(
        "sha256:{}",
        hex(ring::digest::digest(&ring::digest::SHA256, spki).as_ref())
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Check and normalize an EK pin: `sha256:` and 64 hex digits.
pub fn normalize_pin(pin: &str) -> Result<String, TpmError> {
    let pin = pin.trim();
    let hex = pin.strip_prefix("sha256:").unwrap_or(pin);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TpmError::Pin(
            "expected sha256: followed by 64 hex digits".into(),
        ));
    }
    Ok(format!("sha256:{}", hex.to_ascii_lowercase()))
}

/// The EK pin for `input`, which may be a pin already (`sha256:<hex>`, or
/// bare hex), a `TPM2B_PUBLIC` (`tpm2_createek -u`), a PEM public key
/// (`tpm2_readpublic -f pem`), or the EK certificate (PEM or DER).
pub fn ek_fingerprint(input: &[u8]) -> Result<String, TpmError> {
    if let Ok(text) = std::str::from_utf8(input) {
        let text = text.trim();
        if let Ok(pin) = normalize_pin(text) {
            return Ok(pin);
        }
        if text.starts_with("-----BEGIN") {
            let (label, der) = pem_block(text)?;
            return match label.as_str() {
                "PUBLIC KEY" => spki_pin(&der),
                "CERTIFICATE" => cert_pin(&der),
                other => Err(TpmError::Pin(format!("unsupported PEM block '{other}'"))),
            };
        }
    }
    if let Ok(public) = TpmPublic::from_tpm2b(input) {
        return public.fingerprint();
    }
    if let Ok(pin) = cert_pin(input) {
        return Ok(pin);
    }
    Err(TpmError::Pin(
        "not a sha256: pin, TPM2B_PUBLIC, PEM public key, or EK certificate".into(),
    ))
}

/// Re-encode a key canonically before hashing, so a certificate's and a
/// TPM public area's encoding of the same key pin alike.
fn spki_pin(spki: &[u8]) -> Result<String, TpmError> {
    let key = der::PublicKey::from_spki(spki)
        .map_err(|e| TpmError::Pin(format!("unreadable public key: {e}")))?;
    Ok(spki_fingerprint(&key.to_spki()))
}

fn cert_pin(der: &[u8]) -> Result<String, TpmError> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| TpmError::Pin("unreadable EK certificate".into()))?;
    spki_pin(cert.tbs_certificate.subject_pki.raw)
}

fn pem_block(text: &str) -> Result<(String, Vec<u8>), TpmError> {
    use base64::Engine;
    let mut lines = text.lines().map(str::trim);
    let label = lines
        .next()
        .and_then(|l| l.strip_prefix("-----BEGIN "))
        .and_then(|l| l.strip_suffix("-----"))
        .ok_or_else(|| TpmError::Pin("malformed PEM".into()))?
        .to_string();
    let body: String = lines.take_while(|l| !l.starts_with("-----END")).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| TpmError::Pin("malformed PEM".into()))?;
    Ok((label, der))
}

/// SP 800-108 counter-mode KDF with HMAC, as the TPM specifies `KDFa`.
fn kdfa(
    hash: HashAlg,
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let key = ring::hmac::Key::new(hash.hmac(), key);
    let len = bits.div_ceil(8) as usize;
    let mut out = Zeroizing::new(Vec::with_capacity(len + hash.len()));
    let mut counter: u32 = 1;
    while out.len() < len {
        let mut ctx = ring::hmac::Context::with_key(&key);
        ctx.update(&counter.to_be_bytes());
        ctx.update(label.as_bytes());
        ctx.update(&[0]);
        ctx.update(context_u);
        ctx.update(context_v);
        ctx.update(&bits.to_be_bytes());
        out.extend_from_slice(ctx.sign().as_ref());
        counter += 1;
    }
    out.truncate(len);
    out
}

fn aes_cfb(key: &[u8], data: &mut [u8], encrypt: bool) -> Result<(), TpmError> {
    use aws_lc_rs::cipher::{
        AES_128, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
        UnboundCipherKey,
    };
    use aws_lc_rs::iv::FixedLength;
    let algorithm = match key.len() {
        16 => &AES_128,
        32 => &AES_256,
        _ => return Err(TpmError::Crypto("AES key size")),
    };
    let unbound = || UnboundCipherKey::new(algorithm, key).map_err(|_| TpmError::Crypto("AES key"));
    // The TPM uses a zero IV here: every key is derived for one use.
    if encrypt {
        EncryptingKey::cfb128(unbound()?)
            .and_then(|k| {
                k.less_safe_encrypt(data, EncryptionContext::Iv128(FixedLength::from([0u8; 16])))
            })
            .map_err(|_| TpmError::Crypto("AES-CFB"))?;
    } else {
        DecryptingKey::cfb128(unbound()?)
            .and_then(|k| k.decrypt(data, DecryptionContext::Iv128(FixedLength::from([0u8; 16]))))
            .map_err(|_| TpmError::Crypto("AES-CFB"))?;
    }
    Ok(())
}

/// `TPM2_MakeCredential` in software: protect `secret` so that only the
/// TPM holding `ek`'s private key can recover it, and only for the object
/// named `ak_name`. Returns the credential in the file format
/// `tpm2_activatecredential -i` reads.
pub fn make_credential(ek: &TpmPublic, ak_name: &[u8], secret: &[u8]) -> Result<Vec<u8>, TpmError> {
    ek.check_endorsement_key()?;
    let TpmKey::Rsa { .. } = &ek.key else {
        return Err(TpmError::Unsupported("ECC endorsement keys"));
    };
    let Some((_, sym_bits, _)) = ek.symmetric else {
        return Err(TpmError::Unsupported("EK without a symmetric definition"));
    };
    if secret.is_empty() || secret.len() > ek.name_alg.len() {
        return Err(TpmError::Crypto("credential size"));
    }
    let hash = ek.name_alg;

    // The seed, encrypted to the EK.
    let mut seed = Zeroizing::new(vec![0u8; hash.len()]);
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
        .map_err(|_| TpmError::Crypto("RNG"))?;
    let public = aws_lc_rs::rsa::PublicEncryptingKey::from_der(&ek.spki()?)
        .map_err(|_| TpmError::Crypto("EK public key"))?;
    let oaep = aws_lc_rs::rsa::OaepPublicEncryptingKey::new(public)
        .map_err(|_| TpmError::Crypto("EK public key"))?;
    let mut encrypted_seed = vec![0u8; oaep.ciphertext_size()];
    let encrypted_seed = oaep
        .encrypt(
            hash.oaep(),
            &seed,
            &mut encrypted_seed,
            Some(IDENTITY_LABEL),
        )
        .map_err(|_| TpmError::Crypto("RSA-OAEP"))?
        .to_vec();

    // The secret as a TPM2B_DIGEST, encrypted under the storage key.
    let sym_key = kdfa(hash, &seed, "STORAGE", ak_name, &[], u32::from(sym_bits));
    let mut enc_identity = Vec::with_capacity(secret.len() + 2);
    enc_identity.extend_from_slice(&(secret.len() as u16).to_be_bytes());
    enc_identity.extend_from_slice(secret);
    aes_cfb(&sym_key, &mut enc_identity, true)?;

    // An HMAC over it and the AK name, under the integrity key.
    let hmac_key = kdfa(hash, &seed, "INTEGRITY", &[], &[], (hash.len() * 8) as u32);
    let mut ctx = ring::hmac::Context::with_key(&ring::hmac::Key::new(hash.hmac(), &hmac_key));
    ctx.update(&enc_identity);
    ctx.update(ak_name);
    let integrity = ctx.sign();

    // TPM2B_ID_OBJECT: TPM2B_DIGEST(integrity) || encIdentity.
    let mut id_object = Vec::new();
    id_object.extend_from_slice(&(integrity.as_ref().len() as u16).to_be_bytes());
    id_object.extend_from_slice(integrity.as_ref());
    id_object.extend_from_slice(&enc_identity);

    let mut file = Vec::new();
    file.extend_from_slice(&CREDENTIAL_FILE_MAGIC.to_be_bytes());
    file.extend_from_slice(&CREDENTIAL_FILE_VERSION.to_be_bytes());
    file.extend_from_slice(&(id_object.len() as u16).to_be_bytes());
    file.extend_from_slice(&id_object);
    file.extend_from_slice(&(encrypted_seed.len() as u16).to_be_bytes());
    file.extend_from_slice(&encrypted_seed);
    Ok(file)
}

/// TPM public areas and `TPM2_ActivateCredential` in software, for tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A `TPMT_PUBLIC` in the shape of the default RSA EK template.
    pub fn rsa_ek(modulus: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        let attributes = attr::FIXED_TPM
            | attr::FIXED_PARENT
            | attr::SENSITIVE_DATA_ORIGIN
            | attr::ADMIN_WITH_POLICY
            | attr::RESTRICTED
            | attr::DECRYPT;
        out.extend_from_slice(&attributes.to_be_bytes());
        let policy = [0x83u8; 32];
        out.extend_from_slice(&(policy.len() as u16).to_be_bytes());
        out.extend_from_slice(&policy);
        out.extend_from_slice(&TPM_ALG_AES.to_be_bytes());
        out.extend_from_slice(&128u16.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_CFB.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        out.extend_from_slice(&((modulus.len() * 8) as u16).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        out.extend_from_slice(modulus);
        out
    }

    /// A `TPMT_PUBLIC` in the shape of `tpm2_createak -G rsa -s rsassa`.
    pub fn rsa_ak(modulus: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&TPM_ALG_RSA.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        let attributes = attr::FIXED_TPM
            | attr::FIXED_PARENT
            | attr::SENSITIVE_DATA_ORIGIN
            | attr::USER_WITH_AUTH
            | attr::RESTRICTED
            | attr::SIGN;
        out.extend_from_slice(&attributes.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&TPM_ALG_NULL.to_be_bytes());
        out.extend_from_slice(&0x0014u16.to_be_bytes()); // RSASSA
        out.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
        out.extend_from_slice(&((modulus.len() * 8) as u16).to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(modulus.len() as u16).to_be_bytes());
        out.extend_from_slice(modulus);
        out
    }

    /// Wrap a `TPMT_PUBLIC` as a `TPM2B_PUBLIC`.
    pub fn tpm2b(tpmt: &[u8]) -> Vec<u8> {
        let mut out = (tpmt.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(tpmt);
        out
    }

    /// A software EK: its private key and `TPM2B_PUBLIC`.
    pub fn software_ek() -> (aws_lc_rs::rsa::PrivateDecryptingKey, Vec<u8>) {
        use aws_lc_rs::encoding::AsDer;
        let key = aws_lc_rs::rsa::PrivateDecryptingKey::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
            .unwrap();
        let spki = key.public_key().as_der().unwrap().as_ref().to_vec();
        let der::PublicKey::Rsa { modulus, .. } = der::PublicKey::from_spki(&spki).unwrap() else {
            unreachable!()
        };
        (key, tpm2b(&rsa_ek(&modulus)))
    }

    /// A software AK's `TPM2B_PUBLIC` (only its name matters).
    pub fn software_ak() -> Vec<u8> {
        use ring::rand::SecureRandom;
        let mut modulus = vec![0u8; 256];
        ring::rand::SystemRandom::new().fill(&mut modulus).unwrap();
        modulus[0] |= 0x80;
        tpm2b(&rsa_ak(&modulus))
    }

    /// `TPM2_ActivateCredential`: recover the secret from a credential
    /// file with the EK's private key, for the object named `ak_name`.
    pub fn activate_credential(
        ek_private: &aws_lc_rs::rsa::PrivateDecryptingKey,
        ek: &TpmPublic,
        ak_name: &[u8],
        file: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let mut c = Cursor(file);
        if c.u32().map_err(|_| "header")? != CREDENTIAL_FILE_MAGIC
            || c.u32().map_err(|_| "header")? != CREDENTIAL_FILE_VERSION
        {
            return Err("header");
        }
        let id_object = c.sized().map_err(|_| "credential")?;
        let encrypted_seed = c.sized().map_err(|_| "secret")?;
        let hash = ek.name_alg;
        let oaep = aws_lc_rs::rsa::OaepPrivateDecryptingKey::new(ek_private.clone()).unwrap();
        let mut seed = vec![0u8; oaep.min_output_size()];
        let seed = oaep
            .decrypt(hash.oaep(), encrypted_seed, &mut seed, Some(IDENTITY_LABEL))
            .map_err(|_| "seed does not decrypt")?
            .to_vec();
        let mut id = Cursor(id_object);
        let integrity = id.sized().map_err(|_| "credential")?;
        let enc_identity = id.0;
        let hmac_key = kdfa(hash, &seed, "INTEGRITY", &[], &[], (hash.len() * 8) as u32);
        let mut message = enc_identity.to_vec();
        message.extend_from_slice(ak_name);
        ring::hmac::verify(
            &ring::hmac::Key::new(hash.hmac(), &hmac_key),
            &message,
            integrity,
        )
        .map_err(|_| "integrity check failed")?;
        let (_, sym_bits, _) = ek.symmetric.unwrap();
        let sym_key = kdfa(hash, &seed, "STORAGE", ak_name, &[], u32::from(sym_bits));
        let mut plain = enc_identity.to_vec();
        aes_cfb(&sym_key, &mut plain, false).map_err(|_| "decrypt")?;
        let mut digest = Cursor(&plain);
        Ok(digest.sized().map_err(|_| "secret")?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn credentials_activate_only_with_the_ek_and_ak_they_were_made_for() {
        let (ek_private, ek_tpm2b) = software_ek();
        let ek = TpmPublic::from_tpm2b(&ek_tpm2b).unwrap();
        let ak = TpmPublic::from_tpm2b(&software_ak()).unwrap();
        ak.check_attestation_key().unwrap();
        let secret = [0x5au8; 32];

        let credential = make_credential(&ek, &ak.name(), &secret).unwrap();
        assert_eq!(
            activate_credential(&ek_private, &ek, &ak.name(), &credential).unwrap(),
            secret
        );

        // Another AK in the same TPM: the integrity check fails.
        let other_ak = TpmPublic::from_tpm2b(&software_ak()).unwrap();
        assert_eq!(
            activate_credential(&ek_private, &ek, &other_ak.name(), &credential),
            Err("integrity check failed")
        );

        // Another TPM's EK cannot recover the seed.
        let (other_private, _) = software_ek();
        assert_eq!(
            activate_credential(&other_private, &ek, &ak.name(), &credential),
            Err("seed does not decrypt")
        );

        // Each credential uses a fresh seed.
        assert_ne!(
            credential,
            make_credential(&ek, &ak.name(), &secret).unwrap()
        );
    }

    #[test]
    fn names_hash_the_public_area_under_its_name_algorithm() {
        let ak_tpm2b = software_ak();
        let ak = TpmPublic::from_tpm2b(&ak_tpm2b).unwrap();
        let name = ak.name();
        assert_eq!(&name[..2], &[0x00, 0x0b]);
        assert_eq!(
            &name[2..],
            ring::digest::digest(&ring::digest::SHA256, &ak_tpm2b[2..]).as_ref()
        );
    }

    #[test]
    fn only_restricted_fixed_keys_pass_as_ek_and_ak() {
        let (_, ek_tpm2b) = software_ek();
        let ek = TpmPublic::from_tpm2b(&ek_tpm2b).unwrap();
        ek.check_endorsement_key().unwrap();
        assert!(ek.check_attestation_key().is_err());
        let ak = TpmPublic::from_tpm2b(&software_ak()).unwrap();
        assert!(ak.check_endorsement_key().is_err());
        assert!(make_credential(&ak, &ek.name(), &[1; 32]).is_err());

        // A key that may leave its TPM is no AK.
        let mut tpmt = ak_tpm2b_without_fixed_tpm();
        tpmt.drain(..2);
        let exportable = TpmPublic::from_tpmt(&tpmt).unwrap();
        assert!(exportable.check_attestation_key().is_err());
    }

    fn ak_tpm2b_without_fixed_tpm() -> Vec<u8> {
        let mut ak = software_ak();
        // attributes follow the size, type and name algorithm
        let at = 2 + 2 + 2;
        let attributes = u32::from_be_bytes(ak[at..at + 4].try_into().unwrap()) & !attr::FIXED_TPM;
        ak[at..at + 4].copy_from_slice(&attributes.to_be_bytes());
        ak
    }

    #[test]
    fn malformed_public_areas_are_refused() {
        let ak = software_ak();
        assert!(TpmPublic::from_tpm2b(&ak[..ak.len() - 1]).is_err());
        let mut long = ak.clone();
        long.push(0);
        assert!(TpmPublic::from_tpm2b(&long).is_err());
        assert!(TpmPublic::from_tpm2b(&[]).is_err());
    }

    #[test]
    fn pins_agree_across_input_formats() {
        use aws_lc_rs::encoding::AsDer;
        let (ek_private, ek_tpm2b) = software_ek();
        let pin = ek_fingerprint(&ek_tpm2b).unwrap();
        assert!(pin.starts_with("sha256:") && pin.len() == 7 + 64);
        assert_eq!(
            TpmPublic::from_tpm2b(&ek_tpm2b)
                .unwrap()
                .fingerprint()
                .unwrap(),
            pin
        );

        // The same key as a PEM public key.
        let spki = ek_private.public_key().as_der().unwrap().as_ref().to_vec();
        let pem = crate::attestation::testing::pem("PUBLIC KEY", &spki);
        assert_eq!(ek_fingerprint(pem.as_bytes()).unwrap(), pin);

        // The pin itself, in either case, with or without the prefix.
        assert_eq!(ek_fingerprint(pin.as_bytes()).unwrap(), pin);
        assert_eq!(
            ek_fingerprint(pin.trim_start_matches("sha256:").to_uppercase().as_bytes()).unwrap(),
            pin
        );

        assert!(ek_fingerprint(b"sha256:abcd").is_err());
        assert!(ek_fingerprint(b"not a key").is_err());
    }

    #[test]
    fn kdfa_matches_the_counter_mode_construction() {
        // One block: HMAC(key, 1 || label || 0 || u || v || bits).
        let out = kdfa(HashAlg::Sha256, b"key", "STORAGE", b"u", b"v", 128);
        let mut msg = 1u32.to_be_bytes().to_vec();
        msg.extend_from_slice(b"STORAGE\0uv");
        msg.extend_from_slice(&128u32.to_be_bytes());
        let expected =
            ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"key"), &msg);
        assert_eq!(&out[..], &expected.as_ref()[..16]);
        // Longer outputs continue with counter 2.
        assert_eq!(kdfa(HashAlg::Sha256, b"key", "X", &[], &[], 512).len(), 64);
    }
}
