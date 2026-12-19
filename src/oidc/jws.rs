//! JSON Web Signatures as ID tokens use them: the compact serialization,
//! JWKs, and the asymmetric algorithms accepted. `none` and the HMAC
//! algorithms are never accepted, a key verifies only the algorithm its
//! type fits (and the one it names, if it names one), and key material
//! comes only from the identity provider's JWKS, never from the token.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::OidcError;

/// Upper bound on an ID token we are willing to parse.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;

/// Keys tried for a token that names none.
const MAX_CANDIDATES: usize = 16;

/// The signature algorithms accepted (all asymmetric).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl Algorithm {
    pub const ALL: [Algorithm; 9] = [
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::Es256,
        Self::Es384,
        Self::EdDsa,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    /// The algorithm named `name`; `none`, `HS*` and anything unknown are
    /// refused.
    pub fn parse(name: &str) -> Result<Self, OidcError> {
        Self::ALL
            .into_iter()
            .find(|a| a.name() == name)
            .ok_or_else(|| OidcError::Algorithm(name.chars().take(32).collect()))
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

/// A parsed (not yet verified) compact JWS.
#[derive(Debug)]
pub struct Jws {
    pub alg: Algorithm,
    pub kid: Option<String>,
    signing_input: String,
    /// The payload, unverified until [`Jws::verify`] succeeds.
    pub payload: Vec<u8>,
    signature: Vec<u8>,
}

fn decode(segment: &str, what: &str) -> Result<Vec<u8>, OidcError> {
    B64.decode(segment)
        .map_err(|e| OidcError::Malformed(format!("{what}: {e}")))
}

/// Parse a compact JWS (`header.payload.signature`).
pub fn parse(token: &str) -> Result<Jws, OidcError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(OidcError::Malformed(format!(
            "longer than {MAX_TOKEN_LEN} bytes"
        )));
    }
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::Malformed(
            "not a compact JWS of three parts".into(),
        ));
    };
    let parsed: Header = serde_json::from_slice(&decode(header, "header")?)
        .map_err(|e| OidcError::Malformed(format!("header: {e}")))?;
    // Extensions we do not understand must be refused (RFC 7515 4.1.11).
    if parsed.crit.is_some() {
        return Err(OidcError::Malformed(
            "critical header extensions are not supported".into(),
        ));
    }
    let alg = Algorithm::parse(&parsed.alg)?;
    let signature = decode(signature, "signature")?;
    if signature.is_empty() {
        return Err(OidcError::BadSignature);
    }
    Ok(Jws {
        alg,
        kid: parsed.kid,
        signing_input: format!("{header}.{payload}"),
        payload: decode(payload, "payload")?,
        signature,
    })
}

/// A public key from the identity provider's JWKS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

/// A JWK Set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

/// A base64url key parameter; tolerates the padding some providers add.
fn param(value: &Option<String>, name: &str) -> Result<Vec<u8>, OidcError> {
    let value = value
        .as_deref()
        .ok_or_else(|| OidcError::Provider(format!("JWK without '{name}'")))?;
    B64.decode(value.trim_end_matches('='))
        .map_err(|e| OidcError::Provider(format!("JWK '{name}': {e}")))
}

fn without_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

impl Jwk {
    /// Whether this key may verify `alg`: its type (and curve) fits, the
    /// algorithm it names (if any) is `alg`, and its use (if given) is
    /// signing.
    pub fn fits(&self, alg: Algorithm) -> bool {
        if self.use_.as_deref().is_some_and(|u| u != "sig") {
            return false;
        }
        if self.alg.as_deref().is_some_and(|a| a != alg.name()) {
            return false;
        }
        let crv = self.crv.as_deref();
        match alg {
            Algorithm::Rs256
            | Algorithm::Rs384
            | Algorithm::Rs512
            | Algorithm::Ps256
            | Algorithm::Ps384
            | Algorithm::Ps512 => self.kty == "RSA",
            Algorithm::Es256 => self.kty == "EC" && crv == Some("P-256"),
            Algorithm::Es384 => self.kty == "EC" && crv == Some("P-384"),
            Algorithm::EdDsa => self.kty == "OKP" && crv == Some("Ed25519"),
        }
    }

    /// Verify `signature` over `message` with this key and `alg`.
    pub fn verify(&self, alg: Algorithm, message: &[u8], sig: &[u8]) -> Result<(), OidcError> {
        if !self.fits(alg) {
            return Err(OidcError::Algorithm(format!(
                "{alg} with a {} key",
                self.kty.chars().take(16).collect::<String>()
            )));
        }
        let rsa = |params: &'static signature::RsaParameters| -> Result<(), OidcError> {
            let n = param(&self.n, "n")?;
            let e = param(&self.e, "e")?;
            signature::RsaPublicKeyComponents {
                n: without_leading_zeros(&n),
                e: without_leading_zeros(&e),
            }
            .verify(params, message, sig)
            .map_err(|_| OidcError::BadSignature)
        };
        let ec = |alg: &'static signature::EcdsaVerificationAlgorithm,
                  len: usize|
         -> Result<(), OidcError> {
            let x = param(&self.x, "x")?;
            let y = param(&self.y, "y")?;
            if x.len() != len || y.len() != len {
                return Err(OidcError::Provider("JWK EC point of the wrong size".into()));
            }
            let mut point = Vec::with_capacity(1 + 2 * len);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(alg, point)
                .verify(message, sig)
                .map_err(|_| OidcError::BadSignature)
        };
        match alg {
            Algorithm::Rs256 => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
            Algorithm::Rs384 => rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
            Algorithm::Rs512 => rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
            Algorithm::Ps256 => rsa(&signature::RSA_PSS_2048_8192_SHA256),
            Algorithm::Ps384 => rsa(&signature::RSA_PSS_2048_8192_SHA384),
            Algorithm::Ps512 => rsa(&signature::RSA_PSS_2048_8192_SHA512),
            Algorithm::Es256 => ec(&signature::ECDSA_P256_SHA256_FIXED, 32),
            Algorithm::Es384 => ec(&signature::ECDSA_P384_SHA384_FIXED, 48),
            Algorithm::EdDsa => {
                let x = param(&self.x, "x")?;
                if x.len() != signature::ED25519_PUBLIC_KEY_LEN {
                    return Err(OidcError::Provider(
                        "JWK Ed25519 key of the wrong size".into(),
                    ));
                }
                UnparsedPublicKey::new(&signature::ED25519, x)
                    .verify(message, sig)
                    .map_err(|_| OidcError::BadSignature)
            }
        }
    }
}

impl Jwks {
    /// Whether a key with `kid` is in the set.
    pub fn has_kid(&self, kid: &str) -> bool {
        self.keys.iter().any(|k| k.kid.as_deref() == Some(kid))
    }
}

impl Jws {
    /// Verify the signature with the key of `jwks` the token names (by
    /// `kid`), or, when it names none, with any key fitting its algorithm.
    pub fn verify(&self, jwks: &Jwks) -> Result<(), OidcError> {
        let message = self.signing_input.as_bytes();
        match &self.kid {
            Some(kid) => {
                let named: Vec<&Jwk> = jwks
                    .keys
                    .iter()
                    .filter(|k| k.kid.as_deref() == Some(kid.as_str()))
                    .collect();
                if named.is_empty() {
                    return Err(OidcError::UnknownKey(kid.chars().take(64).collect()));
                }
                let fitting: Vec<&Jwk> = named.into_iter().filter(|k| k.fits(self.alg)).collect();
                if fitting.is_empty() {
                    // The key exists but is not one for this algorithm:
                    // algorithm confusion, never a reason to refetch.
                    return Err(OidcError::Algorithm(format!(
                        "{} for key '{}'",
                        self.alg,
                        kid.chars().take(64).collect::<String>()
                    )));
                }
                if fitting
                    .iter()
                    .any(|k| k.verify(self.alg, message, &self.signature).is_ok())
                {
                    return Ok(());
                }
                Err(OidcError::BadSignature)
            }
            None => {
                let fitting: Vec<&Jwk> = jwks
                    .keys
                    .iter()
                    .filter(|k| k.fits(self.alg))
                    .take(MAX_CANDIDATES)
                    .collect();
                if fitting.is_empty() {
                    return Err(OidcError::UnknownKey(format!("(any {} key)", self.alg)));
                }
                if fitting
                    .iter()
                    .any(|k| k.verify(self.alg, message, &self.signature).is_ok())
                {
                    return Ok(());
                }
                Err(OidcError::BadSignature)
            }
        }
    }
}

/// Signing ID tokens in tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::KeyPair;

    /// A 2048-bit RSA key made once per test process (PKCS#8 DER), so no
    /// private key is checked in.
    pub fn rsa_pkcs8() -> &'static [u8] {
        use aws_lc_rs::encoding::AsDer;
        static KEY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        KEY.get_or_init(|| {
            let key = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
            key.as_der().unwrap().as_ref().to_vec()
        })
    }

    pub enum Key {
        Rsa(signature::RsaKeyPair),
        P256(signature::EcdsaKeyPair),
        P384(signature::EcdsaKeyPair),
        Ed25519(signature::Ed25519KeyPair),
    }

    /// A signing key and its kid.
    pub struct Signer {
        pub key: Key,
        pub kid: String,
    }

    impl Signer {
        pub fn rsa(kid: &str) -> Self {
            let key = signature::RsaKeyPair::from_pkcs8(rsa_pkcs8()).unwrap();
            Self {
                key: Key::Rsa(key),
                kid: kid.into(),
            }
        }

        pub fn p256(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
            let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let key = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
            Self {
                key: Key::P256(key),
                kid: kid.into(),
            }
        }

        pub fn p384(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let alg = &signature::ECDSA_P384_SHA384_FIXED_SIGNING;
            let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let key = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
            Self {
                key: Key::P384(key),
                kid: kid.into(),
            }
        }

        pub fn ed25519(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            let key = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
            Self {
                key: Key::Ed25519(key),
                kid: kid.into(),
            }
        }

        /// The algorithm this key signs with by default.
        pub fn alg(&self) -> Algorithm {
            match self.key {
                Key::Rsa(_) => Algorithm::Rs256,
                Key::P256(_) => Algorithm::Es256,
                Key::P384(_) => Algorithm::Es384,
                Key::Ed25519(_) => Algorithm::EdDsa,
            }
        }

        pub fn jwk(&self) -> Jwk {
            let kid = Some(self.kid.clone());
            match &self.key {
                Key::Rsa(key) => {
                    let public: signature::RsaPublicKeyComponents<Vec<u8>> = key.public().into();
                    Jwk {
                        kty: "RSA".into(),
                        kid,
                        use_: Some("sig".into()),
                        n: Some(B64.encode(&public.n)),
                        e: Some(B64.encode(&public.e)),
                        ..Default::default()
                    }
                }
                Key::P256(key) | Key::P384(key) => {
                    let point = key.public_key().as_ref();
                    let len = (point.len() - 1) / 2;
                    Jwk {
                        kty: "EC".into(),
                        kid,
                        crv: Some(if len == 32 { "P-256" } else { "P-384" }.into()),
                        x: Some(B64.encode(&point[1..1 + len])),
                        y: Some(B64.encode(&point[1 + len..])),
                        ..Default::default()
                    }
                }
                Key::Ed25519(key) => Jwk {
                    kty: "OKP".into(),
                    kid,
                    crv: Some("Ed25519".into()),
                    x: Some(B64.encode(key.public_key().as_ref())),
                    ..Default::default()
                },
            }
        }

        /// Sign `claims` with this key's algorithm and kid.
        pub fn sign(&self, claims: &serde_json::Value) -> String {
            self.sign_with(
                &serde_json::json!({"alg": self.alg().name(), "kid": self.kid, "typ": "JWT"}),
                claims,
            )
        }

        /// Sign `claims` under an arbitrary header (`alg` picks RSA
        /// padding for RSA keys).
        pub fn sign_with(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
            let input = format!(
                "{}.{}",
                B64.encode(header.to_string()),
                B64.encode(claims.to_string())
            );
            let rng = SystemRandom::new();
            let sig = match &self.key {
                Key::Rsa(key) => {
                    let padding: &dyn signature::RsaEncoding = match header["alg"].as_str() {
                        Some("PS256") => &signature::RSA_PSS_SHA256,
                        Some("RS384") => &signature::RSA_PKCS1_SHA384,
                        _ => &signature::RSA_PKCS1_SHA256,
                    };
                    let mut sig = vec![0; key.public().modulus_len()];
                    key.sign(padding, &rng, input.as_bytes(), &mut sig).unwrap();
                    sig
                }
                Key::P256(key) | Key::P384(key) => {
                    key.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec()
                }
                Key::Ed25519(key) => key.sign(input.as_bytes()).as_ref().to_vec(),
            };
            format!("{input}.{}", B64.encode(sig))
        }
    }

    /// Re-encode `token` with `header` but keep its payload and signature.
    pub fn with_header(token: &str, header: &serde_json::Value) -> String {
        let mut parts = token.splitn(2, '.');
        let _ = parts.next();
        format!(
            "{}.{}",
            B64.encode(header.to_string()),
            parts.next().unwrap()
        )
    }

    /// A raw HMAC-SHA256 JWS keyed with `secret`.
    pub fn hs256(secret: &[u8], header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
        let tag = ring::hmac::sign(&key, input.as_bytes());
        format!("{input}.{}", B64.encode(tag.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use serde_json::json;

    fn jwks(signers: &[&Signer]) -> Jwks {
        Jwks {
            keys: signers.iter().map(|s| s.jwk()).collect(),
        }
    }

    #[test]
    fn every_accepted_algorithm_verifies_and_tampering_does_not() {
        let rsa = Signer::rsa("rsa");
        let signers = [
            Signer::rsa("rsa"),
            Signer::p256("p256"),
            Signer::p384("p384"),
            Signer::ed25519("ed"),
        ];
        let set = jwks(&signers.iter().collect::<Vec<_>>());
        for signer in &signers {
            let token = signer.sign(&json!({"sub": "alice"}));
            let jws = parse(&token).unwrap();
            assert_eq!(jws.alg, signer.alg());
            jws.verify(&set).unwrap();
            assert_eq!(jws.payload, br#"{"sub":"alice"}"#);

            // A changed payload no longer verifies.
            let mut parts: Vec<&str> = token.split('.').collect();
            let forged = B64.encode(br#"{"sub":"mallory"}"#);
            parts[1] = &forged;
            assert!(matches!(
                parse(&parts.join(".")).unwrap().verify(&set),
                Err(OidcError::BadSignature)
            ));
        }
        // RSA-PSS and RS384 with the same RSA key.
        for alg in ["PS256", "RS384"] {
            let token = rsa.sign_with(&json!({"alg": alg, "kid": "rsa"}), &json!({}));
            parse(&token).unwrap().verify(&set).unwrap();
        }
    }

    #[test]
    fn none_and_hmac_are_refused() {
        let claims = json!({"sub": "alice"});
        let unsigned = format!(
            "{}.{}.",
            B64.encode(json!({"alg": "none"}).to_string()),
            B64.encode(claims.to_string())
        );
        assert!(matches!(parse(&unsigned), Err(OidcError::Algorithm(_))));
        for alg in ["HS256", "HS384", "HS512", "none", "None", "", "RS1"] {
            let token = hs256(b"secret", &json!({"alg": alg}), &claims);
            assert!(
                matches!(parse(&token), Err(OidcError::Algorithm(_))),
                "{alg}"
            );
        }
    }

    #[test]
    fn algorithm_confusion_is_refused() {
        let rsa = Signer::rsa("k1");
        let set = jwks(&[&rsa]);
        // The classic: HMAC keyed with the RSA public key.
        let n = rsa.jwk().n.unwrap();
        let token = hs256(
            n.as_bytes(),
            &json!({"alg": "HS256", "kid": "k1"}),
            &json!({}),
        );
        assert!(parse(&token).is_err());

        // An EC signature claiming the RSA key.
        let ec = Signer::p256("k1");
        let token = ec.sign(&json!({}));
        assert!(matches!(
            parse(&token).unwrap().verify(&set),
            Err(OidcError::Algorithm(_))
        ));

        // A key that names its algorithm verifies only that one.
        let mut pinned = rsa.jwk();
        pinned.alg = Some("RS256".into());
        let pinned = Jwks { keys: vec![pinned] };
        let pss = rsa.sign_with(&json!({"alg": "PS256", "kid": "k1"}), &json!({}));
        assert!(matches!(
            parse(&pss).unwrap().verify(&pinned),
            Err(OidcError::Algorithm(_))
        ));
        parse(&rsa.sign(&json!({})))
            .unwrap()
            .verify(&pinned)
            .unwrap();

        // An encryption key never verifies.
        let mut enc = rsa.jwk();
        enc.use_ = Some("enc".into());
        assert!(
            parse(&rsa.sign(&json!({})))
                .unwrap()
                .verify(&Jwks { keys: vec![enc] })
                .is_err()
        );
    }

    #[test]
    fn keys_are_found_by_kid_or_by_algorithm() {
        let a = Signer::p256("a");
        let b = Signer::p256("b");
        let set = jwks(&[&a, &b]);
        // Unknown kid: refetching the JWKS may help.
        let other = Signer::p256("c");
        assert!(matches!(
            parse(&other.sign(&json!({}))).unwrap().verify(&set),
            Err(OidcError::UnknownKey(_))
        ));
        // Signed by `b` but naming `a`.
        let lying = b.sign_with(&json!({"alg": "ES256", "kid": "a"}), &json!({}));
        assert!(matches!(
            parse(&lying).unwrap().verify(&set),
            Err(OidcError::BadSignature)
        ));
        // No kid: any fitting key.
        let anonymous = b.sign_with(&json!({"alg": "ES256"}), &json!({}));
        parse(&anonymous).unwrap().verify(&set).unwrap();
        assert!(
            parse(&anonymous)
                .unwrap()
                .verify(&jwks(&[&Signer::rsa("r")]))
                .is_err()
        );
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let signer = Signer::p256("a");
        let token = signer.sign(&json!({}));
        for bad in [
            String::new(),
            "a.b".into(),
            format!("{token}.extra"),
            token.replace('.', "!"),
            with_header(&token, &json!({"alg": "ES256", "crit": ["exp"]})),
            "x".repeat(MAX_TOKEN_LEN + 1),
            format!("{}.", token.rsplit_once('.').unwrap().0),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
