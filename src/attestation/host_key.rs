//! SSH host-key binding for join tokens.
//!
//! An operator can bind a join token to a node's `ssh-ed25519` host key
//! (`ekafleet token create --type agent --node web-1 --host-key ...`). The
//! agent then proves it holds that key: it signs [`transcript`] (its node
//! name and the CSR it presents) with the host's private key, and the server
//! verifies that signature before it spends the token. A token copied off
//! the operator's machine is then useless on any other host, and the
//! signature binds the token to this CSR, so it cannot certify another key.
//!
//! Only unencrypted OpenSSH `ssh-ed25519` keys are read, which is what
//! `sshd` generates for `/etc/ssh/ssh_host_ed25519_key`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use zeroize::Zeroizing;

/// Where `sshd` keeps the host's ed25519 key.
pub const DEFAULT_HOST_KEY: &str = "/etc/ssh/ssh_host_ed25519_key";

const KEY_TYPE: &str = "ssh-ed25519";
const PRIVATE_MAGIC: &[u8] = b"openssh-key-v1\0";
/// Domain-separates attestation signatures from anything else the host key signs.
const CONTEXT: &[u8] = b"ekafleet node attestation v1\0";

#[derive(Debug, thiserror::Error)]
pub enum HostKeyError {
    #[error("not an ssh-ed25519 public key")]
    NotEd25519Public,
    #[error("invalid OpenSSH private key: {0}")]
    InvalidPrivate(&'static str),
    #[error("the host key is passphrase-protected")]
    Encrypted,
    #[error("the private key is not ssh-ed25519")]
    NotEd25519Private,
    #[error("read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
}

/// A bound host key, in the canonical form `ssh-ed25519 <base64>` (no comment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPublicKey {
    key: [u8; 32],
}

impl HostPublicKey {
    /// Parse a public key as found in a `.pub` file, `authorized_keys` or
    /// `ssh-keyscan` output: the first `ssh-ed25519 <base64>` pair on the line.
    pub fn parse(line: &str) -> Result<Self, HostKeyError> {
        let mut words = line.split_whitespace();
        words.find(|w| *w == KEY_TYPE);
        let blob = words
            .next()
            .and_then(|b| STANDARD.decode(b).ok())
            .ok_or(HostKeyError::NotEd25519Public)?;
        let mut reader = Reader(&blob);
        match (reader.string(), reader.string(), reader.0.is_empty()) {
            (Some(kind), Some(key), true) if kind == KEY_TYPE.as_bytes() => Ok(Self {
                key: key.try_into().map_err(|_| HostKeyError::NotEd25519Public)?,
            }),
            _ => Err(HostKeyError::NotEd25519Public),
        }
    }

    /// The `ssh-ed25519 <base64>` form.
    pub fn to_openssh(&self) -> String {
        let mut blob = Vec::with_capacity(51);
        put_string(&mut blob, KEY_TYPE.as_bytes());
        put_string(&mut blob, &self.key);
        format!("{KEY_TYPE} {}", STANDARD.encode(blob))
    }

    /// The OpenSSH fingerprint, `SHA256:<unpadded base64>`, as
    /// `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        let mut blob = Vec::with_capacity(51);
        put_string(&mut blob, KEY_TYPE.as_bytes());
        put_string(&mut blob, &self.key);
        let digest = ring::digest::digest(&ring::digest::SHA256, &blob);
        format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
        )
    }

    /// Whether `signature` is this key's signature of [`transcript`].
    pub fn verify(&self, node_name: &str, csr_der: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ED25519, self.key)
            .verify(&transcript(node_name, csr_der), signature)
            .is_ok()
    }
}

/// A host's private key, to sign attestations with.
pub struct HostKey {
    pair: Ed25519KeyPair,
}

impl HostKey {
    /// Read an unencrypted OpenSSH ed25519 private key.
    pub fn load(path: &std::path::Path) -> Result<Self, HostKeyError> {
        let pem =
            Zeroizing::new(
                std::fs::read_to_string(path).map_err(|source| HostKeyError::Read {
                    path: path.display().to_string(),
                    source,
                })?,
            );
        Self::from_openssh(&pem)
    }

    /// Parse an unencrypted OpenSSH ed25519 private key.
    pub fn from_openssh(pem: &str) -> Result<Self, HostKeyError> {
        let body: Zeroizing<String> = Zeroizing::new(
            pem.trim()
                .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----")
                .and_then(|s| s.strip_suffix("-----END OPENSSH PRIVATE KEY-----"))
                .ok_or(HostKeyError::InvalidPrivate("not an OpenSSH private key"))?
                .split_whitespace()
                .collect(),
        );
        let der = Zeroizing::new(
            STANDARD
                .decode(body.as_bytes())
                .map_err(|_| HostKeyError::InvalidPrivate("bad base64"))?,
        );
        let bad = HostKeyError::InvalidPrivate;
        let mut r = Reader(der.strip_prefix(PRIVATE_MAGIC).ok_or(bad("bad magic"))?);
        let cipher = r.string().ok_or(bad("truncated"))?;
        let kdf = r.string().ok_or(bad("truncated"))?;
        r.string().ok_or(bad("truncated"))?;
        if cipher != b"none" || kdf != b"none" {
            return Err(HostKeyError::Encrypted);
        }
        if r.u32() != Some(1) {
            return Err(bad("expected exactly one key"));
        }
        r.string().ok_or(bad("truncated"))?;
        let mut private = Reader(r.string().ok_or(bad("truncated"))?);
        let (check1, check2) = (private.u32(), private.u32());
        if check1.is_none() || check1 != check2 {
            return Err(bad("check bytes differ"));
        }
        if private.string() != Some(KEY_TYPE.as_bytes()) {
            return Err(HostKeyError::NotEd25519Private);
        }
        let public = private.string().ok_or(bad("truncated"))?;
        // seed || public key
        let secret = private.string().ok_or(bad("truncated"))?;
        if public.len() != 32 || secret.len() != 64 || &secret[32..] != public {
            return Err(bad("malformed ed25519 key"));
        }
        let pair = Ed25519KeyPair::from_seed_and_public_key(&secret[..32], public)
            .map_err(|_| bad("the key pair does not match"))?;
        Ok(Self { pair })
    }

    pub fn public_key(&self) -> HostPublicKey {
        HostPublicKey {
            key: self
                .pair
                .public_key()
                .as_ref()
                .try_into()
                .expect("ed25519 public keys are 32 bytes"),
        }
    }

    /// Sign [`transcript`] for an attestation as `node_name` with `csr_der`.
    pub fn sign(&self, node_name: &str, csr_der: &[u8]) -> Vec<u8> {
        self.pair
            .sign(&transcript(node_name, csr_der))
            .as_ref()
            .to_vec()
    }
}

/// What the host key signs: a context string, then the node name and the
/// CSR, each length-prefixed.
pub fn transcript(node_name: &str, csr_der: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(CONTEXT.len() + 8 + node_name.len() + csr_der.len());
    out.extend_from_slice(CONTEXT);
    put_string(&mut out, node_name.as_bytes());
    put_string(&mut out, csr_der);
    out
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The SSH wire format: big-endian u32 and length-prefixed strings.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.u32()? as usize;
        if len > self.0.len() {
            return None;
        }
        let (s, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test-only keys (tests/fixtures/README.md).
    const PRIVATE: &str = include_str!("../../tests/fixtures/ssh_host_ed25519_key");
    const PUBLIC: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEFn1l0iErmD5P3EludOIETKfHLabKV6AM07Pf7QJnXv";
    const OTHER_PUBLIC: &str = include_str!("../../tests/fixtures/other_host_ed25519_key.pub");

    #[test]
    fn public_keys_parse_from_pub_files_and_keyscan_lines() {
        let canonical = HostPublicKey::parse(PUBLIC).unwrap();
        assert_eq!(canonical.to_openssh(), PUBLIC);
        for line in [
            format!("{PUBLIC} fixture@test"),
            format!("web-1 {PUBLIC}"),
            format!("  {PUBLIC}\n"),
        ] {
            assert_eq!(HostPublicKey::parse(&line).unwrap(), canonical, "{line}");
        }
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-ed25519 !!!",
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ",
            // An ed25519 blob under the wrong label is still refused.
            &PUBLIC.replace("ssh-ed25519", "ssh-rsa"),
        ] {
            assert!(HostPublicKey::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn fingerprints_match_ssh_keygen() {
        // ssh-keygen -lf key.pub
        assert_eq!(
            HostPublicKey::parse(PUBLIC).unwrap().fingerprint(),
            "SHA256:5rP0PlQlbF2rtFbVRWbAHaFAGrilSW0bt9dVDFPbYGY"
        );
    }

    #[test]
    fn signatures_bind_the_node_name_and_csr() {
        let key = HostKey::from_openssh(PRIVATE).unwrap();
        let public = key.public_key();
        assert_eq!(public.to_openssh(), PUBLIC);
        let signature = key.sign("web-1", b"csr");
        assert!(public.verify("web-1", b"csr", &signature));
        assert!(!public.verify("web-2", b"csr", &signature));
        assert!(!public.verify("web-1", b"other csr", &signature));
        // Length prefixes keep the two fields from sliding into each other.
        assert!(!public.verify("web-1c", b"sr", &signature));
        let other = HostPublicKey::parse(OTHER_PUBLIC).unwrap();
        assert!(!other.verify("web-1", b"csr", &signature));
        assert!(!public.verify("web-1", b"csr", b"short"));
    }

    #[test]
    fn unusable_private_keys_are_refused() {
        assert!(matches!(
            HostKey::from_openssh("not a key"),
            Err(HostKeyError::InvalidPrivate(_))
        ));
        // Flip a byte of the key body.
        let mut lines: Vec<String> = PRIVATE.lines().map(str::to_string).collect();
        lines[4] = lines[4].replacen('s', "t", 1);
        assert!(HostKey::from_openssh(&lines.join("\n")).is_err());
        // Truncated.
        let truncated: String = PRIVATE.lines().take(3).collect::<Vec<_>>().join("\n")
            + "\n-----END OPENSSH PRIVATE KEY-----";
        assert!(HostKey::from_openssh(&truncated).is_err());
    }

    #[test]
    fn encrypted_keys_are_refused() {
        // `aes256-ctr` / `bcrypt` header, as `ssh-keygen -N secret` writes.
        let mut der = PRIVATE_MAGIC.to_vec();
        put_string(&mut der, b"aes256-ctr");
        put_string(&mut der, b"bcrypt");
        put_string(&mut der, b"");
        let pem = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        assert!(matches!(
            HostKey::from_openssh(&pem),
            Err(HostKeyError::Encrypted)
        ));
    }
}
