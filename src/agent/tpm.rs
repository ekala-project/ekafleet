//! Proving the node holds its TPM, with tpm2-tools.
//!
//! A join token bound to a TPM endorsement key (EK) is redeemed by
//! credential activation: the agent creates the EK (from the TCG default
//! RSA template, so the same key every time) and an attestation key (AK)
//! under it, sends both public areas to the server, and gets back a
//! credential sealed to the EK for the AK's name. Only that TPM can
//! activate it (`TPM2_ActivateCredential` under the EK's endorsement
//! policy), recovering the secret the server checks.
//!
//! The tools run as subprocesses (no TSS library is linked), on files in
//! a fresh directory only the agent can read, removed afterwards. The
//! recovered secret is kept in [`Zeroizing`] memory.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use zeroize::Zeroizing;

/// RSA key generation in a hardware TPM can take tens of seconds.
const TOOL_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, thiserror::Error)]
pub enum TpmToolError {
    #[error("{tool} is not installed: install tpm2-tools to join with a TPM-bound token")]
    Missing { tool: &'static str },
    #[error("{tool} failed ({status}): {stderr}")]
    Failed {
        tool: &'static str,
        status: String,
        stderr: String,
    },
    #[error("{tool} timed out after {}s", TOOL_TIMEOUT.as_secs())]
    Timeout { tool: &'static str },
    #[error("TPM work directory: {0}")]
    Io(#[from] std::io::Error),
}

/// The TPM, as tpm2-tools reach it.
pub struct Tpm {
    tcti: Option<String>,
}

/// An EK and AK created for one join, with their saved contexts.
pub struct TpmKeys {
    dir: WorkDir,
    /// The EK's `TPM2B_PUBLIC`.
    pub ek_public: Vec<u8>,
    /// The AK's `TPM2B_PUBLIC`.
    pub ak_public: Vec<u8>,
}

/// A directory only this process can read, removed on drop.
struct WorkDir(PathBuf);

impl WorkDir {
    fn create() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let name = &crate::attestation::join_token::generate_token()[..16];
        let path = std::env::temp_dir().join(format!("ekafleet-tpm-{name}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!(dir = %self.0.display(), error = %e, "Cannot remove the TPM work directory");
        }
    }
}

impl Tpm {
    pub fn new(tcti: Option<&str>) -> Self {
        Self {
            tcti: tcti.map(str::to_string),
        }
    }

    async fn run(&self, tool: &'static str, args: &[&Path]) -> Result<(), TpmToolError> {
        let mut command = tokio::process::Command::new(tool);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(tcti) = &self.tcti {
            command.env("TPM2TOOLS_TCTI", tcti);
        }
        let child = command.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => TpmToolError::Missing { tool },
            _ => TpmToolError::Io(e),
        })?;
        let output = tokio::time::timeout(TOOL_TIMEOUT, child.wait_with_output())
            .await
            .map_err(|_| TpmToolError::Timeout { tool })??;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(TpmToolError::Failed {
                tool,
                status: output.status.to_string(),
                stderr: stderr.trim().chars().take(500).collect(),
            });
        }
        Ok(())
    }

    /// Create the EK and an AK under it.
    pub async fn create_keys(&self) -> Result<TpmKeys, TpmToolError> {
        let dir = WorkDir::create()?;
        let (ek_ctx, ek_pub) = (dir.file("ek.ctx"), dir.file("ek.pub"));
        let (ak_ctx, ak_pub, ak_name) =
            (dir.file("ak.ctx"), dir.file("ak.pub"), dir.file("ak.name"));
        let p = Path::new;
        self.run(
            "tpm2_createek",
            &[p("-c"), &ek_ctx, p("-G"), p("rsa"), p("-u"), &ek_pub],
        )
        .await?;
        self.run(
            "tpm2_createak",
            &[
                p("-C"),
                &ek_ctx,
                p("-c"),
                &ak_ctx,
                p("-G"),
                p("rsa"),
                p("-g"),
                p("sha256"),
                p("-s"),
                p("rsassa"),
                p("-u"),
                &ak_pub,
                p("-n"),
                &ak_name,
            ],
        )
        .await?;
        let ek_public = tokio::fs::read(&ek_pub).await?;
        let ak_public = tokio::fs::read(&ak_pub).await?;
        tracing::info!("Created the TPM endorsement and attestation keys for the join");
        Ok(TpmKeys {
            dir,
            ek_public,
            ak_public,
        })
    }

    /// Activate `credential` (a tpm2-tools credential file) with `keys`,
    /// recovering the secret sealed in it.
    pub async fn activate(
        &self,
        keys: &TpmKeys,
        credential: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, TpmToolError> {
        let dir = &keys.dir;
        let (blob, session, secret) = (
            dir.file("credential.blob"),
            dir.file("session.ctx"),
            dir.file("secret"),
        );
        tokio::fs::write(&blob, credential).await?;
        let p = Path::new;
        self.run(
            "tpm2_startauthsession",
            &[p("--policy-session"), p("-S"), &session],
        )
        .await?;
        // The EK's policy: PolicySecret with the endorsement hierarchy.
        let activated = async {
            self.run("tpm2_policysecret", &[p("-S"), &session, p("-c"), p("e")])
                .await?;
            let auth = format!("session:{}", session.display());
            self.run(
                "tpm2_activatecredential",
                &[
                    p("-c"),
                    &dir.file("ak.ctx"),
                    p("-C"),
                    &dir.file("ek.ctx"),
                    p("-i"),
                    &blob,
                    p("-o"),
                    &secret,
                    p("-P"),
                    p(&auth),
                ],
            )
            .await
        }
        .await;
        if let Err(e) = self.run("tpm2_flushcontext", &[&session]).await {
            tracing::warn!(error = %e, "Cannot flush the TPM policy session");
        }
        activated?;
        let recovered = Zeroizing::new(tokio::fs::read(&secret).await?);
        // Overwrite the file before the directory is removed.
        tokio::fs::write(&secret, vec![0u8; recovered.len()]).await?;
        tracing::info!("Activated the join credential with the TPM");
        Ok(recovered)
    }
}
