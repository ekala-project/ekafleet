//! Client-side connection context: a kubeconfig-style config file plus
//! layered resolution of the effective server address, auth token, TLS CA,
//! and namespace used for every RPC the CLI makes.
//!
//! Resolution precedence (lowest to highest):
//!   1. built-in defaults
//!   2. the current context in the config file
//!      (`$EKAFLEET_CONFIG`, else `$XDG_CONFIG_HOME/ekafleet/config.json`,
//!      else `$HOME/.config/ekafleet/config.json`)
//!   3. environment variables (`EKAFLEET_SERVER`, `EKAFLEET_TOKEN`,
//!      `EKAFLEET_NAMESPACE`, `EKAFLEET_CA_CERT`)
//!   4. explicit CLI flags (`--server`, `--token`, `--namespace`, `--ca-cert`)
//!
//! The active context can be selected with `--context` or `EKAFLEET_CONTEXT`,
//! otherwise the file's `currentContext` is used.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

/// Default server address used when nothing else specifies one.
pub const DEFAULT_SERVER: &str = "127.0.0.1:7400";

/// Default namespace when none is configured.
pub const DEFAULT_NAMESPACE: &str = "default";

/// A single named connection context, as stored in the config file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    /// Server address (`host:port`) for the gRPC control plane.
    #[serde(default)]
    pub server: Option<String>,
    /// Bearer token for authentication.
    #[serde(default)]
    pub token: Option<String>,
    /// Path to a PEM CA certificate. When set, the CLI connects over TLS.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
    /// Namespace to scope operations to.
    #[serde(default)]
    pub namespace: Option<String>,
}

/// The on-disk config file: a set of named contexts and the current one.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClientConfig {
    /// Name of the context used when `--context`/`EKAFLEET_CONTEXT` is unset.
    #[serde(default)]
    pub current_context: Option<String>,
    /// Named contexts keyed by name.
    #[serde(default)]
    pub contexts: BTreeMap<String, Context>,
}

impl ClientConfig {
    /// Load the config file from the resolved path, if it exists. A missing
    /// file yields an empty config; a malformed file is an error.
    pub fn load() -> anyhow::Result<Self> {
        let Some(path) = config_path() else {
            return Ok(Self::default());
        };
        match std::fs::read_to_string(&path) {
            Ok(data) => serde_json::from_str(&data).map_err(|e| {
                anyhow::anyhow!("failed to parse client config {}: {e}", path.display())
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(anyhow::anyhow!(
                "failed to read client config {}: {e}",
                path.display()
            )),
        }
    }

    /// Write the config file atomically, readable by its owner only: a
    /// context may hold a bearer token.
    pub async fn save(&self) -> anyhow::Result<PathBuf> {
        let path = config_path()
            .ok_or_else(|| anyhow::anyhow!("no config path: set EKAFLEET_CONFIG or HOME"))?;
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| anyhow::anyhow!("failed to create {}: {e}", dir.display()))?;
        }
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        ekafleet::fsutil::write_atomic(&path, json.as_bytes(), 0o600)
            .await
            .map_err(|e| {
                anyhow::anyhow!("failed to write client config {}: {e}", path.display())
            })?;
        Ok(path)
    }

    /// Create the context `name`, or update the fields `update` sets.
    /// Returns whether it was created.
    pub fn set_context(&mut self, name: &str, update: Context) -> anyhow::Result<bool> {
        if name.trim().is_empty() {
            anyhow::bail!("a context needs a name");
        }
        let created = !self.contexts.contains_key(name);
        let ctx = self.contexts.entry(name.to_string()).or_default();
        if update.server.is_some() {
            ctx.server = update.server;
        }
        if update.token.is_some() {
            ctx.token = update.token;
        }
        if update.ca_cert.is_some() {
            ctx.ca_cert = update.ca_cert;
        }
        if update.namespace.is_some() {
            ctx.namespace = update.namespace;
        }
        Ok(created)
    }

    /// Make `name` the current context.
    pub fn use_context(&mut self, name: &str) -> anyhow::Result<()> {
        if !self.contexts.contains_key(name) {
            anyhow::bail!("no context named {name:?} (see `ekafleet context list`)");
        }
        self.current_context = Some(name.to_string());
        Ok(())
    }

    /// Remove the context `name`; if it was current, none is.
    pub fn delete_context(&mut self, name: &str) -> anyhow::Result<()> {
        if self.contexts.remove(name).is_none() {
            anyhow::bail!("no context named {name:?}");
        }
        if self.current_context.as_deref() == Some(name) {
            self.current_context = None;
        }
        Ok(())
    }

    /// Save a token from `ekafleet login` to the context `selected`, else
    /// the current one, else a new `default` context, which becomes
    /// current. A context lacking a server or CA gets the ones the login
    /// used, so later commands reach the same fleet. A namespace-bound token
    /// sets the context's namespace, as it is refused anywhere else.
    /// Returns the context's name.
    pub fn store_login(
        &mut self,
        selected: Option<&str>,
        token: String,
        namespace: Option<String>,
        server: &str,
        ca_cert: Option<PathBuf>,
    ) -> anyhow::Result<String> {
        let name = selected
            .map(str::to_string)
            .or_else(|| self.current_context.clone())
            .unwrap_or_else(|| "default".to_string());
        if name.trim().is_empty() {
            anyhow::bail!("a context needs a name");
        }
        let ctx = self.contexts.entry(name.clone()).or_default();
        ctx.token = Some(token);
        if ctx.server.is_none() {
            ctx.server = Some(server.to_string());
        }
        if ctx.ca_cert.is_none() {
            ctx.ca_cert = ca_cert;
        }
        if namespace.is_some() {
            ctx.namespace = namespace;
        }
        if self.current_context.is_none() {
            self.current_context = Some(name.clone());
        }
        Ok(name)
    }

    /// Resolve the context to use given an optional explicit selection.
    /// Returns `None` when the config is empty and no context is selected.
    fn select<'a>(&'a self, selected: Option<&str>) -> Option<&'a Context> {
        let name = selected.or(self.current_context.as_deref())?;
        self.contexts.get(name)
    }
}

/// Explicit overrides supplied on the command line. Each `Some` wins over the
/// config file and environment.
#[derive(Debug, Clone, Default)]
pub struct Overrides {
    pub context: Option<String>,
    pub server: Option<String>,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub namespace: Option<String>,
}

/// The fully-resolved context used to open a connection and scope requests.
#[derive(Debug, Clone)]
pub struct ClientContext {
    pub server: String,
    pub token: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub namespace: String,
}

impl ClientContext {
    /// Resolve the effective context by layering defaults, the config file's
    /// selected context, environment variables, and CLI overrides.
    pub fn resolve(config: &ClientConfig, overrides: &Overrides) -> Self {
        let selected = overrides
            .context
            .clone()
            .or_else(|| env_nonempty("EKAFLEET_CONTEXT"));
        let ctx = config
            .select(selected.as_deref())
            .cloned()
            .unwrap_or_default();

        let server = overrides
            .server
            .clone()
            .or_else(|| env_nonempty("EKAFLEET_SERVER"))
            .or(ctx.server)
            .unwrap_or_else(|| DEFAULT_SERVER.to_string());

        let token = overrides
            .token
            .clone()
            .or_else(|| env_nonempty("EKAFLEET_TOKEN"))
            .or(ctx.token);

        let ca_cert = overrides
            .ca_cert
            .clone()
            .or_else(|| env_nonempty("EKAFLEET_CA_CERT").map(PathBuf::from))
            .or(ctx.ca_cert);

        let namespace = overrides
            .namespace
            .clone()
            .or_else(|| env_nonempty("EKAFLEET_NAMESPACE"))
            .or(ctx.namespace)
            .unwrap_or_else(|| DEFAULT_NAMESPACE.to_string());

        Self {
            server,
            token,
            ca_cert,
            namespace,
        }
    }
}

/// The context `--context` or `EKAFLEET_CONTEXT` selects, if any.
pub fn selected_context(overrides: &Overrides) -> Option<String> {
    overrides
        .context
        .clone()
        .or_else(|| env_nonempty("EKAFLEET_CONTEXT"))
}

/// What overrides a context's token: `--token`, else `EKAFLEET_TOKEN`.
pub fn token_override(overrides: &Overrides) -> Option<&'static str> {
    if overrides.token.is_some() {
        Some("--token")
    } else if env_nonempty("EKAFLEET_TOKEN").is_some() {
        Some("EKAFLEET_TOKEN")
    } else {
        None
    }
}

/// Read an environment variable, treating unset or empty as absent.
fn env_nonempty(var: &str) -> Option<String> {
    std::env::var(var).ok().filter(|v| !v.is_empty())
}

/// Resolve the config file path from `EKAFLEET_CONFIG`, then
/// `$XDG_CONFIG_HOME/ekafleet/config.json`, then
/// `$HOME/.config/ekafleet/config.json`. Returns `None` if no home can be
/// determined (and no explicit path is set).
pub fn config_path() -> Option<PathBuf> {
    if let Some(explicit) = env_nonempty("EKAFLEET_CONFIG") {
        return Some(PathBuf::from(explicit));
    }
    if let Some(xdg) = env_nonempty("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg).join("ekafleet").join("config.json"));
    }
    let home = env_nonempty("HOME")?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("ekafleet")
            .join("config.json"),
    )
}

/// Process-global resolved client context, initialized once from `main`.
static CONTEXT: OnceLock<ClientContext> = OnceLock::new();

/// Install the resolved context for the process. Idempotent: only the first
/// call wins.
pub fn init_context(ctx: ClientContext) {
    let _ = CONTEXT.set(ctx);
}

/// The process-global client context. Falls back to defaults if never
/// initialized (e.g. in tests).
pub fn context() -> &'static ClientContext {
    CONTEXT.get_or_init(|| ClientContext {
        server: DEFAULT_SERVER.to_string(),
        token: None,
        ca_cert: None,
        namespace: DEFAULT_NAMESPACE.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with(current: &str, ctx: Context) -> ClientConfig {
        let mut contexts = BTreeMap::new();
        contexts.insert(current.to_string(), ctx);
        ClientConfig {
            current_context: Some(current.to_string()),
            contexts,
        }
    }

    #[test]
    fn resolve_uses_defaults_when_empty() {
        let ctx = ClientContext::resolve(&ClientConfig::default(), &Overrides::default());
        assert_eq!(ctx.server, DEFAULT_SERVER);
        assert_eq!(ctx.namespace, DEFAULT_NAMESPACE);
        assert!(ctx.token.is_none());
        assert!(ctx.ca_cert.is_none());
    }

    #[test]
    fn resolve_reads_current_context_from_file() {
        let config = cfg_with(
            "prod",
            Context {
                server: Some("10.0.0.1:7400".into()),
                token: Some("filetoken".into()),
                ca_cert: Some(PathBuf::from("/etc/ca.pem")),
                namespace: Some("team-a".into()),
            },
        );
        let ctx = ClientContext::resolve(&config, &Overrides::default());
        assert_eq!(ctx.server, "10.0.0.1:7400");
        assert_eq!(ctx.token.as_deref(), Some("filetoken"));
        assert_eq!(ctx.ca_cert, Some(PathBuf::from("/etc/ca.pem")));
        assert_eq!(ctx.namespace, "team-a");
    }

    #[test]
    fn cli_overrides_win_over_file() {
        let config = cfg_with(
            "prod",
            Context {
                server: Some("10.0.0.1:7400".into()),
                token: Some("filetoken".into()),
                namespace: Some("team-a".into()),
                ..Default::default()
            },
        );
        let overrides = Overrides {
            server: Some("localhost:9999".into()),
            namespace: Some("override-ns".into()),
            ..Default::default()
        };
        let ctx = ClientContext::resolve(&config, &overrides);
        assert_eq!(ctx.server, "localhost:9999");
        assert_eq!(ctx.namespace, "override-ns");
        // Token falls through to the file value since it was not overridden.
        assert_eq!(ctx.token.as_deref(), Some("filetoken"));
    }

    #[test]
    fn explicit_context_selects_named_entry() {
        let mut contexts = BTreeMap::new();
        contexts.insert(
            "prod".to_string(),
            Context {
                server: Some("prod:7400".into()),
                ..Default::default()
            },
        );
        contexts.insert(
            "staging".to_string(),
            Context {
                server: Some("staging:7400".into()),
                ..Default::default()
            },
        );
        let config = ClientConfig {
            current_context: Some("prod".into()),
            contexts,
        };
        let overrides = Overrides {
            context: Some("staging".into()),
            ..Default::default()
        };
        let ctx = ClientContext::resolve(&config, &overrides);
        assert_eq!(ctx.server, "staging:7400");
    }

    #[test]
    fn set_creates_then_updates_only_the_given_fields() {
        let mut config = ClientConfig::default();
        let created = config
            .set_context(
                "prod",
                Context {
                    server: Some("a:7400".into()),
                    token: Some("t".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(created);
        let created = config
            .set_context(
                "prod",
                Context {
                    namespace: Some("team-a".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!created);
        let prod = &config.contexts["prod"];
        assert_eq!(prod.server.as_deref(), Some("a:7400"));
        assert_eq!(prod.token.as_deref(), Some("t"));
        assert_eq!(prod.namespace.as_deref(), Some("team-a"));
        assert!(config.set_context(" ", Context::default()).is_err());
        // Setting a context does not select it.
        assert_eq!(config.current_context, None);
    }

    #[test]
    fn use_and_delete_need_an_existing_context() {
        let mut config = cfg_with("prod", Context::default());
        config.set_context("staging", Context::default()).unwrap();
        assert!(config.use_context("nope").is_err());
        config.use_context("staging").unwrap();
        assert_eq!(config.current_context.as_deref(), Some("staging"));

        config.delete_context("prod").unwrap();
        assert_eq!(config.current_context.as_deref(), Some("staging"));
        config.delete_context("staging").unwrap();
        assert_eq!(config.current_context, None);
        assert!(config.delete_context("staging").is_err());
    }

    #[test]
    fn config_parses_camel_case_json() {
        let json = r#"{
            "currentContext": "prod",
            "contexts": {
                "prod": {
                    "server": "10.0.0.1:7400",
                    "token": "t",
                    "caCert": "/etc/ca.pem",
                    "namespace": "team-a"
                }
            }
        }"#;
        let config: ClientConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.current_context.as_deref(), Some("prod"));
        let prod = &config.contexts["prod"];
        assert_eq!(prod.server.as_deref(), Some("10.0.0.1:7400"));
        assert_eq!(prod.ca_cert, Some(PathBuf::from("/etc/ca.pem")));
    }

    #[test]
    fn a_login_saves_its_token_to_the_selected_or_current_context() {
        // Nothing configured: a new current `default` context, with the
        // server and CA the login used.
        let mut config = ClientConfig::default();
        let name = config
            .store_login(
                None,
                "t1".into(),
                None,
                "10.0.0.1:7400",
                Some("/etc/ca.pem".into()),
            )
            .unwrap();
        assert_eq!(name, "default");
        assert_eq!(config.current_context.as_deref(), Some("default"));
        let ctx = &config.contexts["default"];
        assert_eq!(ctx.token.as_deref(), Some("t1"));
        assert_eq!(ctx.server.as_deref(), Some("10.0.0.1:7400"));
        assert_eq!(ctx.ca_cert, Some(PathBuf::from("/etc/ca.pem")));

        // An existing context keeps its server and CA; a namespace-bound
        // token sets the namespace.
        let mut config = cfg_with(
            "prod",
            Context {
                server: Some("prod:7400".into()),
                token: Some("old".into()),
                ca_cert: Some(PathBuf::from("/etc/prod-ca.pem")),
                namespace: None,
            },
        );
        let name = config
            .store_login(
                None,
                "t2".into(),
                Some("team-a".into()),
                "other:7400",
                Some("/tmp/ca.pem".into()),
            )
            .unwrap();
        assert_eq!(name, "prod");
        let prod = &config.contexts["prod"];
        assert_eq!(prod.token.as_deref(), Some("t2"));
        assert_eq!(prod.server.as_deref(), Some("prod:7400"));
        assert_eq!(prod.ca_cert, Some(PathBuf::from("/etc/prod-ca.pem")));
        assert_eq!(prod.namespace.as_deref(), Some("team-a"));

        // An explicitly selected context, created if need be, does not
        // become current.
        config
            .store_login(Some("staging"), "t3".into(), None, "stg:7400", None)
            .unwrap();
        assert_eq!(config.current_context.as_deref(), Some("prod"));
        assert_eq!(config.contexts["staging"].token.as_deref(), Some("t3"));
    }
}
