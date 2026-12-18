mod client_config;
mod commands;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// `ekafleet server`'s single sign-on settings.
#[derive(clap::Args)]
#[command(next_help_heading = "Single sign-on (OIDC)")]
struct OidcArgs {
    /// OpenID Connect issuer URL, exactly as its ID tokens name it. Enables
    /// `ekafleet login`.
    #[arg(long, env = "EKAFLEET_OIDC_ISSUER", requires = "oidc_client_id")]
    oidc_issuer: Option<String>,

    /// OAuth client ID `ekafleet login` signs in as: a public client
    /// allowed the device flow and/or the authorization code flow with PKCE
    /// and a `http://127.0.0.1` redirect
    #[arg(long, env = "EKAFLEET_OIDC_CLIENT_ID", requires = "oidc_issuer")]
    oidc_client_id: Option<String>,

    /// An audience ID tokens may be for (repeatable, or comma-separated in
    /// the environment) [default: the client ID]
    #[arg(
        long,
        env = "EKAFLEET_OIDC_AUDIENCES",
        value_delimiter = ',',
        requires = "oidc_issuer"
    )]
    oidc_audience: Vec<String>,

    /// A scope `ekafleet login` asks for (repeatable, or comma-separated in
    /// the environment); `openid` is always asked for [default: openid,
    /// profile, email]
    #[arg(
        long,
        env = "EKAFLEET_OIDC_SCOPES",
        value_delimiter = ',',
        requires = "oidc_issuer"
    )]
    oidc_scope: Vec<String>,

    /// Lifetime of the ACL token a login mints (e.g. 30m, 8h, 1d; at most 7d)
    #[arg(long, env = "EKAFLEET_OIDC_TOKEN_TTL", default_value = "8h")]
    oidc_token_ttl: String,

    /// Map a claim to a role, `CLAIM=VALUE:ROLE[@NAMESPACE]` (repeatable,
    /// or `;`-separated in the environment). The first that matches decides;
    /// a login none matches is refused. ROLE is admin, operator or viewer.
    #[arg(
        long,
        env = "EKAFLEET_OIDC_ROLE_MAPPINGS",
        value_delimiter = ';',
        requires = "oidc_issuer"
    )]
    oidc_role_mapping: Vec<ekafleet::oidc::RoleMapping>,

    /// PEM file of CA certificates to trust for the identity provider,
    /// besides the system roots
    #[arg(long, env = "EKAFLEET_OIDC_CA_CERT", requires = "oidc_issuer")]
    oidc_ca_cert: Option<PathBuf>,
}

impl OidcArgs {
    /// The settings, if an issuer is configured.
    fn settings(self) -> anyhow::Result<Option<ekafleet::oidc::OidcSettings>> {
        let Some(issuer) = self.oidc_issuer else {
            return Ok(None);
        };
        let ca_pem = match &self.oidc_ca_cert {
            Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
                anyhow::anyhow!("cannot read --oidc-ca-cert {}: {e}", path.display())
            })?),
            None => None,
        };
        let settings = ekafleet::oidc::OidcSettings {
            issuer,
            client_id: self.oidc_client_id.unwrap_or_default(),
            audiences: self.oidc_audience,
            scopes: self.oidc_scope,
            token_ttl: commands::parse_duration(&self.oidc_token_ttl)
                .map_err(|e| anyhow::anyhow!("--oidc-token-ttl: {e}"))?,
            role_mappings: self.oidc_role_mapping,
            ca_pem,
        }
        .validated()?;
        Ok(Some(settings))
    }
}

#[derive(Parser)]
#[command(
    name = "ekafleet",
    about = "Unified fleet management for ekaos",
    version = env!("CARGO_PKG_VERSION")
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Output format: "text" (default) or "json" for machine-readable output
    #[arg(long, short, default_value = "text", global = true)]
    output: OutputFormat,

    /// Named context from the client config file to use for connection
    /// settings. Defaults to the file's `currentContext`.
    #[arg(long, global = true)]
    context: Option<String>,

    /// Override the server address (`host:port`) for this invocation. A
    /// comma-separated list is tried in order, and the CLI connects to
    /// whichever server leads.
    #[arg(long, global = true)]
    server: Option<String>,

    /// Override the bearer auth token for this invocation.
    #[arg(long, global = true)]
    token: Option<String>,

    /// Override the namespace to scope operations to.
    #[arg(long, global = true)]
    namespace: Option<String>,

    /// Override the PEM CA certificate path; when set the CLI connects over TLS.
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Command {
    /// Single-process development mode (server + agent, no TLS, no WireGuard)
    Dev {
        /// Data directory for persistent state
        #[arg(long, default_value = "/tmp/ekafleet-dev")]
        data_dir: PathBuf,

        /// HTTP API listen address
        #[arg(long, default_value = "127.0.0.1:7402")]
        http_listen: String,

        /// gRPC listen address
        #[arg(long, default_value = "127.0.0.1:7400")]
        listen: String,

        /// Do not run the in-process agent for this host
        #[arg(long)]
        no_agent: bool,

        /// Name of the in-process agent's node (defaults to the short hostname)
        #[arg(long, env = "EKAFLEET_NODE_NAME")]
        node_name: Option<String>,
    },

    /// Standalone service mesh proxy daemon (process-isolated, unprivileged)
    Proxy {
        /// HTTP listen address for proxied traffic
        #[arg(long, default_value = "0.0.0.0:8080")]
        listen: String,

        /// SPIFFE trust domain for mTLS authorization
        #[arg(long, default_value = "fleet.internal")]
        trust_domain: String,

        /// Data directory (for SVID material)
        #[arg(long, default_value = "/var/lib/ekafleet")]
        data_dir: PathBuf,

        /// Ingress routes file written by the agent
        #[arg(long, default_value = ekafleet::proxy::routes::ROUTES_FILE)]
        routes_file: PathBuf,

        /// HTTPS listen address for routes with `tls` (none: not served
        /// over HTTPS)
        #[arg(long, env = "EKAFLEET_PROXY_TLS_LISTEN")]
        tls_listen: Option<String>,

        /// Route certificates written by the agent
        #[arg(long, default_value = ekafleet::proxy::tls::TLS_DIR)]
        tls_dir: PathBuf,
    },

    /// Standalone CA signing daemon (process-isolated, no network)
    CaSigner {
        /// Data directory for CA key and certificate
        #[arg(long, default_value = "/var/lib/ekafleet-ca")]
        data_dir: PathBuf,

        /// SPIFFE trust domain for fleet identities
        #[arg(long, default_value = "fleet.internal")]
        domain: String,

        /// Unix socket path for signing requests
        #[arg(long, default_value = "/run/ekafleet-ca/ca.sock")]
        socket: PathBuf,
    },

    /// Start in server mode (control plane + agent capabilities)
    Server {
        /// Data directory for persistent state
        #[arg(long, default_value = "/var/lib/ekafleet")]
        data_dir: PathBuf,

        /// This server's Raft node id (a positive integer, unique among
        /// the servers)
        #[arg(long, env = "EKAFLEET_NODE_ID", default_value_t = ekafleet::server::DEFAULT_NODE_ID)]
        node_id: u64,

        /// The gRPC address (`host:port`) other servers and agents reach
        /// this server on [default: its `--peers` entry, else `--listen`
        /// with an unspecified host replaced by the hostname]
        #[arg(long, env = "EKAFLEET_RAFT_ADDR")]
        raft_addr: Option<String>,

        /// The servers of a new HA cluster, this one included, as
        /// `<node-id>=<host:port>,...` (their gRPC addresses). Read on first
        /// boot only; change membership later with `ekafleet raft`
        #[arg(long, env = "EKAFLEET_PEERS")]
        peers: Option<String>,

        /// gRPC listen address
        #[arg(long, default_value = "0.0.0.0:7400")]
        listen: String,

        /// HTTP API listen address
        #[arg(long, default_value = "0.0.0.0:7402")]
        http_listen: String,

        /// Federation listen address, where peer clusters fetch this
        /// cluster's trust bundles and exported services (off by default)
        #[arg(long, env = "EKAFLEET_FEDERATION_LISTEN")]
        federation_listen: Option<std::net::SocketAddr>,

        /// Serve the REST API over HTTPS. With no --http-tls-cert it
        /// presents the server SVID, which verifies against the fleet CA
        /// under the name `ekafleet`. `false` serves plain HTTP, and bearer
        /// tokens then cross the network in the clear
        #[arg(
            long,
            env = "EKAFLEET_HTTP_TLS",
            default_value_t = true,
            action = clap::ArgAction::Set,
            value_parser = clap::builder::BoolishValueParser::new()
        )]
        http_tls: bool,

        /// Certificate chain (PEM) for the REST API, instead of the server
        /// SVID, e.g. from ACME. Reloaded when it changes
        #[arg(long, env = "EKAFLEET_HTTP_TLS_CERT", requires = "http_tls_key")]
        http_tls_cert: Option<PathBuf>,

        /// Private key (PEM) of --http-tls-cert
        #[arg(long, env = "EKAFLEET_HTTP_TLS_KEY", requires = "http_tls_cert")]
        http_tls_key: Option<PathBuf>,

        /// Seconds a node may go without a heartbeat before it is evicted
        /// and its services rescheduled (at least 30). Give every server of
        /// a cluster the same value: whichever leads applies its own
        #[arg(
            long,
            env = "EKAFLEET_NODE_EVICTION_TIMEOUT",
            default_value_t = ekafleet::server::DEFAULT_NODE_EVICTION_TIMEOUT.as_secs(),
            value_parser = clap::value_parser!(u64)
                .range(ekafleet::server::MIN_NODE_EVICTION_TIMEOUT.as_secs()..)
        )]
        node_eviction_timeout: u64,

        /// File holding the shared secret GitHub (`X-Hub-Signature-256`) and
        /// GitLab (`X-Gitlab-Token`) push webhooks prove themselves with to
        /// `POST /v1/flake-watch/check`. Without it only bearer tokens can
        /// ask for a check.
        #[arg(long, env = "EKAFLEET_FLAKE_WEBHOOK_SECRET_FILE")]
        flake_webhook_secret_file: Option<PathBuf>,

        /// Admin bearer token for the API. Prefer --token-file: argv is
        /// readable by every local user.
        #[arg(long, env = "EKAFLEET_TOKEN", required_unless_present = "token_file")]
        token: Option<String>,

        /// File holding the admin bearer token
        #[arg(long, env = "EKAFLEET_TOKEN_FILE", conflicts_with = "token")]
        token_file: Option<PathBuf>,

        /// SPIFFE trust domain for fleet identities
        #[arg(long, default_value = "fleet.internal")]
        domain: String,

        /// Path to CA signer Unix socket (uses external ca-signer daemon instead of embedding CA)
        #[arg(long)]
        ca_socket: Option<PathBuf>,

        /// Also run an agent for this host in-process (needs root). It joins
        /// this server over loopback with a node SVID like any other node.
        #[arg(long, env = "EKAFLEET_EMBEDDED_AGENT")]
        embedded_agent: bool,

        /// Node name of the embedded agent (defaults to the short hostname)
        #[arg(long, env = "EKAFLEET_NODE_NAME", requires = "embedded_agent")]
        node_name: Option<String>,

        /// Data directory of the embedded agent [default: <data-dir>/agent]
        #[arg(long, requires = "embedded_agent")]
        agent_data_dir: Option<PathBuf>,

        /// Mesh address other nodes reach the embedded agent on
        #[arg(long, env = "EKAFLEET_ADVERTISE_ADDR", requires = "embedded_agent")]
        advertise_addr: Option<std::net::IpAddr>,

        /// UDP port of the embedded agent's WireGuard mesh interface
        #[arg(long, env = "EKAFLEET_MESH_PORT", default_value_t = 51820)]
        mesh_port: u16,

        /// Keep the embedded agent out of the WireGuard mesh
        #[arg(long, env = "EKAFLEET_NO_MESH")]
        no_mesh: bool,

        /// Where the agent answers DNS for the fleet domain (forwarding
        /// other names upstream)
        #[arg(long, env = "EKAFLEET_DNS_LISTEN", default_value = "127.0.0.1:53")]
        dns_listen: std::net::SocketAddr,

        /// Upstream resolvers for non-fleet names, comma-separated (default:
        /// the nameservers in /etc/resolv.conf)
        #[arg(long, env = "EKAFLEET_DNS_UPSTREAM")]
        dns_upstream: Option<String>,

        /// Run no DNS listeners
        #[arg(long, env = "EKAFLEET_NO_DNS")]
        no_dns: bool,

        #[command(flatten)]
        oidc: Box<OidcArgs>,
    },

    /// Start in agent mode (data plane)
    Agent {
        /// Server address to join (`ip:port`), or a comma-separated list of
        /// servers; the agent follows whichever leads
        #[arg(long)]
        join: String,

        /// Bearer token; only accepted by `ekafleet dev`. Real servers
        /// require a node SVID obtained with a join token.
        #[arg(long, env = "EKAFLEET_TOKEN", conflicts_with = "token_file")]
        token: Option<String>,

        /// File holding the bearer token (dev only)
        #[arg(long, env = "EKAFLEET_TOKEN_FILE")]
        token_file: Option<PathBuf>,

        /// One-time join token (from `ekafleet token create --type agent
        /// --node <name>`), exchanged for a node SVID on first start.
        /// Prefer --join-token-file: argv is readable by every local user.
        #[arg(long, env = "EKAFLEET_JOIN_TOKEN", conflicts_with = "join_token_file")]
        join_token: Option<String>,

        /// File holding the one-time join token
        #[arg(long, env = "EKAFLEET_JOIN_TOKEN_FILE")]
        join_token_file: Option<PathBuf>,

        /// SSH host key that signs the join, for join tokens bound to it
        /// (`token create --host-key`). Joining without it is fine for
        /// unbound tokens.
        #[arg(
            long,
            env = "EKAFLEET_HOST_KEY_FILE",
            default_value = ekafleet::attestation::host_key::DEFAULT_HOST_KEY
        )]
        host_key_file: PathBuf,

        /// This node's name; must match its `machines.<name>` entry in the
        /// fleet config. Defaults to the short system hostname.
        #[arg(long, env = "EKAFLEET_NODE_NAME")]
        node_name: Option<String>,

        /// Data directory for local state
        #[arg(long, default_value = "/var/lib/ekafleet")]
        data_dir: PathBuf,

        /// Path to CA certificate PEM for TLS verification
        #[arg(long)]
        ca_cert: Option<PathBuf>,

        /// Address other nodes reach this node's WireGuard mesh port on.
        /// Defaults to the local address used to reach the server.
        #[arg(long, env = "EKAFLEET_ADVERTISE_ADDR")]
        advertise_addr: Option<std::net::IpAddr>,

        /// UDP port of the WireGuard mesh interface
        #[arg(long, env = "EKAFLEET_MESH_PORT", default_value_t = 51820)]
        mesh_port: u16,

        /// Do not join the WireGuard mesh (it is also skipped when the agent
        /// is not root or `wg`/`ip` are missing)
        #[arg(long, env = "EKAFLEET_NO_MESH")]
        no_mesh: bool,

        /// Where the agent answers DNS for the fleet domain (forwarding
        /// other names upstream)
        #[arg(long, env = "EKAFLEET_DNS_LISTEN", default_value = "127.0.0.1:53")]
        dns_listen: std::net::SocketAddr,

        /// Upstream resolvers for non-fleet names, comma-separated (default:
        /// the nameservers in /etc/resolv.conf)
        #[arg(long, env = "EKAFLEET_DNS_UPSTREAM")]
        dns_upstream: Option<String>,

        /// Run no DNS listeners
        #[arg(long, env = "EKAFLEET_NO_DNS")]
        no_dns: bool,
    },

    /// Show desired-vs-actual diff
    Plan {
        /// Flake reference evaluated by the server (attribute defaults to `fleet`)
        #[arg(long, visible_alias = "config", default_value = ".")]
        flake: String,
    },

    /// Execute deployment plan
    Apply {
        /// Flake reference evaluated by the server (attribute defaults to
        /// `fleet`). Local paths are made absolute; the server must be able
        /// to read them.
        #[arg(long, visible_alias = "config", default_value = ".")]
        flake: String,

        /// Skip the plan and confirmation prompt
        #[arg(long)]
        auto_approve: bool,

        /// Keep streaming the server's later reconciles (alias: --watch)
        #[arg(long, visible_alias = "watch")]
        follow: bool,

        /// Keep watching the flake: the server re-locks it this often
        /// (default 5m; 30s to 24h) and applies each new revision. Any
        /// other apply or rollback, or `flake-watch stop`, ends the watch.
        #[arg(
            long,
            value_name = "INTERVAL",
            num_args = 0..=1,
            default_missing_value = "5m"
        )]
        watch_flake: Option<String>,
    },

    /// Fleet health overview
    Status {},

    /// Detect state divergence
    Drift {},

    /// Show, stop or trigger the flake watch (`apply --watch-flake`)
    FlakeWatch {
        #[command(subcommand)]
        action: FlakeWatchAction,
    },

    /// List applied configuration revisions
    History {},

    /// Re-apply an earlier configuration revision
    Rollback {
        /// Configuration revision to re-apply (default: the previous one;
        /// see `ekafleet history`)
        #[arg(long)]
        to: Option<u64>,
    },

    /// Resource utilization report
    Capacity {},

    /// Service placement listing
    Services {},

    /// Service introspection (systemd unit, cgroup accounting)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Reschedule services off a machine
    Drain {
        /// Machine to drain
        machine: String,

        /// Deadline in seconds (0 = no deadline)
        #[arg(long, default_value = "0")]
        deadline: u64,
    },

    /// Manual replica scaling
    Scale {
        /// Service name
        service: String,

        /// Desired replica count
        count: u32,
    },

    /// Move stateful instances back to the nodes the scheduler prefers
    /// (shows the moves unless --apply)
    Rebalance {
        /// Request the moves instead of only showing them
        #[arg(long)]
        apply: bool,

        /// Most instances to move in this round
        #[arg(long, default_value_t = 1)]
        max_moves: u32,

        /// Only these services (repeatable)
        #[arg(long = "service")]
        services: Vec<String>,
    },

    /// Generate join token
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },

    /// Stream logs from service replicas
    Logs {
        /// Service name
        service: String,

        /// Stream logs continuously (alias: --watch)
        #[arg(long, short, visible_alias = "watch")]
        follow: bool,

        /// Number of lines to show
        #[arg(long, default_value = "100")]
        tail: u32,

        /// Target a specific node
        #[arg(long)]
        node: Option<String>,
    },

    /// SSH into a fleet machine
    Ssh {
        /// Machine to connect to
        machine: String,
    },

    /// Dispatch a parameterized batch job
    Dispatch {
        /// Service name (must be a parameterized batch job)
        service: String,

        /// Parameters as KEY=VALUE pairs
        #[arg(trailing_var_arg = true)]
        params: Vec<String>,
    },

    /// Validate fleet configuration without connecting to a server
    Validate {
        /// Path to fleet.nix configuration
        #[arg(long, default_value = "fleet.nix")]
        config: PathBuf,
    },

    /// Query fleet events
    Events {
        /// Filter by category (deployment, scaling, health, drain, etc.)
        #[arg(long)]
        category: Option<String>,

        /// Filter by service name
        #[arg(long)]
        service: Option<String>,

        /// Filter by node ID
        #[arg(long)]
        node: Option<String>,

        /// Maximum number of events to show
        #[arg(long, default_value = "50")]
        limit: u32,

        /// Stream new events continuously (alias: --watch)
        #[arg(long, short, visible_alias = "watch")]
        follow: bool,
    },

    /// Query the audit log, newest first (Admin only)
    Audit {
        /// Only entries of this actor (token id or SPIFFE ID)
        #[arg(long)]
        actor: Option<String>,

        /// Only this action (e.g. apply, access, authenticate, token_create)
        #[arg(long)]
        action: Option<String>,

        /// Only this outcome (success, denied, failed)
        #[arg(long)]
        outcome: Option<String>,

        /// Maximum number of entries to show
        #[arg(long, default_value = "100")]
        limit: u32,

        /// Print JSON lines instead of a table
        #[arg(long)]
        json: bool,
    },

    /// Node management
    Node {
        #[command(subcommand)]
        action: NodeAction,
    },

    /// Real-time resource usage
    Top {
        #[command(subcommand)]
        mode: TopMode,
    },

    /// Deployment management
    Deployment {
        #[command(subcommand)]
        action: DeploymentAction,
    },

    /// ACL token management
    Acl {
        #[command(subcommand)]
        action: AclAction,
    },

    /// Sign in at the fleet's identity provider (OIDC) and save the
    /// short-lived ACL token the server mints to the context
    Login {
        /// Sign in in a browser (authorization code flow with PKCE) rather
        /// than with a device code
        #[arg(long)]
        browser: bool,

        /// Print the sign-in URL without starting a browser
        #[arg(long, requires = "browser")]
        no_open: bool,

        /// PEM file of CA certificates to trust for the identity provider,
        /// besides the system roots
        #[arg(long, env = "EKAFLEET_OIDC_CA_CERT")]
        oidc_ca_cert: Option<PathBuf>,
    },

    /// Secrets of services (delivered at /run/secrets/<name>)
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },

    /// Transit encryption with server-held keys
    Transit {
        #[command(subcommand)]
        action: TransitAction,
    },

    /// Carry the keys shared by every server to a new one
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },

    /// Servers of the HA control plane (Raft cluster)
    Raft {
        #[command(subcommand)]
        action: RaftAction,
    },

    /// Persistent volumes of stateful services
    Volume {
        #[command(subcommand)]
        action: VolumeAction,
    },

    /// Execute a command in a service's context
    Exec {
        /// Service name
        service: String,

        /// Command to execute
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,

        /// Target a specific node
        #[arg(long)]
        node: Option<String>,

        /// Execution timeout in seconds
        #[arg(long, default_value = "30")]
        timeout: u32,
    },

    /// Nix store closure analysis
    Closure {
        #[command(subcommand)]
        action: ClosureAction,
    },

    /// NixOS generation management
    Generation {
        #[command(subcommand)]
        action: GenerationAction,
    },

    /// System-wide operations
    System {
        #[command(subcommand)]
        action: SystemAction,
    },

    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },

    /// Print version and build information
    Version,

    /// Inspect the client connection context (config file, contexts).
    Context {
        #[command(subcommand)]
        action: ContextAction,
    },

    /// Take a Raft state snapshot for disaster recovery
    Snapshot {
        /// Path to save the snapshot
        #[arg(long, default_value = "ekafleet-snapshot.bin")]
        output: std::path::PathBuf,
    },

    /// Restore Raft state from a snapshot
    Restore {
        /// Path to the snapshot file
        input: std::path::PathBuf,
    },

    /// Orchestrate a rolling upgrade of the ekafleet binary across the fleet
    Upgrade {
        /// Nix store path of the new ekafleet binary
        store_path: String,
    },

    /// Managed cloud image operations
    Images {
        #[command(subcommand)]
        action: ImagesAction,
    },
}

#[derive(Subcommand)]
enum ContextAction {
    /// Show the effective connection context (after resolving config, env, flags).
    Show,
    /// List the contexts defined in the config file.
    List,
    /// Make a context the current one.
    Use {
        /// The context's name
        name: String,
    },
    /// Create a context, or update one. Takes the global `--server`,
    /// `--ca-cert`, `--namespace` and `--token` as the values to store;
    /// fields not given are kept. Environment variables are not read.
    Set {
        /// The context's name
        name: String,

        /// Read the bearer token from this file instead of `--token`
        /// (argv is readable by every local user)
        #[arg(long, conflicts_with = "token")]
        token_file: Option<PathBuf>,

        /// Also make it the current context
        #[arg(long = "use")]
        make_current: bool,
    },
    /// Remove a context.
    Delete {
        /// The context's name
        name: String,
    },
}

#[derive(Subcommand)]
enum FlakeWatchAction {
    /// Show the watched flake and the leader's last check of it
    Show,
    /// Stop watching, leaving the current revision applied
    Stop,
    /// Check the watched flake now instead of at the next interval
    Check,
}

#[derive(Subcommand)]
enum TokenAction {
    /// Create a token. `--type server` (default) prints a random 256-bit
    /// token for `ekafleet server --token-file`; `--type agent` asks the
    /// server for a one-time join token bound to `--node`.
    Create {
        /// Token type (server or agent)
        #[arg(long, default_value = "server", value_parser = ["server", "agent"])]
        r#type: String,

        /// Node name the join token is bound to (`--type agent`)
        #[arg(long, required_if_eq("type", "agent"))]
        node: Option<String>,

        /// Join token lifetime, e.g. 30m, 1h, 7d (default 1h, max 7d)
        #[arg(long)]
        ttl: Option<String>,

        /// Bind the join token to the node's `ssh-ed25519` host key: a
        /// `.pub` file, or the key itself (`ssh-ed25519 AAAA...`, or an
        /// `ssh-keyscan -t ed25519` line). The node must then sign with it.
        #[arg(long, requires = "node")]
        host_key: Option<String>,
    },
}

#[derive(Subcommand)]
enum NodeAction {
    /// List all nodes
    List {},
    /// Show detailed node information
    Status {
        /// Node ID
        node: String,
    },
    /// Mark a node as unschedulable
    Cordon {
        /// Node ID
        node: String,
    },
    /// Mark a node as schedulable
    Uncordon {
        /// Node ID
        node: String,
    },
    /// Revoke every SVID of a node and refuse it new ones until it
    /// re-joins with a new join token (admin)
    Revoke {
        /// Node ID
        node: String,
        /// Why, recorded with the revocation and in the audit log
        #[arg(long, default_value = "")]
        reason: String,
    },
}

#[derive(Subcommand)]
enum TopMode {
    /// Resource usage per node
    Nodes {},
    /// Resource usage per service
    Services {},
}

#[derive(Subcommand)]
enum DeploymentAction {
    /// List recent deployments
    List {
        /// Filter by service name
        #[arg(long)]
        service: Option<String>,
        /// Maximum number of deployments
        #[arg(long, default_value = "20")]
        limit: u32,
    },
    /// Show deployment history for a service
    Status {
        /// Service name
        service: String,
    },
    /// Promote a canary deployment
    Promote {
        /// Service name
        service: String,
    },
    /// Fail a stuck deployment (triggers rollback)
    Fail {
        /// Service name
        service: String,
    },
}

#[derive(Subcommand)]
enum SecretAction {
    /// Set a secret's value, read from stdin (or --file); never from argv
    Set {
        /// Service the secret belongs to
        service: String,
        /// Secret name, as declared in the service's `secrets`
        name: String,
        /// Read the value from this file instead of stdin
        #[arg(long)]
        file: Option<std::path::PathBuf>,
    },
    /// List secret names and versions (never values)
    List {
        /// Only this service's secrets
        service: Option<String>,
    },
    /// Delete a secret's value, with its earlier versions
    Delete {
        /// Service the secret belongs to
        service: String,
        /// Secret name
        name: String,
    },
    /// List a secret's current and kept earlier versions
    Versions {
        /// Service the secret belongs to
        service: String,
        /// Secret name
        name: String,
    },
    /// List dynamic secrets' database users, and users still to drop
    Leases {
        /// Only this service's leases
        service: Option<String>,
    },
    /// Drop a dynamic secret's database user now and issue a new one
    Revoke {
        /// Service the secret belongs to
        service: String,
        /// Secret name
        name: String,
    },
    /// Make an earlier version current again (stored as a new version)
    Rollback {
        /// Service the secret belongs to
        service: String,
        /// Secret name
        name: String,
        /// Version to restore
        version: u64,
    },
}

#[derive(Subcommand)]
enum TransitAction {
    /// Manage transit keys
    Key {
        #[command(subcommand)]
        action: TransitKeyAction,
    },
    /// Encrypt stdin (or --file); prints `ekafleet:v<N>:...`
    Encrypt {
        /// Transit key name
        key: String,
        /// Read the plaintext from this file instead of stdin
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Client certificate (e.g. a service SVID) for mTLS
        #[arg(long, requires = "key_file")]
        cert: Option<std::path::PathBuf>,
        /// Private key for --cert
        #[arg(long = "key-file", id = "key_file", requires = "cert")]
        key_file: Option<std::path::PathBuf>,
    },
    /// Decrypt a value from stdin (or --file); writes the plaintext to stdout
    Decrypt {
        /// Transit key name
        key: String,
        /// Read the ciphertext from this file instead of stdin
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// Client certificate (e.g. a service SVID) for mTLS
        #[arg(long, requires = "key_file")]
        cert: Option<std::path::PathBuf>,
        /// Private key for --cert
        #[arg(long = "key-file", id = "key_file", requires = "cert")]
        key_file: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
enum KeysAction {
    /// Seal this server's shared keys (fleet key, binary cache key, root CA,
    /// JWT-SVID key) into a bundle for `ekafleet keys import`
    Export {
        /// The server's data directory
        #[arg(long, default_value = "/var/lib/ekafleet")]
        data_dir: PathBuf,
        /// The `ekafleet ca-signer` data directory, when the CA runs there
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// SPIFFE trust domain for fleet identities
        #[arg(long, default_value = "fleet.internal")]
        domain: String,
        /// File holding the passphrase to seal the bundle with
        #[arg(long)]
        passphrase_file: PathBuf,
        /// Where to write the sealed bundle
        #[arg(long)]
        out: PathBuf,
    },
    /// Install the keys of a bundle before a new server's first start.
    /// Keys already present are kept; a server that made its own is refused
    Import {
        /// The sealed bundle from `ekafleet keys export`
        #[arg(long)]
        bundle: PathBuf,
        /// Data directory to install the keys into
        #[arg(long, default_value = "/var/lib/ekafleet")]
        data_dir: PathBuf,
        /// Which keys: `server` and `ca` split them between a server and its
        /// `ekafleet ca-signer`
        #[arg(long, value_enum, default_value = "all")]
        scope: ekafleet::server::keybundle::Scope,
        /// Refuse a bundle of another trust domain
        #[arg(long)]
        domain: Option<String>,
        /// File holding the bundle passphrase
        #[arg(long)]
        passphrase_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum RaftAction {
    /// Show the servers, the leader and replication progress
    Status {},
    /// Add a server: it catches up as a learner, then votes. Start it
    /// first with `--node-id <id>`
    Add {
        /// The new server's node id
        id: u64,
        /// Its gRPC address as the other servers reach it (`host:port`)
        addr: String,
    },
    /// Remove a server from the cluster
    Remove {
        /// The server's node id
        id: u64,
    },
}

#[derive(Subcommand)]
enum TransitKeyAction {
    /// Create a key
    Create {
        /// Key name; it belongs to `--namespace` (default: the token's
        /// namespace, or "default")
        name: String,
    },
    /// Add a version; new values use it, old ones still decrypt
    Rotate {
        /// Key name
        name: String,
    },
    /// List keys and their latest versions
    List {},
    /// Delete a key; values encrypted with it can no longer be decrypted
    Delete {
        /// Key name
        name: String,
        /// Confirm the deletion
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum VolumeAction {
    /// Node-local volume snapshots
    Snapshot {
        #[command(subcommand)]
        action: VolumeSnapshotAction,
    },
}

#[derive(Subcommand)]
enum VolumeSnapshotAction {
    /// Snapshot a volume on the node running the service
    Create {
        service: String,
        volume: String,
        /// Node holding the volume (needed when the service runs on several)
        #[arg(long)]
        node: Option<String>,
    },
    /// List snapshots of a service's volumes on every node running it
    List {
        service: String,
        /// Only this volume
        volume: Option<String>,
        /// Only this node
        #[arg(long)]
        node: Option<String>,
    },
    /// Replace a volume's data with a snapshot (stops and restarts the service)
    Restore {
        service: String,
        volume: String,
        snapshot: String,
        /// Node holding the volume (needed when the service runs on several)
        #[arg(long)]
        node: Option<String>,
    },
    /// Delete a snapshot
    Delete {
        service: String,
        volume: String,
        snapshot: String,
        /// Node holding the volume (needed when the service runs on several)
        #[arg(long)]
        node: Option<String>,
    },
}

#[derive(Subcommand)]
enum AclAction {
    /// Token management
    Token {
        #[command(subcommand)]
        action: AclTokenAction,
    },
}

#[derive(Subcommand)]
enum AclTokenAction {
    /// Create a new ACL token
    Create {
        /// Role: admin, operator, or viewer
        #[arg(long)]
        role: String,
        /// Description for this token
        #[arg(long, default_value = "")]
        description: String,
        /// Namespace binding (empty for fleet-wide access)
        #[arg(long, default_value = "")]
        namespace: String,
    },
    /// Revoke an ACL token, by the token itself or by its ID
    Revoke {
        /// Token to revoke
        // Its own ID: the global `--token` (the caller's credential) is
        // also named `token`, and must not be shadowed here.
        #[arg(
            id = "revoked_token",
            value_name = "TOKEN",
            required_unless_present = "id",
            conflicts_with = "id"
        )]
        token: Option<String>,
        /// Revoke by ID (`token:` and 12 hex digits, as `acl token list`
        /// shows it), e.g. a token an OIDC login minted
        #[arg(long)]
        id: Option<String>,
    },
    /// List the ACL tokens that have not expired
    List {},
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Show systemd unit file, cgroup accounting, and resource usage
    Inspect {
        /// Service name
        service: String,
        /// Target a specific node
        #[arg(long)]
        node: Option<String>,
    },
}

#[derive(Subcommand)]
enum ClosureAction {
    /// Diff two Nix store paths (show changed packages)
    Diff {
        /// First store path
        path_a: String,
        /// Second store path
        path_b: String,
    },
    /// Show full dependency tree of a store path
    Deps {
        /// Nix store path
        path: String,
        /// Show as tree instead of flat list
        #[arg(long)]
        tree: bool,
    },
    /// Calculate closure size
    Size {
        /// Nix store path
        path: String,
    },
}

#[derive(Subcommand)]
enum GenerationAction {
    /// List NixOS generations on a machine
    List {
        /// Machine to query
        machine: String,
    },
    /// Activate a generation and set as boot default
    Switch {
        /// Machine to target
        machine: String,
        /// Generation number
        generation: u64,
    },
    /// Set a generation as boot default only (next reboot)
    Boot {
        /// Machine to target
        machine: String,
        /// Generation number
        generation: u64,
    },
    /// Activate a generation in current session only (reverts on reboot)
    Test {
        /// Machine to target
        machine: String,
        /// Generation number
        generation: u64,
    },
    /// Diff two generations on a machine
    Diff {
        /// Machine to query
        machine: String,
        /// First generation number
        gen_a: u64,
        /// Second generation number
        gen_b: u64,
    },
}

#[derive(Subcommand)]
enum SystemAction {
    /// Garbage-collect unused Nix store paths across the fleet
    Gc {
        /// Show what would be collected without actually collecting
        #[arg(long)]
        dry_run: bool,
    },
    /// Coordinated rolling reboot of fleet machines
    Reboot {
        /// Limit to a specific pool
        #[arg(long)]
        pool: Option<String>,
        /// Maximum concurrent reboots
        #[arg(long, default_value = "1")]
        max_parallel: u32,
    },
    /// Trigger NixOS rebuild on a machine
    Rebuild {
        /// Machine to rebuild
        machine: Option<String>,
        /// Rebuild all machines
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum ImagesAction {
    /// List all managed cloud images
    List {
        /// Filter by pool name
        #[arg(long)]
        pool: Option<String>,
    },
    /// Build and register a cloud image for a pool
    Build {
        /// Pool name to build image for
        pool: String,
        /// Path to fleet.nix configuration
        #[arg(long, default_value = "fleet.nix")]
        config: PathBuf,
    },
    /// Garbage collect stale cloud images
    Gc {
        /// Show what would be deleted without actually deleting
        #[arg(long)]
        dry_run: bool,
        /// Path to fleet.nix configuration
        #[arg(long, default_value = "fleet.nix")]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        // No color escapes in the journal or other non-terminal sinks.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    // Before any TLS: tonic's client channels use the process default.
    ekafleet::tls::install_default();

    let cli = Cli::parse();

    // Resolve the connection context once (config file + env + CLI flags) and
    // install it process-wide so `connect_server` picks up TLS/auth/namespace.
    let client_cfg = client_config::ClientConfig::load()?;
    let overrides = client_config::Overrides {
        context: cli.context.clone(),
        server: cli.server.clone(),
        token: cli.token.clone(),
        ca_cert: cli.ca_cert.clone(),
        namespace: cli.namespace.clone(),
    };
    client_config::init_context(client_config::ClientContext::resolve(
        &client_cfg,
        &overrides,
    ));

    // Every command reaches the server the context resolved: global
    // `--server`, then `EKAFLEET_SERVER`, then the config file.
    let server = client_config::context().server.clone();

    match cli.command {
        Command::Proxy {
            listen,
            trust_domain,
            data_dir,
            routes_file,
            tls_listen,
            tls_dir,
        } => {
            commands::cmd_proxy(ekafleet::proxy::standalone::ProxyConfig {
                listen: listen.parse()?,
                tls_listen: tls_listen.map(|l| l.parse()).transpose()?,
                trust_domain,
                data_dir,
                routes_file,
                tls_dir,
            })
            .await?
        }

        Command::CaSigner {
            data_dir,
            domain,
            socket,
        } => commands::cmd_ca_signer(data_dir, domain, socket).await?,

        Command::Dev {
            data_dir,
            http_listen,
            listen,
            no_agent,
            node_name,
        } => {
            let agent = if no_agent {
                None
            } else {
                Some(ekafleet::server::EmbeddedAgentConfig {
                    node_name: commands::node_name_or_hostname(node_name)?,
                    data_dir: data_dir.join("agent"),
                    // Dev is a single-node playground.
                    mesh: ekafleet::mesh::peers::MeshSettings {
                        enabled: false,
                        ..Default::default()
                    },
                    dns: ekafleet::dns::agent::DnsSettings::disabled(),
                })
            };
            commands::cmd_dev(data_dir, http_listen, listen, agent).await?
        }

        Command::Server {
            data_dir,
            node_id,
            peers,
            raft_addr,
            listen,
            http_listen,
            federation_listen,
            http_tls,
            http_tls_cert,
            http_tls_key,
            node_eviction_timeout,
            flake_webhook_secret_file,
            token,
            token_file,
            domain,
            ca_socket,
            embedded_agent,
            node_name,
            agent_data_dir,
            advertise_addr,
            mesh_port,
            no_mesh,
            dns_listen,
            dns_upstream,
            no_dns,
            oidc,
        } => {
            let agent = if embedded_agent {
                Some(ekafleet::server::EmbeddedAgentConfig {
                    node_name: commands::node_name_or_hostname(node_name)?,
                    data_dir: agent_data_dir.unwrap_or_else(|| data_dir.join("agent")),
                    mesh: ekafleet::mesh::peers::MeshSettings {
                        enabled: !no_mesh,
                        advertise_addr,
                        listen_port: mesh_port,
                    },
                    dns: commands::dns_settings(dns_listen, dns_upstream, no_dns)?,
                })
            } else {
                None
            };
            commands::cmd_server(ekafleet::server::ServerConfig {
                data_dir,
                node_id,
                peers: ekafleet::server::parse_peers(peers.as_deref().unwrap_or_default())?,
                grpc_listen: listen,
                raft_addr,
                http_listen,
                token: commands::secret_arg(token, token_file)?
                    .ok_or_else(|| anyhow::anyhow!("--token or --token-file is required"))?
                    .to_string(),
                domain,
                ca_socket,
                allow_bearer_agents: false,
                embedded_agent: agent,
                federation_listen,
                node_eviction_timeout: std::time::Duration::from_secs(node_eviction_timeout),
                http_tls: ekafleet::server::http_tls::HttpTls::from_flags(
                    http_tls,
                    http_tls_cert,
                    http_tls_key,
                )?,
                flake_webhook_secret_file,
                oidc: oidc.settings()?,
            })
            .await?
        }

        Command::Agent {
            join,
            token,
            token_file,
            join_token,
            join_token_file,
            host_key_file,
            node_name,
            data_dir,
            ca_cert,
            advertise_addr,
            mesh_port,
            no_mesh,
            dns_listen,
            dns_upstream,
            no_dns,
        } => {
            commands::cmd_agent(commands::AgentArgs {
                join,
                token: commands::secret_arg(token, token_file)?,
                join_token: commands::join_token_arg(join_token, join_token_file)?,
                node_name,
                data_dir,
                ca_cert,
                host_key_file,
                mesh: ekafleet::mesh::peers::MeshSettings {
                    enabled: !no_mesh,
                    advertise_addr,
                    listen_port: mesh_port,
                },
                dns: commands::dns_settings(dns_listen, dns_upstream, no_dns)?,
            })
            .await?
        }

        Command::Plan { flake } => commands::cmd_plan(flake, server).await?,

        Command::Apply {
            flake,
            auto_approve,
            follow,
            watch_flake,
        } => commands::cmd_apply(flake, auto_approve, follow, watch_flake, server).await?,

        Command::FlakeWatch { action } => match action {
            FlakeWatchAction::Show => commands::cmd_flake_watch_show(server, &cli.output).await?,
            FlakeWatchAction::Stop => commands::cmd_flake_watch_stop(server).await?,
            FlakeWatchAction::Check => commands::cmd_flake_watch_check(server).await?,
        },

        Command::History {} => commands::cmd_history(server, &cli.output).await?,

        Command::Status {} => commands::cmd_status(server, &cli.output).await?,

        Command::Drift {} => commands::cmd_drift(server).await?,

        Command::Rollback { to } => commands::cmd_rollback(to, server).await?,

        Command::Capacity {} => commands::cmd_capacity(server).await?,

        Command::Services {} => commands::cmd_services(server).await?,

        Command::Service { action } => match action {
            ServiceAction::Inspect { service, node } => {
                commands::cmd_service_inspect(service, node, server).await?
            }
        },

        Command::Drain { machine, deadline } => {
            commands::cmd_drain(machine, server, deadline).await?
        }

        Command::Scale { service, count } => commands::cmd_scale(service, count, server).await?,

        Command::Rebalance {
            apply,
            max_moves,
            services,
        } => commands::cmd_rebalance(apply, max_moves, services, server).await?,

        Command::Token {
            action:
                TokenAction::Create {
                    r#type,
                    node,
                    ttl,
                    host_key,
                },
        } => commands::cmd_token_create(r#type, node, ttl, host_key, server).await?,

        Command::Logs {
            service,
            follow,
            tail,
            node,
        } => commands::cmd_logs(service, follow, tail, node, server).await?,

        Command::Ssh { machine } => commands::cmd_ssh(machine, server).await?,

        Command::Dispatch { service, params } => {
            commands::cmd_dispatch(service, params, server).await?
        }

        Command::Completions { shell } => commands::cmd_completions(shell),

        Command::Version => commands::cmd_version(&cli.output),

        Command::Context { action } => match action {
            ContextAction::Show => commands::cmd_context_show(&cli.output),
            ContextAction::List => commands::cmd_context_list(&client_cfg, &cli.output),
            ContextAction::Use { name } => commands::cmd_context_use(client_cfg, &name).await?,
            ContextAction::Set {
                name,
                token_file,
                make_current,
            } => {
                let token = commands::secret_arg(cli.token.clone(), token_file)?;
                let ca_cert = cli.ca_cert.clone().map(std::path::absolute).transpose()?;
                let update = client_config::Context {
                    server: cli.server.clone(),
                    token: token.map(|t| t.to_string()),
                    ca_cert,
                    namespace: cli.namespace.clone(),
                };
                commands::cmd_context_set(client_cfg, &name, update, make_current).await?
            }
            ContextAction::Delete { name } => {
                commands::cmd_context_delete(client_cfg, &name).await?
            }
        },

        Command::Snapshot { output } => commands::cmd_snapshot(output, server).await?,

        Command::Restore { input } => commands::cmd_restore(input, server).await?,

        Command::Upgrade { store_path } => commands::cmd_upgrade(store_path, server).await?,

        Command::Validate { config } => commands::cmd_validate(config).await?,

        Command::Events {
            category,
            service,
            node,
            limit,
            follow,
        } => commands::cmd_events(category, service, node, limit, follow, server).await?,

        Command::Audit {
            actor,
            action,
            outcome,
            limit,
            json,
        } => commands::cmd_audit(actor, action, outcome, limit, json, server).await?,

        Command::Node { action } => match action {
            NodeAction::List {} => commands::cmd_node_list(server).await?,
            NodeAction::Status { node } => commands::cmd_node_status(node, server).await?,
            NodeAction::Cordon { node } => commands::cmd_node_cordon(node, server).await?,
            NodeAction::Uncordon { node } => commands::cmd_node_uncordon(node, server).await?,
            NodeAction::Revoke { node, reason } => {
                commands::cmd_node_revoke(node, reason, server).await?
            }
        },

        Command::Top { mode } => match mode {
            TopMode::Nodes {} => commands::cmd_top_nodes(server).await?,
            TopMode::Services {} => commands::cmd_top_services(server).await?,
        },

        Command::Deployment { action } => match action {
            DeploymentAction::List { service, limit } => {
                commands::cmd_deployment_list(service, limit, server).await?
            }
            DeploymentAction::Status { service } => {
                commands::cmd_deployment_status(service, server).await?
            }
            DeploymentAction::Promote { service } => {
                commands::cmd_deployment_promote(service, server).await?
            }
            DeploymentAction::Fail { service } => {
                commands::cmd_deployment_fail(service, server).await?
            }
        },

        Command::Secret { action } => match action {
            SecretAction::Set {
                service,
                name,
                file,
            } => commands::cmd_secret_set(service, name, file, server).await?,
            SecretAction::List { service } => commands::cmd_secret_list(service, server).await?,
            SecretAction::Delete { service, name } => {
                commands::cmd_secret_delete(service, name, server).await?
            }
            SecretAction::Versions { service, name } => {
                commands::cmd_secret_versions(service, name, server).await?
            }
            SecretAction::Rollback {
                service,
                name,
                version,
            } => commands::cmd_secret_rollback(service, name, version, server).await?,
            SecretAction::Leases { service } => {
                commands::cmd_secret_leases(service, server).await?
            }
            SecretAction::Revoke { service, name } => {
                commands::cmd_secret_revoke(service, name, server).await?
            }
        },

        Command::Keys { action } => match action {
            KeysAction::Export {
                data_dir,
                ca_dir,
                domain,
                passphrase_file,
                out,
            } => {
                commands::cmd_keys_export(
                    &data_dir,
                    ca_dir.as_deref(),
                    &domain,
                    &passphrase_file,
                    &out,
                )
                .await?
            }
            KeysAction::Import {
                bundle,
                data_dir,
                scope,
                domain,
                passphrase_file,
            } => {
                commands::cmd_keys_import(
                    &bundle,
                    &data_dir,
                    scope,
                    domain.as_deref(),
                    &passphrase_file,
                )
                .await?
            }
        },
        Command::Raft { action } => match action {
            RaftAction::Status {} => commands::cmd_raft_status(server).await?,
            RaftAction::Add { id, addr } => commands::cmd_raft_add(id, addr, server).await?,
            RaftAction::Remove { id } => commands::cmd_raft_remove(id, server).await?,
        },
        Command::Transit { action } => match action {
            TransitAction::Key { action } => match action {
                TransitKeyAction::Create { name } => {
                    commands::cmd_transit_key_create(name, server).await?
                }
                TransitKeyAction::Rotate { name } => {
                    commands::cmd_transit_key_rotate(name, server).await?
                }
                TransitKeyAction::List {} => commands::cmd_transit_key_list(server).await?,
                TransitKeyAction::Delete { name, yes } => {
                    commands::cmd_transit_key_delete(name, yes, server).await?
                }
            },
            TransitAction::Encrypt {
                key,
                file,
                cert,
                key_file,
            } => {
                let identity = commands::ClientIdentity {
                    cert,
                    key: key_file,
                };
                commands::cmd_transit_encrypt(key, file, identity, server).await?
            }
            TransitAction::Decrypt {
                key,
                file,
                cert,
                key_file,
            } => {
                let identity = commands::ClientIdentity {
                    cert,
                    key: key_file,
                };
                commands::cmd_transit_decrypt(key, file, identity, server).await?
            }
        },

        Command::Volume {
            action: VolumeAction::Snapshot { action },
        } => {
            use ekafleet::proto::VolumeSnapshotAction as A;
            let (action, service, volume, snapshot, node, server) = match action {
                VolumeSnapshotAction::Create {
                    service,
                    volume,
                    node,
                } => (A::VolumeSnapshotCreate, service, volume, None, node, server),
                VolumeSnapshotAction::List {
                    service,
                    volume,
                    node,
                } => (
                    A::VolumeSnapshotList,
                    service,
                    volume.unwrap_or_default(),
                    None,
                    node,
                    server,
                ),
                VolumeSnapshotAction::Restore {
                    service,
                    volume,
                    snapshot,
                    node,
                } => (
                    A::VolumeSnapshotRestore,
                    service,
                    volume,
                    Some(snapshot),
                    node,
                    server,
                ),
                VolumeSnapshotAction::Delete {
                    service,
                    volume,
                    snapshot,
                    node,
                } => (
                    A::VolumeSnapshotDelete,
                    service,
                    volume,
                    Some(snapshot),
                    node,
                    server,
                ),
            };
            let request = ekafleet::proto::VolumeSnapshotRequest {
                service_name: service,
                volume_name: volume,
                snapshot_id: snapshot.unwrap_or_default(),
                node: node.unwrap_or_default(),
            };
            commands::cmd_volume_snapshot(action, request, server).await?
        }

        Command::Login {
            browser,
            no_open,
            oidc_ca_cert,
        } => {
            commands::cmd_login(
                commands::LoginOptions {
                    context: client_config::selected_context(&overrides),
                    browser,
                    open_browser: !no_open,
                    oidc_ca_cert,
                    token_override: client_config::token_override(&overrides),
                },
                server,
                &cli.output,
            )
            .await?
        }

        Command::Acl { action } => match action {
            AclAction::Token { action } => match action {
                AclTokenAction::Create {
                    role,
                    description,
                    namespace,
                } => commands::cmd_acl_token_create(role, description, namespace, server).await?,
                AclTokenAction::Revoke { token, id } => {
                    commands::cmd_acl_token_revoke(token, id, server).await?
                }
                AclTokenAction::List {} => {
                    commands::cmd_acl_token_list(server, &cli.output).await?
                }
            },
        },

        Command::Exec {
            service,
            command,
            node,
            timeout,
        } => commands::cmd_exec(service, command, node, timeout, server).await?,

        Command::Closure { action } => match action {
            ClosureAction::Diff { path_a, path_b } => {
                commands::cmd_closure_diff(path_a, path_b).await?
            }
            ClosureAction::Deps { path, tree } => commands::cmd_closure_deps(path, tree).await?,
            ClosureAction::Size { path } => commands::cmd_closure_size(path).await?,
        },

        Command::Generation { action } => match action {
            GenerationAction::List { machine } => {
                commands::cmd_generation_list(machine, server).await?
            }
            GenerationAction::Switch {
                machine,
                generation,
            } => commands::cmd_generation_switch(machine, generation, "switch", server).await?,
            GenerationAction::Boot {
                machine,
                generation,
            } => commands::cmd_generation_switch(machine, generation, "boot", server).await?,
            GenerationAction::Test {
                machine,
                generation,
            } => commands::cmd_generation_switch(machine, generation, "test", server).await?,
            GenerationAction::Diff {
                machine,
                gen_a,
                gen_b,
            } => commands::cmd_generation_diff(machine, gen_a, gen_b, server).await?,
        },

        Command::System { action } => match action {
            SystemAction::Gc { dry_run } => commands::cmd_system_gc(dry_run, server).await?,
            SystemAction::Reboot { pool, max_parallel } => {
                commands::cmd_system_reboot(pool, max_parallel, server).await?
            }
            SystemAction::Rebuild { machine, all } => {
                commands::cmd_system_rebuild(machine, all, server).await?
            }
        },

        Command::Images { action } => match action {
            ImagesAction::List { pool } => commands::cmd_images_list(pool, server).await?,
            ImagesAction::Build { pool, config } => {
                commands::cmd_images_build(pool, config, server).await?
            }
            ImagesAction::Gc { dry_run, config } => {
                commands::cmd_images_gc(dry_run, config, server).await?
            }
        },
    }

    Ok(())
}
