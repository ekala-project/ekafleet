#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;

use crate::config::FleetConfig;

/// Default timeout for `nix eval` commands.
const DEFAULT_EVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Default timeout for `nix build` commands.
const DEFAULT_BUILD_TIMEOUT: Duration = Duration::from_secs(600);

/// Default timeout for `nix-copy-closure` commands.
const DEFAULT_COPY_TIMEOUT: Duration = Duration::from_secs(300);

/// Tunable configuration for how the server invokes Nix: per-command timeouts
/// and a list of `nix.conf`-style options passed through as repeated
/// `--option <name> <value>` flags (e.g. extra substituters, trusted public
/// keys, or `allow-import-from-derivation`). Large or cache-dependent builds
/// that would otherwise fail opaquely can be tuned without a code change.
#[derive(Debug, Clone)]
pub struct NixOptions {
    pub eval_timeout: Duration,
    pub build_timeout: Duration,
    pub copy_timeout: Duration,
    /// `(name, value)` pairs rendered as `--option <name> <value>`.
    pub options: Vec<(String, String)>,
}

impl Default for NixOptions {
    fn default() -> Self {
        Self {
            eval_timeout: DEFAULT_EVAL_TIMEOUT,
            build_timeout: DEFAULT_BUILD_TIMEOUT,
            copy_timeout: DEFAULT_COPY_TIMEOUT,
            options: Vec::new(),
        }
    }
}

impl NixOptions {
    /// Build options from the environment. Timeouts come from
    /// `EKAFLEET_NIX_EVAL_TIMEOUT`, `EKAFLEET_NIX_BUILD_TIMEOUT`, and
    /// `EKAFLEET_NIX_COPY_TIMEOUT` (seconds; a value of 0 or an unparseable
    /// value keeps the default). Option passthrough comes from
    /// `EKAFLEET_NIX_OPTIONS`, a semicolon-separated list of `name=value`
    /// pairs, e.g. `substituters=https://cache.example.org;trusted-public-keys=key:...`.
    pub fn from_env() -> Self {
        let mut opts = Self::default();

        if let Some(d) = env_timeout("EKAFLEET_NIX_EVAL_TIMEOUT") {
            opts.eval_timeout = d;
        }
        if let Some(d) = env_timeout("EKAFLEET_NIX_BUILD_TIMEOUT") {
            opts.build_timeout = d;
        }
        if let Some(d) = env_timeout("EKAFLEET_NIX_COPY_TIMEOUT") {
            opts.copy_timeout = d;
        }
        if let Ok(raw) = std::env::var("EKAFLEET_NIX_OPTIONS") {
            opts.options = parse_options(&raw);
        }

        opts
    }

    /// Render the option passthrough as flat `--option <name> <value>` args.
    fn option_args(&self) -> Vec<String> {
        let mut args = Vec::with_capacity(self.options.len() * 3);
        for (name, value) in &self.options {
            args.push("--option".to_string());
            args.push(name.clone());
            args.push(value.clone());
        }
        args
    }
}

/// Read a positive, seconds-valued timeout from an environment variable.
/// Returns `None` when the variable is unset, unparseable, or zero.
fn env_timeout(var: &str) -> Option<Duration> {
    let secs: u64 = std::env::var(var).ok()?.trim().parse().ok()?;
    (secs > 0).then(|| Duration::from_secs(secs))
}

/// Parse a `name=value;name=value` option string into `(name, value)` pairs.
/// Whitespace around names/values is trimmed; entries without `=` or with an
/// empty name are skipped.
fn parse_options(raw: &str) -> Vec<(String, String)> {
    raw.split(';')
        .filter_map(|entry| {
            let (name, value) = entry.split_once('=')?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some((name.to_string(), value.trim().to_string()))
        })
        .collect()
}

/// Process-global Nix options, initialized once at server startup via
/// [`init_options`]. Falls back to defaults if never initialized (e.g. in
/// tests or the CLI).
static NIX_OPTIONS: OnceLock<NixOptions> = OnceLock::new();

/// Initialize the process-global Nix options. Idempotent: only the first call
/// wins, so this should run once during server startup.
pub fn init_options(opts: NixOptions) {
    let _ = NIX_OPTIONS.set(opts);
}

fn options() -> &'static NixOptions {
    NIX_OPTIONS.get_or_init(NixOptions::default)
}

#[derive(Debug, thiserror::Error)]
pub enum NixError {
    #[error("nix eval failed: {0}")]
    EvalFailed(String),
    #[error("nix build failed: {0}")]
    BuildFailed(String),
    #[error("nix-copy-closure failed: {0}")]
    CopyFailed(String),
    #[error("failed to parse nix output: {0}")]
    ParseError(String),
    /// The fleet attribute evaluated, but is not a valid configuration.
    #[error("invalid fleet configuration{0}")]
    InvalidConfig(String),
    #[error("nix command timed out: {0}")]
    Timeout(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Most lines of a failed Nix command's stderr kept in an error.
const STDERR_HEAD: usize = 10;
const STDERR_TAIL: usize = 30;

/// The useful part of a failed Nix command's stderr: from the first
/// `error:` line (dropping warnings, e.g. unreachable substituters, printed
/// before it), with a long trace cut down to its start and its end, where
/// Nix puts the innermost error.
pub fn nix_stderr(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim_start().starts_with("error:"))
        .unwrap_or(0);
    let lines: Vec<&str> = lines[start..]
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    if lines.len() <= STDERR_HEAD + STDERR_TAIL {
        return lines.join("\n");
    }
    let omitted = lines.len() - STDERR_HEAD - STDERR_TAIL;
    let mut kept = lines[..STDERR_HEAD].to_vec();
    let marker = format!("       … {omitted} lines omitted …");
    kept.push(&marker);
    kept.extend_from_slice(&lines[lines.len() - STDERR_TAIL..]);
    kept.join("\n")
}

/// Parse a fleet configuration as `nix eval --json` printed it. An error
/// names the field it is at (``at `services.web.scheduling.replica`: unknown field
/// `replica`, ...``), not a column of the one-line JSON.
pub fn parse_fleet_json(json: &str) -> Result<FleetConfig, NixError> {
    let de = &mut serde_json::Deserializer::from_str(json);
    serde_path_to_error::deserialize(de).map_err(|e| {
        let path = e.path().to_string();
        let inner = e.into_inner();
        // serde_json appends the position, meaningless in one-line JSON.
        let message = inner.to_string();
        let message = match message.rsplit_once(" at line ") {
            Some((message, _)) if inner.line() > 0 => message.to_string(),
            _ => message,
        };
        if path == "." {
            NixError::InvalidConfig(format!(": {message}"))
        } else {
            NixError::InvalidConfig(format!(" at `{path}`: {message}"))
        }
    })
}

/// Evaluate fleet.nix and return the parsed fleet configuration.
pub async fn eval_fleet(config_path: &Path) -> Result<FleetConfig, NixError> {
    let config_str = config_path
        .to_str()
        .ok_or_else(|| NixError::EvalFailed("invalid config path".into()))?;

    // Determine the flake attribute to evaluate
    let attr = if config_str.contains('#') {
        config_str.to_string()
    } else {
        format!("{config_str}#fleet")
    };

    let opts = options();
    let mut args = vec!["eval".to_string(), "--json".to_string(), attr];
    args.extend(opts.option_args());

    let fut = tokio::process::Command::new("nix")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    let output = tokio::time::timeout(opts.eval_timeout, fut)
        .await
        .map_err(|_| {
            NixError::Timeout(format!(
                "nix eval timed out after {}s",
                opts.eval_timeout.as_secs()
            ))
        })??;

    if !output.status.success() {
        return Err(NixError::EvalFailed(nix_stderr(&output.stderr)));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let config = parse_fleet_json(&stdout)?;

    tracing::info!(
        fleet = %config.name,
        services = config.services.len(),
        machines = config.machines.len(),
        "Fleet configuration evaluated"
    );

    Ok(config)
}

/// A fleet configuration evaluated from a flake.
#[derive(Debug, Clone)]
pub struct EvaluatedFleet {
    pub config: FleetConfig,
    /// The configuration as `nix eval --json` printed it.
    pub json: String,
    /// The locked flake reference (with revision or NAR hash) that was
    /// evaluated, including the attribute.
    pub locked_ref: String,
}

/// Split `flake_ref` into the flake and the attribute (default `fleet`).
fn split_flake_ref(flake_ref: &str) -> (&str, &str) {
    match flake_ref.split_once('#') {
        Some((flake, attr)) if !attr.is_empty() => (flake, attr),
        Some((flake, _)) => (flake, "fleet"),
        None => (flake_ref, "fleet"),
    }
}

async fn run_nix(args: Vec<String>, timeout: Duration, what: &str) -> Result<String, NixError> {
    let fut = tokio::process::Command::new("nix")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let output = tokio::time::timeout(timeout, fut).await.map_err(|_| {
        NixError::Timeout(format!("{what} timed out after {}s", timeout.as_secs()))
    })??;
    if !output.status.success() {
        return Err(NixError::EvalFailed(format!(
            "{what}: {}",
            nix_stderr(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Resolve `flake_ref` (`flake#attr`) to its locked form, e.g. a branch to
/// the commit it points at. With `refresh`, ignore Nix's cache of remote
/// flakes (`tarball-ttl`), so a moved branch is seen at once.
pub async fn lock_flake(flake_ref: &str, refresh: bool) -> Result<String, NixError> {
    let (flake, attr) = split_flake_ref(flake_ref);
    if flake.is_empty() {
        return Err(NixError::EvalFailed("empty flake reference".into()));
    }
    let opts = options();
    let mut args = vec![
        "flake".to_string(),
        "metadata".to_string(),
        "--json".to_string(),
    ];
    if refresh {
        args.push("--refresh".to_string());
    }
    args.push(flake.to_string());
    args.extend(opts.option_args());
    let metadata = run_nix(args, opts.eval_timeout, "nix flake metadata").await?;
    let metadata: serde_json::Value =
        serde_json::from_str(&metadata).map_err(|e| NixError::ParseError(e.to_string()))?;
    let locked = metadata["url"]
        .as_str()
        .ok_or_else(|| NixError::ParseError("nix flake metadata printed no url".into()))?;
    Ok(format!("{locked}#{attr}"))
}

/// Lock `flake_ref`, then evaluate its fleet attribute from the locked
/// reference, so the recorded reference names exactly what was evaluated
/// even if a branch moves in between.
pub async fn eval_flake(flake_ref: &str) -> Result<EvaluatedFleet, NixError> {
    let locked_ref = lock_flake(flake_ref, false).await?;
    let opts = options();

    let mut args = vec!["eval".to_string(), "--json".to_string(), locked_ref.clone()];
    args.extend(opts.option_args());
    let json = run_nix(args, opts.eval_timeout, "nix eval").await?;
    let json = json.trim().to_string();
    let config = parse_fleet_json(&json)?;
    tracing::info!(
        flake_ref = %locked_ref,
        fleet = %config.name,
        services = config.services.len(),
        machines = config.machines.len(),
        "Fleet configuration evaluated"
    );
    Ok(EvaluatedFleet {
        config,
        json,
        locked_ref,
    })
}

/// Applied to the fleet attribute: for each service, the installables its
/// configuration's string context refers to (derivation outputs as
/// `drv^out`, plain store paths such as copied sources as themselves).
/// `toJSON` keeps context, so commands, environment, templates and sidecars
/// are all covered.
const SERVICE_INSTALLABLES: &str = r#"fleet: builtins.mapAttrs (_: s:
  let ctx = builtins.getContext (builtins.toJSON s); in
  builtins.concatLists (map (p:
    let v = ctx.${p}; in
    (if v.path or false then [ p ] else [ ])
    ++ (if v.allOutputs or false then [ "${p}^*" ] else [ ])
    ++ map (o: "${p}^${o}") (v.outputs or [ ]))
  (builtins.attrNames ctx))) (fleet.services or { })"#;

/// The installables each service of the fleet at `locked_ref` needs.
pub async fn service_installables(
    locked_ref: &str,
) -> Result<BTreeMap<String, Vec<String>>, NixError> {
    let opts = options();
    let mut args = vec![
        "eval".to_string(),
        "--json".to_string(),
        locked_ref.to_string(),
        "--apply".to_string(),
        SERVICE_INSTALLABLES.to_string(),
    ];
    args.extend(opts.option_args());
    let json = run_nix(args, opts.eval_timeout, "nix eval (service closures)").await?;
    serde_json::from_str(&json).map_err(|e| NixError::ParseError(e.to_string()))
}

/// Build every service's installables and return each service's store
/// paths. The results are rooted under `out_link_dir` (`result`,
/// `result-1`, ...) so the server's garbage collector keeps them while the
/// revision is retained.
pub async fn build_closures(
    installables: &BTreeMap<String, Vec<String>>,
    out_link_dir: &Path,
) -> Result<BTreeMap<String, Vec<String>>, NixError> {
    let mut all: Vec<String> = installables.values().flatten().cloned().collect();
    all.sort();
    all.dedup();
    if all.is_empty() {
        return Ok(installables
            .keys()
            .map(|k| (k.clone(), Vec::new()))
            .collect());
    }
    tokio::fs::create_dir_all(out_link_dir).await?;
    let opts = options();
    let mut args = vec![
        "build".to_string(),
        "--json".to_string(),
        "--out-link".to_string(),
        out_link_dir.join("result").to_string_lossy().into_owned(),
    ];
    args.extend(opts.option_args());
    args.extend(all);
    let json = run_nix(args, opts.build_timeout, "nix build")
        .await
        .map_err(|e| match e {
            NixError::EvalFailed(msg) => NixError::BuildFailed(msg),
            other => other,
        })?;
    let built: serde_json::Value =
        serde_json::from_str(&json).map_err(|e| NixError::ParseError(e.to_string()))?;
    resolve_built(installables, &built)
}

/// Map each service's installables to store paths using `nix build --json`
/// output, matching derivation outputs by `drvPath` rather than position.
fn resolve_built(
    installables: &BTreeMap<String, Vec<String>>,
    built: &serde_json::Value,
) -> Result<BTreeMap<String, Vec<String>>, NixError> {
    let mut outputs: HashMap<&str, &serde_json::Map<String, serde_json::Value>> = HashMap::new();
    for entry in built.as_array().into_iter().flatten() {
        if let (Some(drv), Some(outs)) = (entry["drvPath"].as_str(), entry["outputs"].as_object()) {
            outputs.insert(drv, outs);
        }
    }
    let missing = |i: &str| NixError::ParseError(format!("nix build reported no output for {i}"));
    let mut result = BTreeMap::new();
    for (service, list) in installables {
        let mut paths = Vec::new();
        for installable in list {
            match installable.split_once('^') {
                None => paths.push(installable.clone()),
                Some((drv, wanted)) => {
                    let outs = outputs.get(drv).ok_or_else(|| missing(installable))?;
                    if wanted == "*" {
                        paths.extend(outs.values().filter_map(|v| v.as_str()).map(String::from));
                    } else {
                        for name in wanted.split(',') {
                            let path = outs
                                .get(name)
                                .and_then(|v| v.as_str())
                                .ok_or_else(|| missing(installable))?;
                            paths.push(path.to_string());
                        }
                    }
                }
            }
        }
        paths.sort();
        paths.dedup();
        result.insert(service.clone(), paths);
    }
    Ok(result)
}

/// Build or substitute `installable` (a store path, or a flake reference
/// such as `github:owner/repo#package`) and return its output paths. With
/// `out_link` the outputs are rooted there (`<out_link>`, `<out_link>-1`,
/// ...), so the garbage collector keeps them until the links are removed.
pub async fn realise(installable: &str, out_link: Option<&Path>) -> Result<Vec<String>, NixError> {
    if installable.is_empty() || installable.starts_with('-') {
        return Err(NixError::BuildFailed(format!(
            "invalid installable {installable:?}"
        )));
    }
    let opts = options();
    let mut args = vec!["build".to_string(), "--print-out-paths".to_string()];
    match out_link {
        Some(link) => {
            if let Some(dir) = link.parent() {
                tokio::fs::create_dir_all(dir).await?;
            }
            args.push("--out-link".to_string());
            args.push(link.to_string_lossy().into_owned());
        }
        None => args.push("--no-link".to_string()),
    }
    args.extend(opts.option_args());
    args.push(installable.to_string());
    let printed = run_nix(args, opts.build_timeout, "nix build")
        .await
        .map_err(|e| match e {
            NixError::EvalFailed(msg) => NixError::BuildFailed(msg),
            other => other,
        })?;
    let outputs: Vec<String> = printed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    if outputs.is_empty() {
        return Err(NixError::ParseError(format!(
            "nix build printed no output path for {installable}"
        )));
    }
    Ok(outputs)
}

/// Build a Nix derivation and return the store path.
pub async fn build(flake_ref: &str) -> Result<String, NixError> {
    let opts = options();
    let mut args = vec![
        "build".to_string(),
        "--no-link".to_string(),
        "--print-out-paths".to_string(),
        flake_ref.to_string(),
    ];
    args.extend(opts.option_args());

    let fut = tokio::process::Command::new("nix")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    let output = tokio::time::timeout(opts.build_timeout, fut)
        .await
        .map_err(|_| {
            NixError::Timeout(format!(
                "nix build timed out after {}s",
                opts.build_timeout.as_secs()
            ))
        })??;

    if !output.status.success() {
        return Err(NixError::BuildFailed(nix_stderr(&output.stderr)));
    }

    let store_path = String::from_utf8_lossy(&output.stdout).trim().to_string();

    tracing::info!(store_path = %store_path, "Nix build completed");
    Ok(store_path)
}

/// Copy a store path to a remote machine via nix-copy-closure.
pub async fn copy_closure(store_path: &str, target_host: &str) -> Result<(), NixError> {
    let opts = options();
    let fut = tokio::process::Command::new("nix-copy-closure")
        .args(["--to", target_host, store_path])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    let output = tokio::time::timeout(opts.copy_timeout, fut)
        .await
        .map_err(|_| {
            NixError::Timeout(format!(
                "nix-copy-closure timed out after {}s",
                opts.copy_timeout.as_secs()
            ))
        })??;

    if !output.status.success() {
        return Err(NixError::CopyFailed(nix_stderr(&output.stderr)));
    }

    tracing::info!(
        store_path = %store_path,
        target = %target_host,
        "Closure copied"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn nix_stderr_keeps_the_error_and_drops_warnings() {
        let stderr = "warning: unable to download 'https://cache.example/nix-cache-info': HTTP error 401\n\n       response body:\n\n       <Error/>\nerror:\n       … while evaluating the attribute 'fleet'\n\n       error: attribute 'web' missing\n";
        assert_eq!(
            super::nix_stderr(stderr.as_bytes()),
            "error:\n       … while evaluating the attribute 'fleet'\n       error: attribute 'web' missing"
        );
        // Not an evaluation error: kept whole.
        assert_eq!(super::nix_stderr(b"killed\n"), "killed");
    }

    #[test]
    fn nix_stderr_cuts_a_long_trace_in_the_middle() {
        let mut stderr = String::from("error:\n");
        for i in 0..100 {
            stderr.push_str(&format!("       … frame {i}\n"));
        }
        stderr.push_str("       error: the innermost one\n");
        let kept = super::nix_stderr(stderr.as_bytes());
        let lines: Vec<&str> = kept.lines().collect();
        assert_eq!(lines.len(), super::STDERR_HEAD + 1 + super::STDERR_TAIL);
        assert_eq!(lines[0], "error:");
        assert!(lines[super::STDERR_HEAD].contains("62 lines omitted"));
        assert_eq!(*lines.last().unwrap(), "       error: the innermost one");
    }

    #[test]
    fn a_bad_fleet_config_names_the_field() {
        let err = super::parse_fleet_json(
            r#"{"name":"f","services":{"web":{"command":"x","scheduling":{"replica":2}}}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.starts_with("invalid fleet configuration at `services.web.scheduling.replica`: unknown field `replica`, expected one of `replicas`"),
            "{err}"
        );
        assert!(!err.contains("column"), "{err}");

        let err = super::parse_fleet_json(
            r#"{"name":"f","domain":"d","machines":{"a":{"targetHost":3}}}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("at `machines.a.targetHost`: invalid type"),
            "{err}"
        );

        let err = super::parse_fleet_json(r#"{"services":{}}"#)
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("invalid fleet configuration: missing field `name`"),
            "{err}"
        );

        assert!(super::parse_fleet_json(r#"{"name":"f","domain":"d"}"#).is_ok());
    }

    use super::*;

    #[test]
    fn built_outputs_are_matched_by_derivation() {
        let installables: BTreeMap<String, Vec<String>> = [
            (
                "web".to_string(),
                vec![
                    "/nix/store/b-hello.drv^out".to_string(),
                    "/nix/store/c-src".to_string(),
                ],
            ),
            (
                "multi".to_string(),
                vec!["/nix/store/d-x.drv^*".to_string()],
            ),
            ("plain".to_string(), vec![]),
        ]
        .into();
        // nix prints the entries in its own order.
        let built = serde_json::json!([
            {"drvPath": "/nix/store/d-x.drv", "outputs": {"out": "/nix/store/d-out", "dev": "/nix/store/d-dev"}},
            "/nix/store/c-src",
            {"drvPath": "/nix/store/b-hello.drv", "outputs": {"out": "/nix/store/b-out"}},
        ]);
        let paths = resolve_built(&installables, &built).unwrap();
        assert_eq!(paths["web"], ["/nix/store/b-out", "/nix/store/c-src"]);
        assert_eq!(paths["multi"], ["/nix/store/d-dev", "/nix/store/d-out"]);
        assert!(paths["plain"].is_empty());

        let unbuilt: BTreeMap<String, Vec<String>> =
            [("x".to_string(), vec!["/nix/store/e.drv^out".to_string()])].into();
        assert!(resolve_built(&unbuilt, &built).is_err());
    }

    /// Evaluate the installables expression against a real (non-flake)
    /// fleet value. Skipped without nix.
    #[tokio::test]
    async fn installables_follow_string_context() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("page.html");
        std::fs::write(&src, "hi").unwrap();
        let expr = format!(
            r#"let drv = derivation {{ name = "svc"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo > $out" ]; }};
               fleet = {{ services = {{
                 web = {{ command = "${{drv}}/bin/web"; environment.PAGE = "${{{src}}}"; }};
                 bare = {{ command = "/bin/true"; }};
               }}; }};
            in ({SERVICE_INSTALLABLES}) fleet"#,
            src = src.display()
        );
        let Ok(out) = tokio::process::Command::new("nix-instantiate")
            .args(["--eval", "--strict", "--json", "--expr", &expr])
            .output()
            .await
        else {
            return;
        };
        if !out.status.success() {
            eprintln!("skipping: {}", String::from_utf8_lossy(&out.stderr));
            return;
        }
        let map: BTreeMap<String, Vec<String>> = serde_json::from_slice(&out.stdout).unwrap();
        assert!(map["bare"].is_empty());
        let web = &map["web"];
        assert_eq!(web.len(), 2, "{web:?}");
        assert!(web.iter().any(|i| i.ends_with("-svc.drv^out")), "{web:?}");
        assert!(web.iter().any(|i| i.ends_with("-page.html")), "{web:?}");
    }

    #[test]
    fn default_options_have_no_passthrough() {
        let opts = NixOptions::default();
        assert!(opts.option_args().is_empty());
        assert_eq!(opts.eval_timeout, DEFAULT_EVAL_TIMEOUT);
    }

    #[test]
    fn parse_options_parses_pairs() {
        let parsed = parse_options("substituters=https://c.example.org;trusted-public-keys=k:AA==");
        assert_eq!(
            parsed,
            vec![
                (
                    "substituters".to_string(),
                    "https://c.example.org".to_string()
                ),
                ("trusted-public-keys".to_string(), "k:AA==".to_string()),
            ]
        );
    }

    #[test]
    fn parse_options_trims_and_skips_malformed() {
        // Whitespace is trimmed; entries without '=' or with an empty name are
        // dropped rather than producing garbage options.
        let parsed = parse_options(" a = 1 ;bad;=novalue;b=2");
        assert_eq!(
            parsed,
            vec![
                ("a".to_string(), "1".to_string()),
                ("b".to_string(), "2".to_string()),
            ]
        );
    }

    #[test]
    fn parse_options_empty_is_empty() {
        assert!(parse_options("").is_empty());
    }

    #[test]
    fn option_args_renders_repeated_option_flags() {
        let opts = NixOptions {
            options: vec![
                ("substituters".to_string(), "https://c".to_string()),
                ("cores".to_string(), "4".to_string()),
            ],
            ..Default::default()
        };
        assert_eq!(
            opts.option_args(),
            vec![
                "--option",
                "substituters",
                "https://c",
                "--option",
                "cores",
                "4"
            ]
        );
    }
}
