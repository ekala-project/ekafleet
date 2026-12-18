//! CLI integration tests for the ekafleet binary.
//!
//! Tests all subcommands: argument parsing, help output, token generation,
//! and error handling for missing/invalid arguments.

use assert_cmd::Command;
use predicates::prelude::*;

fn ekafleet() -> Command {
    Command::cargo_bin("ekafleet").unwrap()
}

// ─── Top-level CLI ──────────────────────────────────────────────────

#[test]
fn no_args_shows_help() {
    ekafleet()
        .assert()
        .failure()
        .stderr(predicate::str::contains("Usage"));
}

#[test]
fn help_flag() {
    ekafleet()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Unified fleet management for ekaos",
        ));
}

#[test]
fn invalid_subcommand() {
    ekafleet()
        .arg("nonexistent")
        .assert()
        .failure()
        .stderr(predicate::str::contains("unrecognized subcommand"));
}

// ─── Token subcommand ───────────────────────────────────────────────

#[test]
fn token_create_outputs_hex_token() {
    let output = ekafleet().args(["token", "create"]).assert().success();

    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let token = stdout.trim();

    // Must be 64 hex characters (256 bits)
    assert_eq!(token.len(), 64, "token must be 64 hex chars");
    assert!(
        token.chars().all(|c| c.is_ascii_hexdigit()),
        "token must be hex: {token}"
    );
}

#[test]
fn token_create_generates_unique_tokens() {
    let get_token = || {
        let output = ekafleet().args(["token", "create"]).output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };

    let t1 = get_token();
    let t2 = get_token();
    let t3 = get_token();

    assert_ne!(t1, t2, "tokens must be unique");
    assert_ne!(t2, t3, "tokens must be unique");
    assert_ne!(t1, t3, "tokens must be unique");
}

#[test]
fn token_create_with_type_flag() {
    ekafleet()
        .args(["token", "create", "--type", "server"])
        .assert()
        .success()
        .stdout(predicate::str::is_match("[0-9a-f]{64}").unwrap());
}

#[test]
fn token_help() {
    ekafleet()
        .args(["token", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Generate join token"));
}

// ─── Server subcommand ──────────────────────────────────────────────

#[test]
fn server_requires_token() {
    ekafleet()
        .args(["server"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--token"));
}

#[test]
fn server_help() {
    ekafleet()
        .args(["server", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("--listen")
                .and(predicate::str::contains("--token"))
                .and(predicate::str::contains("--data-dir"))
                .and(predicate::str::contains("--http-listen"))
                .and(predicate::str::contains("--peers")),
        );
}

#[test]
fn server_accepts_token_via_env() {
    // This will fail to start because it will try to bind,
    // but it should get past argument parsing
    let result = ekafleet()
        .args([
            "server",
            "--listen",
            "127.0.0.1:0",
            "--http-listen",
            "127.0.0.1:0",
        ])
        .env("EKAFLEET_TOKEN", "test-token-value")
        .timeout(std::time::Duration::from_secs(3))
        .ok();

    // If it times out, the server started (which means token was accepted from env).
    // If it fails, it should NOT be due to missing --token.
    if let Err(e) = result {
        let stderr = String::from_utf8_lossy(&e.as_output().unwrap().stderr);
        assert!(
            !stderr.contains("--token"),
            "should accept token from EKAFLEET_TOKEN env"
        );
    }
}

#[test]
fn server_refuses_an_eviction_timeout_below_the_minimum() {
    for args in [vec!["--node-eviction-timeout", "10"], vec![]] {
        let mut cmd = ekafleet();
        cmd.args(["server", "--token", "t"]).args(&args);
        if args.is_empty() {
            cmd.env("EKAFLEET_NODE_EVICTION_TIMEOUT", "29");
        }
        cmd.assert()
            .failure()
            .stderr(predicate::str::contains("--node-eviction-timeout"));
    }
}

// ─── Agent subcommand ───────────────────────────────────────────────

#[test]
fn agent_requires_join_and_token() {
    ekafleet()
        .args(["agent"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--join").or(predicate::str::contains("--token")));
}

#[test]
fn agent_help() {
    ekafleet()
        .args(["agent", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("--join")
                .and(predicate::str::contains("--token"))
                .and(predicate::str::contains("--data-dir"))
                .and(predicate::str::contains("--ca-cert")),
        );
}

#[test]
fn agent_rejects_invalid_server_address() {
    let dir = tempfile::tempdir().unwrap();
    ekafleet()
        .args([
            "agent",
            "--join",
            "not-a-valid-address",
            "--token",
            "some-token",
            "--data-dir",
            dir.path().to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid server address"));
}

#[test]
fn agent_rejects_missing_ca_cert_file() {
    let dir = tempfile::tempdir().unwrap();
    ekafleet()
        .args([
            "agent",
            "--join",
            "127.0.0.1:7400",
            "--token",
            "tok",
            "--data-dir",
            dir.path().to_str().unwrap(),
            "--ca-cert",
            "/nonexistent/path/ca.pem",
        ])
        .assert()
        .failure();
}

// ─── Plan subcommand ────────────────────────────────────────────────

#[test]
fn plan_help() {
    ekafleet()
        .args(["plan", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--flake").and(predicate::str::contains("--server")));
}

#[test]
fn plan_fails_without_server() {
    // Plan now tries to connect to the gRPC server
    ekafleet().args(["plan"]).assert().failure();
}

// ─── Apply subcommand ───────────────────────────────────────────────

#[test]
fn apply_help() {
    ekafleet()
        .args(["apply", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("--flake")
                .and(predicate::str::contains("--auto-approve"))
                .and(predicate::str::contains("--follow"))
                .and(predicate::str::contains("--server")),
        );
}

#[test]
fn apply_fails_without_server() {
    ekafleet().args(["apply"]).assert().failure();
}

#[test]
fn apply_checks_the_watch_interval_before_connecting() {
    for (interval, problem) in [
        ("10s", "between 30s and 24h"),
        ("2d", "between 30s and 24h"),
        ("soon", "invalid duration"),
    ] {
        ekafleet()
            .args([
                "apply",
                "--auto-approve",
                "--server",
                "127.0.0.1:1",
                "--watch-flake",
                interval,
            ])
            .assert()
            .failure()
            .stderr(predicate::str::contains(problem));
    }
}

#[test]
fn flake_watch_subcommands_exist() {
    for action in ["show", "stop", "check"] {
        ekafleet()
            .args(["flake-watch", action, "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("--server"));
    }
}

// ─── Status subcommand ──────────────────────────────────────────────

#[test]
fn status_help() {
    ekafleet()
        .args(["status", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--server"));
}

#[test]
fn status_fails_without_server() {
    ekafleet().args(["status"]).assert().failure();
}

// ─── Drift subcommand ───────────────────────────────────────────────

#[test]
fn drift_help() {
    ekafleet()
        .args(["drift", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--server"));
}

#[test]
fn drift_fails_without_server() {
    ekafleet().args(["drift"]).assert().failure();
}

// ─── Rollback subcommand ────────────────────────────────────────────

#[test]
fn rollback_help() {
    ekafleet()
        .args(["rollback", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("--to")
                .and(predicate::str::contains("--server"))
                .and(predicate::str::contains("--all").not()),
        );
}

#[test]
fn rollback_takes_a_revision_not_a_machine() {
    ekafleet()
        .args(["rollback", "node-1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unexpected argument"));
}

#[test]
fn history_help() {
    ekafleet()
        .args(["history", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--server"));
}

// ─── Capacity subcommand ────────────────────────────────────────────

#[test]
fn capacity_help() {
    ekafleet()
        .args(["capacity", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--server"));
}

#[test]
fn capacity_fails_without_server() {
    ekafleet().args(["capacity"]).assert().failure();
}

// ─── Services subcommand ────────────────────────────────────────────

#[test]
fn services_help() {
    ekafleet()
        .args(["services", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--server"));
}

#[test]
fn services_fails_without_server() {
    ekafleet().args(["services"]).assert().failure();
}

// ─── Drain subcommand ───────────────────────────────────────────────

#[test]
fn drain_requires_machine_arg() {
    ekafleet()
        .args(["drain"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("<MACHINE>").or(predicate::str::contains("machine")));
}

#[test]
fn drain_help() {
    ekafleet()
        .args(["drain", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<MACHINE>").and(predicate::str::contains("--server")));
}

#[test]
fn drain_fails_without_server() {
    ekafleet().args(["drain", "node-1"]).assert().failure();
}

// ─── Node revoke ────────────────────────────────────────────────────

#[test]
fn node_revoke_requires_a_node() {
    ekafleet()
        .args(["node", "revoke"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("<NODE>"));
}

#[test]
fn node_revoke_help() {
    ekafleet()
        .args(["node", "revoke", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<NODE>").and(predicate::str::contains("--reason")));
}

#[test]
fn node_revoke_fails_without_server() {
    ekafleet()
        .args(["node", "revoke", "node-1", "--server", "127.0.0.1:1"])
        .assert()
        .failure();
}

// ─── Single sign-on and ACL tokens ──────────────────────────────────

#[test]
fn login_help() {
    ekafleet()
        .args(["login", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("--browser")
                .and(predicate::str::contains("--no-open"))
                .and(predicate::str::contains("--oidc-ca-cert")),
        );
}

#[test]
fn login_needs_tls_to_the_server() {
    let dir = tempfile::tempdir().unwrap();
    with_config(&dir.path().join("config.json"))
        .args(["login", "--server", "127.0.0.1:1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("needs TLS"));
    // Nothing was saved.
    assert!(!dir.path().join("config.json").exists());
}

#[test]
fn login_no_open_needs_browser() {
    ekafleet()
        .args(["login", "--no-open"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--browser"));
}

#[test]
fn server_help_shows_oidc_settings() {
    ekafleet()
        .args(["server", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Single sign-on (OIDC)")
                .and(predicate::str::contains("--oidc-issuer"))
                .and(predicate::str::contains("--oidc-role-mapping")),
        );
}

#[test]
fn server_oidc_issuer_needs_a_client_id() {
    ekafleet()
        .args([
            "server",
            "--token",
            "t",
            "--oidc-issuer",
            "https://idp.example",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--oidc-client-id"));
}

#[test]
fn server_refuses_bad_oidc_settings_before_starting() {
    let dir = tempfile::tempdir().unwrap();
    let server = |extra: &[&str]| {
        let mut cmd = ekafleet();
        cmd.args(["server", "--token", "t", "--data-dir"])
            .arg(dir.path().join("data"))
            .args(["--listen", "127.0.0.1:0", "--http-listen", "127.0.0.1:0"])
            .args(["--oidc-client-id", "ekafleet"])
            .args(extra)
            .env_remove("EKAFLEET_OIDC_ROLE_MAPPINGS")
            .timeout(std::time::Duration::from_secs(30));
        cmd
    };
    server(&[
        "--oidc-issuer",
        "http://idp.example",
        "--oidc-role-mapping",
        "groups=ops:admin",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("https"));
    server(&[
        "--oidc-issuer",
        "https://idp.example",
        "--oidc-role-mapping",
        "groups=ops:root",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("admin, operator or viewer"));
    server(&[
        "--oidc-issuer",
        "https://idp.example",
        "--oidc-role-mapping",
        "groups=ops:admin",
        "--oidc-token-ttl",
        "30d",
    ])
    .assert()
    .failure()
    .stderr(predicate::str::contains("ttl").or(predicate::str::contains("TTL")));
    // Nothing was started.
    assert!(!dir.path().join("data/ca-cert.pem").exists());
}

#[test]
fn acl_token_revoke_takes_a_token_or_an_id() {
    ekafleet()
        .args(["acl", "token", "revoke"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("<TOKEN>"));
    ekafleet()
        .args(["acl", "token", "revoke", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--id"));
    ekafleet()
        .args([
            "acl",
            "token",
            "revoke",
            "secret",
            "--id",
            "token:000000000000",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn acl_token_revoke_keeps_the_global_token_flag() {
    // The token being revoked must not shadow the caller's `--token`.
    let dir = tempfile::tempdir().unwrap();
    with_config(&dir.path().join("config.json"))
        .args(["acl", "token", "revoke", "--id", "token:000000000000"])
        .args(["--token", "admin", "--server", "127.0.0.1:1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unexpected argument").not());
}

// ─── Scale subcommand ───────────────────────────────────────────────

#[test]
fn scale_requires_service_and_count() {
    ekafleet().args(["scale"]).assert().failure();
}

#[test]
fn scale_help() {
    ekafleet()
        .args(["scale", "--help"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("<SERVICE>")
                .and(predicate::str::contains("<COUNT>"))
                .and(predicate::str::contains("--server")),
        );
}

#[test]
fn scale_fails_without_server() {
    ekafleet().args(["scale", "web", "3"]).assert().failure();
}

// ─── Logs subcommand ────────────────────────────────────────────────

#[test]
fn logs_requires_service() {
    ekafleet().args(["logs"]).assert().failure();
}

#[test]
fn logs_help() {
    ekafleet()
        .args(["logs", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<SERVICE>").and(predicate::str::contains("--server")));
}

#[test]
fn logs_fails_without_server() {
    ekafleet().args(["logs", "web"]).assert().failure();
}

// ─── Transit subcommand ─────────────────────────────────────────────

#[test]
fn transit_key_delete_needs_confirmation() {
    ekafleet()
        .args(["transit", "key", "delete", "orders"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("pass --yes"));
}

#[test]
fn transit_cert_needs_its_key() {
    ekafleet()
        .args(["transit", "encrypt", "orders", "--cert", "svid.pem"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--key-file"));
}

// ─── Client contexts ────────────────────────────────────────────────

/// `ekafleet` with its config file at `config` and no connection settings
/// from the environment.
fn with_config(config: &std::path::Path) -> Command {
    let mut cmd = ekafleet();
    cmd.env("EKAFLEET_CONFIG", config);
    for var in [
        "EKAFLEET_CONTEXT",
        "EKAFLEET_SERVER",
        "EKAFLEET_TOKEN",
        "EKAFLEET_CA_CERT",
        "EKAFLEET_NAMESPACE",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn show(config: &std::path::Path, args: &[&str]) -> serde_json::Value {
    let out = with_config(config)
        .args(args)
        .args(["context", "show", "-o", "json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn contexts_are_set_used_and_deleted() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("ekafleet/config.json");
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, "prod-token\n").unwrap();

    with_config(&config)
        .current_dir(dir.path())
        .args(["context", "set", "prod", "--server", "prod:7400"])
        .args([
            "--ca-cert",
            "ca.pem",
            "--namespace",
            "team-a",
            "--token-file",
        ])
        .arg(&token_file)
        .assert()
        .success()
        .stdout(predicate::str::contains("Created context prod"));
    // It may hold a token: the owner's only.
    let mode = std::fs::metadata(&config).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let file: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
    assert_eq!(file["contexts"]["prod"]["token"], "prod-token");
    // The CA path is stored absolute, to work from any directory.
    assert_eq!(
        file["contexts"]["prod"]["caCert"],
        dir.path().join("ca.pem").display().to_string()
    );

    // Set does not select it; use does.
    assert_eq!(show(&config, &[])["server"], "127.0.0.1:7400");
    with_config(&config)
        .args(["context", "use", "prod"])
        .assert()
        .success();
    let shown = show(&config, &[]);
    assert_eq!(shown["server"], "prod:7400");
    assert_eq!(shown["namespace"], "team-a");
    assert_eq!(shown["tokenConfigured"], true);

    // Updating keeps the fields not given.
    with_config(&config)
        .args(["context", "set", "prod", "--server", "prod2:7400"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Updated context prod"));
    assert_eq!(show(&config, &[])["namespace"], "team-a");

    // An explicit --server wins, even when it is the built-in default.
    assert_eq!(
        show(&config, &["--server", "127.0.0.1:7400"])["server"],
        "127.0.0.1:7400"
    );

    with_config(&config)
        .args(["context", "use", "staging"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no context named \"staging\""));
    with_config(&config)
        .args([
            "context",
            "set",
            "staging",
            "--server",
            "staging:7400",
            "--use",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("now current"));
    with_config(&config)
        .args(["context", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("  prod\n* staging\n"));
    with_config(&config)
        .args(["context", "delete", "staging"])
        .assert()
        .success();
    assert_eq!(show(&config, &[])["server"], "127.0.0.1:7400");
}

#[test]
fn context_set_takes_a_token_or_a_token_file() {
    let dir = tempfile::tempdir().unwrap();
    with_config(&dir.path().join("config.json"))
        .args([
            "context",
            "set",
            "prod",
            "--token",
            "t",
            "--token-file",
            "f",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn subcommands_take_the_global_server_flag() {
    // After the subcommand, as before: `--server` is a global flag.
    ekafleet()
        .args(["status", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--server"));
}

#[test]
fn token_create_checks_the_host_key_before_connecting() {
    // Nothing listens on port 1: the key is checked first.
    ekafleet()
        .args(["token", "create", "--type", "agent", "--node", "web-1"])
        .args([
            "--server",
            "127.0.0.1:1",
            "--host-key",
            "ssh-rsa AAAAB3NzaC1yc2E",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not an ssh-ed25519 public key"));
    ekafleet()
        .args(["token", "create", "--type", "agent", "--node", "web-1"])
        .args(["--server", "127.0.0.1:1", "--host-key", "/nonexistent.pub"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("read /nonexistent.pub"));
    ekafleet()
        .args(["token", "create", "--node", "web-1", "--host-key", "x"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("only apply to --type agent"));
}
