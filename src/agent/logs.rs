use tokio::process::Command;

/// `--unit` arguments for a service's main unit and its sidecars' units.
fn unit_args(service_name: &str) -> Vec<String> {
    let mut args = vec![
        "--unit".to_string(),
        format!("ekafleet-{service_name}.service"),
    ];
    // A pattern only for a plain name, so it matches only this service's
    // sidecars.
    if super::supervisor::is_service_name(service_name) {
        args.push("--unit".to_string());
        args.push(super::supervisor::sidecar_unit_name(service_name, "*"));
    }
    args
}

/// Stream logs from a service's systemd journal in real-time.
/// Returns a child process whose stdout produces journal lines.
pub async fn stream_journal(
    service_name: &str,
    lines: u32,
    follow: bool,
) -> Result<tokio::process::Child, std::io::Error> {
    let mut args = unit_args(service_name);
    args.extend([
        "--output".to_string(),
        "short-iso".to_string(),
        format!("--lines={lines}"),
    ]);

    if follow {
        args.push("--follow".to_string());
    }

    let child = Command::new("journalctl")
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;

    Ok(child)
}

/// Read recent log lines from a service (non-streaming).
pub async fn read_logs(service_name: &str, lines: u32) -> Result<String, std::io::Error> {
    let output = Command::new("journalctl")
        .args(unit_args(service_name))
        .args([
            "--output",
            "short-iso",
            &format!("--lines={lines}"),
            "--no-pager",
        ])
        .output()
        .await?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(std::io::Error::other(format!(
            "journalctl failed: {}",
            stderr.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_include_only_the_services_own_sidecars() {
        assert_eq!(
            unit_args("web"),
            [
                "--unit",
                "ekafleet-web.service",
                "--unit",
                "ekafleet-web@*.service"
            ]
        );
        assert_eq!(unit_args("*"), ["--unit", "ekafleet-*.service"]);
    }
}
