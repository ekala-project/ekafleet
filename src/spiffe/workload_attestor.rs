/// Workload attestor for the SPIFFE Workload API.
///
/// Maps a connecting process (identified by PID from Unix socket peer credentials)
/// to an ekafleet service name. This allows the Workload API to determine which
/// SVID to serve to a given caller.
///
/// Attestation is **cgroup-based only**. The service name is derived from the
/// process's systemd cgroup membership (`/proc/<pid>/cgroup`), which is set by
/// the kernel when the supervisor launches the unit and cannot be forged by the
/// workload itself.
///
/// A previous version also honored an `EKAFLEET_SERVICE` environment variable as
/// a fallback. That was removed because a process can set any environment
/// variable it likes, so it could claim to be any service and be issued that
/// service's SVID — a privilege-escalation / identity-spoofing hole. Environment
/// is an attacker-controlled input and must never be used as an identity source.
///
/// Determine which ekafleet service a PID belongs to.
/// Returns None if the PID is not part of any managed service.
pub async fn attest_pid(pid: u32) -> Option<String> {
    let cgroup_path = format!("/proc/{pid}/cgroup");
    let content = tokio::fs::read_to_string(&cgroup_path).await.ok()?;
    attest_from_cgroup_content(&content)
}

/// Extract the ekafleet service name from the contents of `/proc/<pid>/cgroup`.
///
/// The unit is expected to appear as a full path segment named
/// `ekafleet-<name>.service` (as written by the supervisor), e.g.
/// `0::/system.slice/ekafleet-web.service`. Matching on a path segment (rather
/// than a loose substring) avoids being fooled by an unrelated path component
/// that merely contains the text `ekafleet-`.
///
/// A sidecar runs as `ekafleet-<name>@<sidecar>.service` (in the service's
/// slice) and attests as its service, `<name>`, never as anything else.
/// Service names cannot contain '@', so no unit name of one service reads
/// as another's. The first `ekafleet-*.service` segment decides: a malformed
/// one attests as nothing rather than letting a deeper segment (a cgroup a
/// workload made below its own) decide.
fn attest_from_cgroup_content(content: &str) -> Option<String> {
    for line in content.lines() {
        // Cgroup v2: "0::/system.slice/ekafleet-myapp.service"
        // Cgroup v1: "1:name=systemd:/system.slice/ekafleet-myapp.service"
        // The path is the last ':'-separated field.
        let path = line.rsplit(':').next().unwrap_or(line);
        for segment in path.split('/') {
            if let Some(unit) = segment
                .strip_prefix("ekafleet-")
                .and_then(|s| s.strip_suffix(".service"))
                && !unit.is_empty()
            {
                return service_of_unit(unit);
            }
        }
    }

    None
}

/// The service a unit name (between `ekafleet-` and `.service`) runs:
/// the name itself, or for a sidecar `<service>@<sidecar>`, the service.
fn service_of_unit(unit: &str) -> Option<String> {
    match unit.split_once('@') {
        None => Some(unit.to_string()),
        Some((service, sidecar)) if !service.is_empty() && crate::config::is_dns_label(sidecar) => {
            Some(service.to_string())
        }
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cgroup_v2_line() {
        let content = "0::/system.slice/ekafleet-web-server.service";
        assert_eq!(
            attest_from_cgroup_content(content),
            Some("web-server".to_string())
        );
    }

    #[test]
    fn parse_cgroup_v1_line() {
        let content = "1:name=systemd:/system.slice/ekafleet-api.service";
        assert_eq!(attest_from_cgroup_content(content), Some("api".to_string()));
    }

    #[test]
    fn nested_slice_path_is_parsed() {
        let content = "0::/system.slice/some.slice/ekafleet-db.service";
        assert_eq!(attest_from_cgroup_content(content), Some("db".to_string()));
    }

    #[test]
    fn unrelated_cgroup_returns_none() {
        let content = "0::/user.slice/user-1000.slice/session-3.scope";
        assert_eq!(attest_from_cgroup_content(content), None);
    }

    #[test]
    fn substring_match_does_not_forge_identity() {
        // A path component that merely contains "ekafleet-" as a substring but
        // is not a distinct `ekafleet-<name>.service` segment must not match,
        // so an unprivileged process cannot craft a cgroup-looking path to
        // impersonate a service.
        let content = "0::/system.slice/notekafleet-evil.service.d/foo";
        assert_eq!(attest_from_cgroup_content(content), None);
    }

    #[test]
    fn sidecars_attest_as_their_service() {
        let content = "0::/system.slice/system-ekafleet.slice/system-ekafleet-web.slice/ekafleet-web@log-shipper.service";
        assert_eq!(attest_from_cgroup_content(content), Some("web".to_string()));
        // The main unit in the same slice.
        let content =
            "0::/system.slice/system-ekafleet.slice/system-ekafleet-web.slice/ekafleet-web.service";
        assert_eq!(attest_from_cgroup_content(content), Some("web".to_string()));
        // Escaped slice names are not units.
        let content = "0::/system.slice/system-ekafleet.slice/system-ekafleet-my\\x2dapi.slice/ekafleet-my-api@proxy.service";
        assert_eq!(
            attest_from_cgroup_content(content),
            Some("my-api".to_string())
        );
    }

    #[test]
    fn malformed_sidecar_units_attest_as_nothing() {
        for unit in [
            "ekafleet-@proxy.service",
            "ekafleet-web@.service",
            "ekafleet-web@Proxy.service",
            "ekafleet-web@a@b.service",
            "ekafleet-web@x.y.service",
        ] {
            let content = format!("0::/system.slice/{unit}");
            assert_eq!(attest_from_cgroup_content(&content), None, "{unit}");
            // Not even with a well-formed unit below it.
            let nested = format!("0::/system.slice/{unit}/ekafleet-db.service");
            assert_eq!(attest_from_cgroup_content(&nested), None, "{unit}");
        }
    }

    #[test]
    fn a_cgroup_below_a_sidecar_keeps_its_service() {
        // A workload that makes a cgroup named like another service's unit
        // below its own still attests as its own service.
        let content = "0::/system.slice/system-ekafleet.slice/system-ekafleet-web.slice/ekafleet-web@proxy.service/ekafleet-db.service";
        assert_eq!(attest_from_cgroup_content(content), Some("web".to_string()));
    }

    #[tokio::test]
    async fn unknown_pid_returns_none() {
        // PID 999999999 should not exist
        let result = attest_pid(999999999).await;
        assert!(result.is_none());
    }
}
