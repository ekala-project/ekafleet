//! Claim → role and namespace mappings for OIDC sign-ins.
//!
//! A mapping is written `CLAIM=VALUE:ROLE[@NAMESPACE]`, e.g.
//! `groups=fleet-admins:admin` or `groups=team-a:operator@team-a`. It
//! matches an ID token whose claim `CLAIM` is `VALUE`, or is a list holding
//! `VALUE`. The claim is looked up by its exact name first, then as a
//! dotted path into nested objects (`realm_access.roles`). Mappings are
//! tried in order and the first that matches decides; a token none
//! matches is refused.

use serde_json::{Map, Value};

use crate::server::rbac::Role;

use super::OidcError;

/// One claim → role (and namespace) rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleMapping {
    pub claim: String,
    pub value: String,
    pub role: Role,
    /// The namespace the minted token is bound to; `None` is fleet-wide.
    pub namespace: Option<String>,
}

impl std::str::FromStr for RoleMapping {
    type Err = OidcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = |why: &str| {
            OidcError::Config(format!(
                "role mapping {s:?}: {why} (expected CLAIM=VALUE:ROLE[@NAMESPACE])"
            ))
        };
        // The role and namespace contain no ':', the claim name no '='.
        let (claim_value, grant) = s.rsplit_once(':').ok_or_else(|| bad("no role"))?;
        let (claim, value) = claim_value
            .split_once('=')
            .ok_or_else(|| bad("no claim value"))?;
        let (role, namespace) = match grant.split_once('@') {
            Some((role, ns)) => (role, Some(ns)),
            None => (grant, None),
        };
        let claim = claim.trim();
        if claim.is_empty() {
            return Err(bad("no claim name"));
        }
        if value.is_empty() {
            return Err(bad("no claim value"));
        }
        let role = match role.trim() {
            "admin" => Role::Admin,
            "operator" => Role::Operator,
            "viewer" => Role::Viewer,
            _ => return Err(bad("the role must be admin, operator or viewer")),
        };
        let namespace = match namespace.map(str::trim) {
            Some(ns) => {
                crate::config::validate_namespace_name(ns).map_err(|e| bad(&e))?;
                Some(ns.to_string())
            }
            None => None,
        };
        Ok(Self {
            claim: claim.to_string(),
            value: value.to_string(),
            role,
            namespace,
        })
    }
}

impl std::fmt::Display for RoleMapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}={}:{}",
            self.claim,
            self.value,
            format!("{:?}", self.role).to_lowercase()
        )?;
        if let Some(ns) = &self.namespace {
            write!(f, "@{ns}")?;
        }
        Ok(())
    }
}

/// The claim `name`: by exact name, else as a dotted path.
fn claim<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(value) = claims.get(name) {
        return Some(value);
    }
    let mut parts = name.split('.');
    let mut value = claims.get(parts.next()?)?;
    for part in parts {
        value = value.as_object()?.get(part)?;
    }
    Some(value)
}

fn matches(value: &Value, wanted: &str) -> bool {
    match value {
        Value::String(s) => s == wanted,
        Value::Bool(b) => b.to_string() == wanted,
        Value::Number(n) => n.to_string() == wanted,
        Value::Array(items) => items.iter().any(|item| match item {
            Value::Array(_) | Value::Object(_) => false,
            item => matches(item, wanted),
        }),
        Value::Null | Value::Object(_) => false,
    }
}

impl RoleMapping {
    /// Whether this mapping matches `claims`. An `email` mapping never
    /// matches an address the provider says is unverified.
    pub fn matches(&self, claims: &Map<String, Value>) -> bool {
        if self.claim == "email" && claims.get("email_verified") == Some(&Value::Bool(false)) {
            return false;
        }
        claim(claims, &self.claim).is_some_and(|value| matches(value, &self.value))
    }
}

/// The first of `mappings` that matches `claims`.
pub fn first_match<'a>(
    mappings: &'a [RoleMapping],
    claims: &Map<String, Value>,
) -> Option<&'a RoleMapping> {
    mappings.iter().find(|m| m.matches(claims))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn claims(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn mappings_parse_and_print() {
        let m: RoleMapping = "groups=team-a:operator@team-a".parse().unwrap();
        assert_eq!(m.claim, "groups");
        assert_eq!(m.value, "team-a");
        assert_eq!(m.role, Role::Operator);
        assert_eq!(m.namespace.as_deref(), Some("team-a"));
        assert_eq!(m.to_string(), "groups=team-a:operator@team-a");

        // Values may hold ':' and '@'; claim names may be URLs.
        let m: RoleMapping = "email=alice@example.com:admin".parse().unwrap();
        assert_eq!(m.value, "alice@example.com");
        assert_eq!(m.namespace, None);
        let m: RoleMapping = "https://example.com/roles=urn:fleet:ops:viewer"
            .parse()
            .unwrap();
        assert_eq!(m.claim, "https://example.com/roles");
        assert_eq!(m.value, "urn:fleet:ops");
        assert_eq!(m.role, Role::Viewer);

        for bad in [
            "groups=ops",
            "groups:admin",
            "=ops:admin",
            "groups=:admin",
            "groups=ops:root",
            "groups=ops:agent",
            "groups=ops:workload",
            "groups=ops:admin@",
            "groups=ops:admin@Not_A_Namespace",
        ] {
            assert!(bad.parse::<RoleMapping>().is_err(), "{bad}");
        }
    }

    #[test]
    fn claims_map_to_the_first_matching_role() {
        let mappings: Vec<RoleMapping> = [
            "sub=root-user:admin",
            "groups=platform:operator",
            "groups=team-a:operator@team-a",
            "realm_access.roles=auditor:viewer",
            "email_verified=true:viewer@public",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let pick = |c: Value| first_match(&mappings, &claims(c)).map(|m| m.to_string());
        assert_eq!(
            pick(json!({"sub": "root-user", "groups": ["team-a"]})).as_deref(),
            Some("sub=root-user:admin")
        );
        // The first match wins, in order.
        assert_eq!(
            pick(json!({"sub": "u", "groups": ["team-a", "platform"]})).as_deref(),
            Some("groups=platform:operator")
        );
        assert_eq!(
            pick(json!({"sub": "u", "groups": ["team-a"]})).as_deref(),
            Some("groups=team-a:operator@team-a")
        );
        // A single string claim and a nested path.
        assert_eq!(
            pick(json!({"sub": "u", "groups": "team-a"})).as_deref(),
            Some("groups=team-a:operator@team-a")
        );
        assert_eq!(
            pick(json!({"sub": "u", "realm_access": {"roles": ["auditor"]}})).as_deref(),
            Some("realm_access.roles=auditor:viewer")
        );
        // Booleans compare by their JSON text.
        assert_eq!(
            pick(json!({"sub": "u", "email_verified": true})).as_deref(),
            Some("email_verified=true:viewer@public")
        );
        // Nothing matches: refused.
        assert_eq!(
            pick(json!({"sub": "u", "groups": ["TEAM-A", "team"]})),
            None
        );
        assert_eq!(pick(json!({"sub": "u", "groups": [["team-a"]]})), None);
        assert_eq!(pick(json!({"sub": "u", "groups": {"team-a": true}})), None);
    }

    #[test]
    fn unverified_emails_never_match() {
        let m: RoleMapping = "email=alice@example.com:admin".parse().unwrap();
        assert!(m.matches(&claims(json!({"email": "alice@example.com"}))));
        assert!(m.matches(&claims(
            json!({"email": "alice@example.com", "email_verified": true})
        )));
        assert!(!m.matches(&claims(
            json!({"email": "alice@example.com", "email_verified": false})
        )));
    }
}
