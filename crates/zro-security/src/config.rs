use std::fs;
use std::path::Path;

use crate::rbac::{SecurityConfigError, SecurityPolicy, TenantId, TenantPolicy};

#[derive(Default)]
struct RawTenant {
    id: Option<TenantId>,
    name: Option<String>,
    token: Option<String>,
    allow_pub: Vec<String>,
    allow_sub: Vec<String>,
    max_msgs_per_sec: u64,
    max_bytes_per_sec: u64,
    start_line: usize,
}

impl RawTenant {
    fn finish(self) -> Result<TenantPolicy, SecurityConfigError> {
        let tenant_id = self.id.ok_or_else(|| SecurityConfigError::ParseError {
            line: self.start_line,
            message: "tenant section missing required field `id`".into(),
        })?;
        let name = self.name.ok_or_else(|| SecurityConfigError::ParseError {
            line: self.start_line,
            message: "tenant section missing required field `name`".into(),
        })?;
        let token = self.token.ok_or_else(|| SecurityConfigError::ParseError {
            line: self.start_line,
            message: "tenant section missing required field `token`".into(),
        })?;
        Ok(TenantPolicy {
            tenant_id,
            name,
            token,
            allow_pub: self.allow_pub,
            allow_sub: self.allow_sub,
            max_msgs_per_sec: self.max_msgs_per_sec,
            max_bytes_per_sec: self.max_bytes_per_sec,
        })
    }
}

/// Strip `#` comment outside of double-quoted strings.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_string(s: &str, line: usize) -> Result<String, SecurityConfigError> {
    let s = s.trim();
    if !s.starts_with('"') || !s.ends_with('"') || s.len() < 2 {
        return Err(SecurityConfigError::ParseError {
            line,
            message: format!("expected double-quoted string, got: {s}"),
        });
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    return Err(SecurityConfigError::ParseError {
                        line,
                        message: format!("unsupported escape sequence `\\{other}`"),
                    });
                }
                None => {
                    return Err(SecurityConfigError::ParseError {
                        line,
                        message: "unterminated escape sequence in string".into(),
                    });
                }
            }
        } else if ch == '"' {
            return Err(SecurityConfigError::ParseError {
                line,
                message: "unescaped quote inside string literal".into(),
            });
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_string_array(s: &str, line: usize) -> Result<Vec<String>, SecurityConfigError> {
    let s = s.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return Err(SecurityConfigError::ParseError {
            line,
            message: format!("expected array `[...]`, got: {s}"),
        });
    }
    let inner = s[1..s.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut items = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let elem = inner[start..idx].trim();
                if !elem.is_empty() {
                    items.push(parse_quoted_string(elem, line)?);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err(SecurityConfigError::ParseError {
            line,
            message: "unterminated string in array".into(),
        });
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_quoted_string(tail, line)?);
    }
    Ok(items)
}

fn parse_u64(s: &str, line: usize) -> Result<u64, SecurityConfigError> {
    let cleaned: String = s.trim().chars().filter(|&c| c != '_').collect();
    cleaned
        .parse::<u64>()
        .map_err(|_| SecurityConfigError::ParseError {
            line,
            message: format!("expected unsigned integer, got: {s}"),
        })
}

fn parse_u32(s: &str, line: usize) -> Result<u32, SecurityConfigError> {
    let v = parse_u64(s, line)?;
    u32::try_from(v).map_err(|_| SecurityConfigError::ParseError {
        line,
        message: format!("integer out of u32 range: {v}"),
    })
}

/// Check if an array value starting with `[` is still open (unclosed `]` outside quotes).
fn array_is_unclosed(s: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut depth = 0i32;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '[' if !in_quotes => depth += 1,
            ']' if !in_quotes => depth -= 1,
            _ => {}
        }
    }
    depth > 0
}

impl SecurityPolicy {
    /// Parse a multi-tenant [`SecurityPolicy`] from a TOML-subset configuration string.
    ///
    /// Example format:
    /// ```toml
    /// [[tenant]]
    /// id = 1
    /// name = "acme"
    /// token = "secret-acme-token"
    /// allow_pub = ["acme.>"]
    /// allow_sub = ["acme.>", "shared.*"]
    /// max_msgs_per_sec = 1000
    /// max_bytes_per_sec = 1_048_576
    /// ```
    pub fn from_config_str(input: &str) -> Result<Self, SecurityConfigError> {
        let mut tenants = Vec::new();
        let mut current: Option<RawTenant> = None;

        let lines: Vec<&str> = input.lines().collect();
        let mut idx = 0usize;

        while idx < lines.len() {
            let line_no = idx + 1;
            let trimmed = strip_comment(lines[idx]).trim();
            idx += 1;

            if trimmed.is_empty() {
                continue;
            }

            if trimmed == "[[tenant]]" {
                if let Some(prev) = current.take() {
                    tenants.push(prev.finish()?);
                }
                current = Some(RawTenant {
                    start_line: line_no,
                    ..RawTenant::default()
                });
                continue;
            }

            let Some(tenant) = current.as_mut() else {
                return Err(SecurityConfigError::ParseError {
                    line: line_no,
                    message: "key-value pair outside of `[[tenant]]` section".into(),
                });
            };

            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                return Err(SecurityConfigError::ParseError {
                    line: line_no,
                    message: format!("expected `key = value`, got: {trimmed}"),
                });
            };

            let key = raw_key.trim();
            let mut val = raw_val.trim().to_owned();

            // Support multiline arrays `[ ... \n ... ]`
            if val.starts_with('[') && array_is_unclosed(&val) {
                while idx < lines.len() && array_is_unclosed(&val) {
                    let cont = strip_comment(lines[idx]).trim();
                    idx += 1;
                    val.push(' ');
                    val.push_str(cont);
                }
            }

            match key {
                "id" | "tenant_id" => {
                    tenant.id = Some(parse_u32(&val, line_no)?);
                }
                "name" => {
                    tenant.name = Some(parse_quoted_string(&val, line_no)?);
                }
                "token" => {
                    tenant.token = Some(parse_quoted_string(&val, line_no)?);
                }
                "allow_pub" => {
                    tenant.allow_pub = parse_string_array(&val, line_no)?;
                }
                "allow_sub" => {
                    tenant.allow_sub = parse_string_array(&val, line_no)?;
                }
                "max_msgs_per_sec" => {
                    tenant.max_msgs_per_sec = parse_u64(&val, line_no)?;
                }
                "max_bytes_per_sec" => {
                    tenant.max_bytes_per_sec = parse_u64(&val, line_no)?;
                }
                other => {
                    return Err(SecurityConfigError::ParseError {
                        line: line_no,
                        message: format!("unknown tenant config key `{other}`"),
                    });
                }
            }
        }

        if let Some(last) = current.take() {
            tenants.push(last.finish()?);
        }

        if tenants.is_empty() {
            return Err(SecurityConfigError::EmptyPolicy);
        }

        Self::try_with_tenants(tenants)
    }

    /// Load a multi-tenant [`SecurityPolicy`] from a file on disk.
    pub fn from_config_file(path: impl AsRef<Path>) -> Result<Self, SecurityConfigError> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| SecurityConfigError::IoError(e.to_string()))?;
        Self::from_config_str(&content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbac::AuthAction;

    #[test]
    fn parse_multi_tenant_config_str() {
        let cfg = r#"
            # Production multi-tenant broker policy
            [[tenant]]
            id = 1
            name = "admin"
            token = "admin-secret-token"
            allow_pub = [">"]
            allow_sub = [">"]
            max_msgs_per_sec = 0
            max_bytes_per_sec = 0

            [[tenant]]
            id = 2
            name = "payments"
            token = "pay-tok-#not-a-comment" # trailing comment
            allow_pub = [
                "payments.>",
                "audit.events",
            ]
            allow_sub = ["payments.>", "shared.*"]
            max_msgs_per_sec = 5_000
            max_bytes_per_sec = 10_485_760
        "#;

        let pol = SecurityPolicy::from_config_str(cfg).unwrap();
        assert!(pol.auth_required);
        assert_eq!(pol.tenants().len(), 2);

        let pay = pol.authenticate("pay-tok-#not-a-comment").unwrap();
        assert_eq!(pay.tenant_id, 2);
        assert_eq!(pay.name, "payments");
        assert_eq!(pay.max_msgs_per_sec, 5_000);
        assert_eq!(pay.max_bytes_per_sec, 10_485_760);
        assert!(pol.authorize(2, AuthAction::Publish, "payments.tx.created"));
        assert!(pol.authorize(2, AuthAction::Subscribe, "shared.news"));
        assert!(!pol.authorize(2, AuthAction::Subscribe, "shared.>"));
    }

    #[test]
    fn reject_malformed_and_duplicate_configs() {
        assert_eq!(
            SecurityPolicy::from_config_str("# empty\n").unwrap_err(),
            SecurityConfigError::EmptyPolicy
        );

        let dup = r#"
            [[tenant]]
            id = 1
            name = "a"
            token = "t1"
            [[tenant]]
            id = 1
            name = "b"
            token = "t2"
        "#;
        assert_eq!(
            SecurityPolicy::from_config_str(dup).unwrap_err(),
            SecurityConfigError::DuplicateTenantId(1)
        );

        let bad_key = r#"
            [[tenant]]
            id = 1
            name = "a"
            token = "t1"
            bogus = 123
        "#;
        assert!(matches!(
            SecurityPolicy::from_config_str(bad_key),
            Err(SecurityConfigError::ParseError { .. })
        ));
    }
}
