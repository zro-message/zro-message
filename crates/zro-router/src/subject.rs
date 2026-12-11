/// Pre-parsed hierarchical subject filter supporting NATS-style wildcards:
/// - Exact token: `orders.pay.created`
/// - Single-level wildcard `*`: `orders.*.created`
/// - Terminal multi-level tail wildcard `>`: `orders.>`
///
/// Invalid patterns (empty string, empty tokens like `orders..paid` or `orders.`,
/// or non-terminal `>` like `orders.>.paid`) parse into an invalid filter that
/// matches nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectFilter {
    tokens: Vec<Token>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(String),
    SingleWildcard,
    MultiWildcard,
}

impl SubjectFilter {
    /// Strictly parse a hierarchical wildcard pattern, returning `None` if it is
    /// empty, contains empty tokens (`a..b`, `.a`, `a.`), or has a non-terminal `>`.
    pub fn try_parse(pattern: &str) -> Option<Self> {
        if pattern.is_empty() {
            return None;
        }
        let mut tokens = Vec::new();
        let mut parts = pattern.split('.').peekable();
        while let Some(part) = parts.next() {
            if part.is_empty() {
                return None;
            }
            match part {
                "*" => tokens.push(Token::SingleWildcard),
                ">" => {
                    // Multi-level wildcard `>` is ONLY valid as the final token.
                    if parts.peek().is_some() {
                        return None;
                    }
                    tokens.push(Token::MultiWildcard);
                }
                lit => tokens.push(Token::Literal(lit.to_owned())),
            }
        }
        Some(Self { tokens })
    }

    /// Parse a wildcard pattern. Invalid patterns yield an empty filter (`!is_valid()`)
    /// that matches no subjects.
    pub fn parse(pattern: &str) -> Self {
        Self::try_parse(pattern).unwrap_or(Self { tokens: Vec::new() })
    }

    /// Returns `true` if this filter was parsed from a syntactically valid pattern.
    #[inline]
    pub fn is_valid(&self) -> bool {
        !self.tokens.is_empty()
    }

    #[inline]
    pub fn matches(&self, subject: &str) -> bool {
        if self.tokens.is_empty() || subject.is_empty() {
            return false;
        }
        let mut subj_iter = subject.split('.');
        for tok in &self.tokens {
            match tok {
                Token::MultiWildcard => {
                    let mut matched_any = false;
                    for part in subj_iter {
                        if part.is_empty() {
                            return false;
                        }
                        matched_any = true;
                    }
                    return matched_any;
                }
                Token::SingleWildcard => match subj_iter.next() {
                    Some(part) if !part.is_empty() => {}
                    _ => return false,
                },
                Token::Literal(lit) => match subj_iter.next() {
                    Some(part) if !part.is_empty() && part == lit.as_str() => {}
                    _ => return false,
                },
            }
        }
        subj_iter.next().is_none()
    }

    /// Returns `true` iff both `self` (`allowed`) and `requested` are valid filters AND
    /// every concrete subject matched by `requested` is also matched by `self`.
    ///
    /// Use this for RBAC subscription authorization instead of `allowed.matches(requested_pattern)`
    /// to prevent wildcard privilege escalation (`shared.*` must NOT subsume `shared.>`).
    pub fn subsumes(&self, requested: &Self) -> bool {
        if !self.is_valid() || !requested.is_valid() {
            return false;
        }
        let a = &self.tokens;
        let r = &requested.tokens;
        let mut i = 0;
        loop {
            match (a.get(i), r.get(i)) {
                // `allowed` ends with `>`: matches any >=1 trailing tokens in `requested`.
                (Some(Token::MultiWildcard), Some(_)) => return true,
                (Some(Token::MultiWildcard), None) => return false,
                // Both exhausted simultaneously.
                (None, None) => return true,
                // One exhausted before the other (and `allowed` had no `>`).
                (None, Some(_)) | (Some(_), None) => return false,
                // `requested` has `>` where `allowed` does not -> `requested` is strictly broader.
                (Some(_), Some(Token::MultiWildcard)) => return false,
                // `allowed` has `*` -> subsumes either `*` or any literal token.
                (Some(Token::SingleWildcard), Some(Token::SingleWildcard | Token::Literal(_))) => {
                    i += 1;
                }
                // `allowed` has literal -> only subsumes identical literal.
                (Some(Token::Literal(la)), Some(Token::Literal(lr))) if la == lr => {
                    i += 1;
                }
                _ => return false,
            }
        }
    }
}

/// Stateless helper to test if a hierarchical wildcard `pattern` matches `subject`.
#[inline]
pub fn subject_matches(pattern: &str, subject: &str) -> bool {
    SubjectFilter::parse(pattern).matches(subject)
}

/// Stateless helper to test if `allowed` pattern subsumes `requested` pattern
/// (i.e., every concrete subject matched by `requested` is also matched by `allowed`).
#[inline]
pub fn pattern_subsumes(allowed: &str, requested: &str) -> bool {
    match (
        SubjectFilter::try_parse(allowed),
        SubjectFilter::try_parse(requested),
    ) {
        (Some(a), Some(r)) => a.subsumes(&r),
        _ => false,
    }
}

/// Returns `true` if `subject` is a valid concrete (non-wildcard) subject name:
/// non-empty, no empty tokens, and no `*` or `>` wildcard tokens.
#[inline]
pub fn is_valid_subject_name(subject: &str) -> bool {
    if subject.is_empty() {
        return false;
    }
    subject
        .split('.')
        .all(|part| !part.is_empty() && part != "*" && part != ">")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matching_rules() {
        assert!(subject_matches("orders.created", "orders.created"));
        assert!(!subject_matches("orders.created", "orders.paid"));
        assert!(subject_matches("orders.*.created", "orders.id.created"));
        assert!(!subject_matches("orders.*.created", "orders.id.v2.created"));
        assert!(subject_matches("orders.>", "orders.id"));
        assert!(subject_matches("orders.>", "orders.id.v2.created"));
        assert!(!subject_matches("orders.>", "orders"));
        assert!(subject_matches(">", "anything.at.all"));
    }

    #[test]
    fn rejects_non_terminal_multi_wildcard_and_empty_tokens() {
        // core#23: non-terminal `>` must be rejected
        assert!(SubjectFilter::try_parse("orders.>.paid").is_none());
        assert!(SubjectFilter::try_parse(">.public").is_none());
        assert!(!subject_matches("orders.>.paid", "orders.anything"));
        assert!(!subject_matches(">.public", "secret.admin"));

        // core#23: empty subjects / empty tokens must never match
        assert!(SubjectFilter::try_parse("").is_none());
        assert!(SubjectFilter::try_parse("orders.").is_none());
        assert!(SubjectFilter::try_parse(".orders").is_none());
        assert!(SubjectFilter::try_parse("orders..paid").is_none());
        assert!(!subject_matches(">", ""));
        assert!(!subject_matches("*", ""));
        assert!(!subject_matches("orders.*", "orders."));
        assert!(!subject_matches("orders.*.paid", "orders..paid"));
        assert!(!subject_matches("orders.>", "orders."));
        assert!(!subject_matches("orders.>", "orders.a..b"));
    }

    #[test]
    fn pattern_subsumes_blocks_wildcard_privilege_escalation() {
        // sec#1: privilege escalation attempts MUST be rejected
        assert!(!pattern_subsumes("shared.*", "shared.>"));
        assert!(!pattern_subsumes("*.public", ">.public"));
        assert!(!pattern_subsumes("a.*.c", "a.>.c"));
        assert!(!pattern_subsumes("a.*.>", "a.>"));
        assert!(!pattern_subsumes("orders.created", "orders.*"));
        assert!(!pattern_subsumes("orders.>", "orders"));

        // Legitimate narrowings MUST be allowed
        assert!(pattern_subsumes("shared.>", "shared.*"));
        assert!(pattern_subsumes("shared.>", "shared.a.b"));
        assert!(pattern_subsumes("shared.>", "shared.>"));
        assert!(pattern_subsumes("shared.*", "shared.foo"));
        assert!(pattern_subsumes("shared.*", "shared.*"));
        assert!(pattern_subsumes(">", "orders.*.created"));
        assert!(pattern_subsumes(">", ">"));
        assert!(pattern_subsumes("a.*.>", "a.b.>"));
        assert!(pattern_subsumes("a.*.>", "a.b.c.d"));
    }
}
