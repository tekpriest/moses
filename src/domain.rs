use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPattern {
    canonical: String,
    wildcard: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("domain must not be empty")]
    Empty,
    #[error("wildcards are only allowed as a single leading '*.' label")]
    InvalidWildcard,
    #[error("domain name exceeds the 253-byte DNS limit")]
    TooLong,
    #[error("domain contains an invalid DNS label")]
    InvalidLabel,
}

impl DomainPattern {
    pub fn parse(value: &str) -> Result<Self, DomainError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(DomainError::Empty);
        }

        let (wildcard, domain) = if let Some(domain) = value.strip_prefix("*.") {
            (true, domain)
        } else {
            if value.contains('*') {
                return Err(DomainError::InvalidWildcard);
            }
            (false, value)
        };

        if domain.contains('*') {
            return Err(DomainError::InvalidWildcard);
        }
        if domain.len() > 253 {
            return Err(DomainError::TooLong);
        }

        let labels: Vec<_> = domain.split('.').collect();
        if labels.len() < 2
            || labels.iter().any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err(DomainError::InvalidLabel);
        }

        Ok(Self {
            canonical: domain.to_ascii_lowercase(),
            wildcard,
        })
    }

    pub fn as_str(&self) -> String {
        if self.wildcard {
            format!("*.{}", self.canonical)
        } else {
            self.canonical.clone()
        }
    }

    pub fn matches(&self, hostname: &str) -> bool {
        let hostname = hostname.trim_end_matches('.').to_ascii_lowercase();
        if self.wildcard {
            hostname.len() > self.canonical.len()
                && hostname.ends_with(&self.canonical)
                && hostname.as_bytes()[hostname.len() - self.canonical.len() - 1] == b'.'
                && !hostname[..hostname.len() - self.canonical.len() - 1].contains('.')
        } else {
            hostname == self.canonical
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DomainError, DomainPattern};

    #[test]
    fn wildcard_matches_only_one_subdomain_label() {
        let pattern = DomainPattern::parse("*.company.com").unwrap();
        assert!(pattern.matches("api.company.com"));
        assert!(pattern.matches("GRAFANA.company.com."));
        assert!(!pattern.matches("company.com"));
        assert!(!pattern.matches("other-company.com"));
        assert!(!pattern.matches("api.eu.company.com"));
    }

    #[test]
    fn exact_domain_is_case_insensitive() {
        let pattern = DomainPattern::parse("Grafana.Company.com").unwrap();
        assert!(pattern.matches("grafana.company.com"));
        assert!(!pattern.matches("api.grafana.company.com"));
    }

    #[test]
    fn rejects_malformed_domains_and_wildcards() {
        for invalid in [
            "",
            "company",
            "-bad.example.com",
            "bad-.example.com",
            "a..b.com",
        ] {
            assert!(DomainPattern::parse(invalid).is_err(), "accepted {invalid}");
        }
        assert_eq!(
            DomainPattern::parse("api.*.company.com"),
            Err(DomainError::InvalidWildcard)
        );
        assert_eq!(
            DomainPattern::parse("*company.com"),
            Err(DomainError::InvalidWildcard)
        );
    }
}
