//! Regular expressions the way users write them for mihomo.

use anyhow::{anyhow, Result};
use fancy_regex::Regex;

/// A pattern that may look ahead and behind, as in `^(?!.*(expire|traffic))`.
///
/// mihomo compat: github.com/dlclark/regexp2. A match that takes too many
/// steps to find is none.
#[derive(Debug, Clone)]
pub struct Pattern(Regex);

impl Pattern {
    pub fn new(pattern: &str) -> Result<Self> {
        let regex = Regex::new(pattern).map_err(|e| anyhow!("{e}"))?;
        Ok(Self(regex))
    }

    /// Like regexp2's `IgnoreCase`.
    pub fn ignoring_case(pattern: &str) -> Result<Self> {
        Self::new(&format!("(?i){pattern}"))
    }

    /// The patterns of a `filter` or `exclude-filter`, which are separated by
    /// backticks.
    pub fn list(patterns: Option<&str>) -> Result<Vec<Self>> {
        match patterns.unwrap_or_default() {
            "" => Ok(Vec::new()),
            patterns => patterns.split('`').map(Self::new).collect(),
        }
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.0.is_match(text).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: subscriptions filter their nodes with patterns that look
    /// ahead, and those were refused or left out.
    #[test]
    fn patterns_may_look_around() {
        let filter = Pattern::list(Some("^(?!.*(expire|traffic|剩余)).*$`(?i)hk")).unwrap();
        let matches = |name: &str| filter.iter().any(|pattern| pattern.is_match(name));
        for (name, is_match) in [
            ("🇯🇵 Tokyo 01", true),
            ("traffic left: 10 GB", false),
            ("剩余流量", false),
            ("HK traffic", true),
        ] {
            assert_eq!(matches(name), is_match, "{name}");
        }
        assert!(Pattern::ignoring_case("^ads?\\.")
            .unwrap()
            .is_match("AD.example"));
        assert!(Pattern::list(Some("")).unwrap().is_empty());
        assert!(Pattern::list(Some("a`(")).is_err());
    }
}
