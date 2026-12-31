//! Reversed-label suffix trie for O(labels) DNSBL and SNI domain/wildcard matching (Spec 10).

use std::collections::HashMap;

#[derive(Debug, Default, Clone)]
struct TrieNode {
    children: HashMap<String, TrieNode>,
    exact: bool,
    wildcard: bool,
}

/// Fast reversed-label trie matching exact domains (`ads.example.com`) and wildcards (`*.example.com`).
#[derive(Debug, Default, Clone)]
pub struct DomainSuffixTrie {
    root: TrieNode,
    count: usize,
}

impl DomainSuffixTrie {
    /// Creates an empty [`DomainSuffixTrie`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a domain rule (`"example.com"` for exact or `"*.example.com"` for subdomain wildcard).
    pub fn insert(&mut self, pattern: &str) {
        let lower = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return;
        }
        let (is_wildcard, domain) = if let Some(rest) = lower.strip_prefix("*.") {
            (true, rest)
        } else {
            (false, lower.as_str())
        };
        if domain.is_empty() {
            return;
        }

        let mut node = &mut self.root;
        for label in domain.rsplit('.') {
            if label.is_empty() {
                continue;
            }
            node = node.children.entry(label.to_owned()).or_default();
        }
        if is_wildcard {
            if !node.wildcard {
                self.count += 1;
            }
            node.wildcard = true;
            node.exact = true; // `*.example.com` also matches `example.com` (Spec 10)
        } else {
            if !node.exact {
                self.count += 1;
            }
            node.exact = true;
        }
    }

    /// Inserts a batch of domain patterns.
    pub fn extend_patterns<'a>(&mut self, patterns: impl IntoIterator<Item = &'a str>) {
        for pat in patterns {
            self.insert(pat);
        }
    }

    /// Number of distinct patterns stored in the trie.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when no patterns are loaded.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns `true` if `host` matches an exact or wildcard blocked domain.
    #[must_use]
    pub fn is_blocked(&self, host: &str) -> bool {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return false;
        }

        let mut node = &self.root;
        for label in lower.rsplit('.') {
            if node.wildcard {
                return true;
            }
            let Some(next) = node.children.get(label) else {
                return false;
            };
            node = next;
        }
        node.exact || node.wildcard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matches_subdomains_without_false_prefix_matches() {
        let mut trie = DomainSuffixTrie::new();
        trie.insert("*.example.com");
        trie.insert("exact.only.org");

        assert!(trie.is_blocked("example.com"));
        assert!(trie.is_blocked("a.b.example.com"));
        assert!(trie.is_blocked("SUB.EXAMPLE.COM."));
        // Must NOT match unrelated domain sharing textual suffix!
        assert!(!trie.is_blocked("notexample.com"));

        assert!(trie.is_blocked("exact.only.org"));
        assert!(!trie.is_blocked("sub.exact.only.org"));
    }
}
