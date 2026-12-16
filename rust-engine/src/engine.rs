use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::default_rules::DEFAULT_RULES;
use crate::parser::{normalize_domain, parse_rules, ParsedRule};

/// Structured evaluation result matching `CONTRACT.md` JSON schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckResult {
    pub blocked: bool,
    pub rule: Option<String>,
    pub category: String,
    pub cosmetic_selectors: Vec<String>,
    pub error: Option<String>,
}

impl CheckResult {
    pub fn error_result(message: impl Into<String>) -> Self {
        Self {
            blocked: false,
            rule: None,
            category: "none".to_string(),
            cosmetic_selectors: Vec::new(),
            error: Some(message.into()),
        }
    }
}

#[derive(Debug, Clone)]
struct DomainEntry {
    raw_rule: String,
    category: String,
    third_party_only: bool,
}

#[derive(Debug, Default)]
struct DomainTrieNode {
    children: HashMap<String, DomainTrieNode>,
    entries: Vec<DomainEntry>,
}

#[derive(Debug, Default)]
struct DomainTrie {
    root: DomainTrieNode,
}

impl DomainTrie {
    fn insert(&mut self, domain: &str, entry: DomainEntry) {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return;
        }
        let mut node = &mut self.root;
        for label in normalized.split('.').rev() {
            node = node.children.entry(label.to_string()).or_default();
        }
        node.entries.push(entry);
    }

    fn find_match(&self, host: &str, source_host: Option<&str>) -> Option<&DomainEntry> {
        let normalized = normalize_domain(host);
        if normalized.is_empty() {
            return None;
        }
        let mut node = &self.root;
        let mut matched: Option<&DomainEntry> = None;

        for label in normalized.split('.').rev() {
            match node.children.get(label) {
                Some(next) => {
                    node = next;
                    for entry in &node.entries {
                        if !entry.third_party_only || is_third_party(&normalized, source_host) {
                            matched = Some(entry);
                            break;
                        }
                    }
                }
                None => break,
            }
        }
        matched
    }
}

#[derive(Debug, Clone)]
struct PatternMeta {
    raw_rule: String,
    category: String,
    third_party_only: bool,
}

#[derive(Debug, Clone)]
struct DomainPathRule {
    domain: String,
    path_pattern: String,
    raw_rule: String,
    category: String,
    third_party_only: bool,
}

/// Core matching engine combining a reversed domain suffix trie, Aho-Corasick pattern matcher,
/// exception rules (`@@`), and cosmetic CSS selector lookup.
#[derive(Debug)]
pub struct FilterEngine {
    block_domains: DomainTrie,
    allow_domains: DomainTrie,
    block_domain_paths: Vec<DomainPathRule>,
    block_ac: Option<AhoCorasick>,
    block_patterns: Vec<PatternMeta>,
    allow_ac: Option<AhoCorasick>,
    allow_patterns: Vec<String>,
    generic_cosmetics: Vec<String>,
    domain_cosmetics: HashMap<String, Vec<String>>,
    rule_count: usize,
}

impl FilterEngine {
    /// Builds an engine initialized with the built-in default ruleset.
    pub fn from_defaults() -> Self {
        Self::from_rules_str(DEFAULT_RULES)
    }

    /// Loads rules from a single file or all `.txt`, `.list`, and `.hosts` files in a directory.
    pub fn from_path(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err(format!("rules path does not exist: {}", path.display()));
        }

        if path.is_file() {
            let content = fs::read_to_string(path)
                .map_err(|e| format!("failed to read rules file {}: {e}", path.display()))?;
            return Ok(Self::from_rules_str(&content));
        }

        if path.is_dir() {
            let mut entries: Vec<_> = fs::read_dir(path)
                .map_err(|e| format!("failed to read rules directory {}: {e}", path.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && matches!(
                            p.extension().and_then(|ext| ext.to_str()),
                            Some("txt" | "list" | "hosts")
                        )
                })
                .collect();
            entries.sort();

            let mut combined = String::new();
            for file_path in entries {
                let text = fs::read_to_string(&file_path).map_err(|e| {
                    format!("failed to read rules file {}: {e}", file_path.display())
                })?;
                combined.push_str(&text);
                combined.push('\n');
            }
            return Ok(Self::from_rules_str(&combined));
        }

        Err(format!(
            "rules path is neither a file nor directory: {}",
            path.display()
        ))
    }

    /// Parses and compiles line-delimited EasyList and hosts rules.
    pub fn from_rules_str(content: &str) -> Self {
        let parsed = parse_rules(content);
        let rule_count = parsed.len();

        let mut block_domains = DomainTrie::default();
        let mut allow_domains = DomainTrie::default();
        let mut block_domain_paths = Vec::new();

        let mut block_raw_patterns = Vec::new();
        let mut block_patterns = Vec::new();

        let mut allow_raw_patterns = Vec::new();
        let mut allow_patterns = Vec::new();

        let mut generic_cosmetics_set = BTreeSet::new();
        let mut domain_cosmetics: HashMap<String, Vec<String>> = HashMap::new();

        for rule in parsed {
            match rule {
                ParsedRule::DomainBlock {
                    domain,
                    raw_rule,
                    category,
                    third_party_only,
                } => {
                    block_domains.insert(
                        &domain,
                        DomainEntry {
                            raw_rule,
                            category,
                            third_party_only,
                        },
                    );
                }
                ParsedRule::DomainException { domain, raw_rule } => {
                    allow_domains.insert(
                        &domain,
                        DomainEntry {
                            raw_rule,
                            category: "exception".to_string(),
                            third_party_only: false,
                        },
                    );
                }
                ParsedRule::DomainPathBlock {
                    domain,
                    path_pattern,
                    raw_rule,
                    category,
                    third_party_only,
                } => {
                    block_domain_paths.push(DomainPathRule {
                        domain,
                        path_pattern,
                        raw_rule,
                        category,
                        third_party_only,
                    });
                }
                ParsedRule::PatternBlock {
                    pattern,
                    raw_rule,
                    category,
                    third_party_only,
                } => {
                    if !pattern.is_empty() {
                        block_raw_patterns.push(pattern);
                        block_patterns.push(PatternMeta {
                            raw_rule,
                            category,
                            third_party_only,
                        });
                    }
                }
                ParsedRule::PatternException { pattern, raw_rule } => {
                    if !pattern.is_empty() {
                        allow_raw_patterns.push(pattern);
                        allow_patterns.push(raw_rule);
                    }
                }
                ParsedRule::CosmeticGeneric { selector } => {
                    generic_cosmetics_set.insert(selector);
                }
                ParsedRule::CosmeticDomain { domains, selector } => {
                    for domain in domains {
                        domain_cosmetics
                            .entry(domain)
                            .or_default()
                            .push(selector.clone());
                    }
                }
            }
        }

        let block_ac = if block_raw_patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&block_raw_patterns)
                .ok()
        };

        let allow_ac = if allow_raw_patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&allow_raw_patterns)
                .ok()
        };

        Self {
            block_domains,
            allow_domains,
            block_domain_paths,
            block_ac,
            block_patterns,
            allow_ac,
            allow_patterns,
            generic_cosmetics: generic_cosmetics_set.into_iter().collect(),
            domain_cosmetics,
            rule_count,
        }
    }

    /// Returns the total number of parsed rules compiled into this engine.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Evaluates a full URL or bare domain against exception, domain-trie, pattern, and cosmetic rules.
    pub fn check_domain_or_url(
        &self,
        raw_url: &str,
        source_url: Option<&str>,
        resource_type: Option<&str>,
    ) -> CheckResult {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return CheckResult::error_result("url must not be empty");
        }

        let (normalized_url, host_opt) = normalize_url_and_host(trimmed);
        let source_host_owned = source_url.and_then(|s| normalize_url_and_host(s).1);
        let source_host = source_host_owned.as_deref();

        let is_dns = resource_type
            .map(|r| r.eq_ignore_ascii_case("dns"))
            .unwrap_or(false);

        let cosmetic_selectors = if is_dns {
            Vec::new()
        } else {
            self.collect_cosmetic_selectors(source_host.or(host_opt.as_deref()))
        };

        // 1. Exception / allowlist rules always take precedence.
        if let Some(host) = host_opt.as_deref() {
            if let Some(entry) = self.allow_domains.find_match(host, source_host) {
                return CheckResult {
                    blocked: false,
                    rule: Some(entry.raw_rule.clone()),
                    category: "exception".to_string(),
                    cosmetic_selectors,
                    error: None,
                };
            }
        }

        if let Some(ref ac) = self.allow_ac {
            if let Some(mat) = ac.find(&normalized_url) {
                let raw_rule = self.allow_patterns[mat.pattern().as_usize()].clone();
                return CheckResult {
                    blocked: false,
                    rule: Some(raw_rule),
                    category: "exception".to_string(),
                    cosmetic_selectors,
                    error: None,
                };
            }
        }

        // 2. Reversed domain suffix trie lookup.
        if let Some(host) = host_opt.as_deref() {
            if let Some(entry) = self.block_domains.find_match(host, source_host) {
                return CheckResult {
                    blocked: true,
                    rule: Some(entry.raw_rule.clone()),
                    category: entry.category.clone(),
                    cosmetic_selectors,
                    error: None,
                };
            }

            // 3. Domain + path anchored rules (`||domain/path`).
            let lower_url = normalized_url.to_ascii_lowercase();
            for rule in &self.block_domain_paths {
                if domain_matches_suffix(host, &rule.domain)
                    && lower_url.contains(&rule.path_pattern)
                    && (!rule.third_party_only || is_third_party(host, source_host))
                {
                    return CheckResult {
                        blocked: true,
                        rule: Some(rule.raw_rule.clone()),
                        category: rule.category.clone(),
                        cosmetic_selectors,
                        error: None,
                    };
                }
            }
        }

        // 4. Aho-Corasick multi-pattern substring matcher.
        if let Some(ref ac) = self.block_ac {
            for mat in ac.find_iter(&normalized_url) {
                let meta = &self.block_patterns[mat.pattern().as_usize()];
                let passes_3p = !meta.third_party_only
                    || host_opt
                        .as_deref()
                        .map(|h| is_third_party(h, source_host))
                        .unwrap_or(true);
                if passes_3p {
                    return CheckResult {
                        blocked: true,
                        rule: Some(meta.raw_rule.clone()),
                        category: meta.category.clone(),
                        cosmetic_selectors,
                        error: None,
                    };
                }
            }
        }

        CheckResult {
            blocked: false,
            rule: None,
            category: "none".to_string(),
            cosmetic_selectors,
            error: None,
        }
    }

    fn collect_cosmetic_selectors(&self, page_host: Option<&str>) -> Vec<String> {
        let mut selectors: BTreeSet<String> = self.generic_cosmetics.iter().cloned().collect();

        if let Some(host) = page_host {
            let normalized = normalize_domain(host);
            let labels: Vec<&str> = normalized.split('.').collect();
            for start in 0..labels.len() {
                let suffix = labels[start..].join(".");
                if let Some(domain_rules) = self.domain_cosmetics.get(&suffix) {
                    for sel in domain_rules {
                        selectors.insert(sel.clone());
                    }
                }
            }
        }

        selectors.into_iter().collect()
    }
}

fn normalize_url_and_host(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (String::new(), None);
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };

    if let Ok(parsed) = Url::parse(&candidate) {
        let host = parsed.host_str().map(normalize_domain);
        return (parsed.as_str().to_string(), host);
    }

    // Fallback for malformed URLs or bare hostnames with unusual characters
    let without_scheme = trimmed
        .split("://")
        .last()
        .unwrap_or(trimmed);
    let host_part = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    let host = normalize_domain(host_part);
    let host_opt = if host.is_empty() { None } else { Some(host) };
    (candidate, host_opt)
}

fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    let h = normalize_domain(host);
    let s = normalize_domain(suffix);
    if h == s {
        return true;
    }
    h.len() > s.len() && h.ends_with(&s) && h.as_bytes()[h.len() - s.len() - 1] == b'.'
}

fn registrable_suffix(host: &str) -> String {
    let normalized = normalize_domain(host);
    let parts: Vec<&str> = normalized.split('.').collect();
    if parts.len() <= 2 {
        normalized
    } else {
        format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
    }
}

fn is_third_party(host: &str, source_host: Option<&str>) -> bool {
    match source_host {
        None => true, // DNS lookups have no source page; allow blocking third-party ad hosts.
        Some(src) => registrable_suffix(host) != registrable_suffix(src),
    }
}
