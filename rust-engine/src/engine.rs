use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::default_rules::DEFAULT_RULES;
use crate::parser::{normalize_domain, parse_rules, ParsedRule};

/// Domains (and all of their subdomains) that MUST NEVER be wildcard-blocked or auto-learned.
pub const PROTECTED_DOMAINS: &[&str] = &[
    "googlevideo.com",
    "youtube.com",
    "ytimg.com",
    "googleapis.com",
];

/// YouTube player overlay selectors that must never be hidden via cosmetic CSS,
/// otherwise YouTube falls back to unskippable audio-only ad streams.
pub const EXCLUDED_YT_COSMETIC_SELECTORS: &[&str] = &[
    ".ytp-ad-player-overlay",
    ".ytp-ad-module",
];

/// Safe ceiling well within Chromium Manifest V3 dynamic rule limits.
pub const MAX_DNR_DYNAMIC_RULES: usize = 5000;

const DEFAULT_DNR_RESOURCE_TYPES: &[&str] = &[
    "script",
    "xmlhttprequest",
    "sub_frame",
    "image",
    "media",
    "ping",
    "other",
];

/// Returns `true` if `domain` is a protected domain or any subdomain thereof.
pub fn is_protected_domain(domain: &str) -> bool {
    let normalized = normalize_domain(domain);
    if normalized.is_empty() {
        return false;
    }
    PROTECTED_DOMAINS
        .iter()
        .any(|protected| domain_matches_suffix(&normalized, protected))
}

/// Returns `true` if a cosmetic selector targets protected YouTube ad player containers.
pub fn is_excluded_cosmetic_selector(selector: &str) -> bool {
    let lower = selector.trim().to_ascii_lowercase();
    EXCLUDED_YT_COSMETIC_SELECTORS
        .iter()
        .any(|forbidden| lower.contains(forbidden))
}

/// Manifest V3 `declarativeNetRequest` rule JSON schema.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnrRule {
    pub id: u32,
    pub priority: u32,
    pub action: DnrAction,
    pub condition: DnrCondition,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnrAction {
    #[serde(rename = "type")]
    pub action_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnrCondition {
    #[serde(rename = "urlFilter")]
    pub url_filter: String,
    #[serde(rename = "resourceTypes")]
    pub resource_types: Vec<String>,
    #[serde(rename = "domainType", skip_serializing_if = "Option::is_none")]
    pub domain_type: Option<String>,
    #[serde(
        rename = "excludedRequestDomains",
        skip_serializing_if = "Option::is_none"
    )]
    pub excluded_request_domains: Option<Vec<String>>,
}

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
    pattern: String,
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
/// exception rules (`@@`), protected domain guard, DNR rule compiler, and cosmetic CSS lookup.
#[derive(Debug)]
pub struct FilterEngine {
    block_domains: DomainTrie,
    allow_domains: DomainTrie,
    block_domain_list: BTreeMap<String, bool>,
    allow_domain_list: BTreeSet<String>,
    block_domain_paths: Vec<DomainPathRule>,
    block_ac: Option<AhoCorasick>,
    block_patterns: Vec<PatternMeta>,
    allow_ac: Option<AhoCorasick>,
    allow_patterns: Vec<String>,
    generic_cosmetics: Vec<String>,
    domain_cosmetics: HashMap<String, Vec<String>>,
    domain_cosmetic_exceptions: HashMap<String, BTreeSet<String>>,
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
        let mut rule_count = 0usize;

        let mut block_domains = DomainTrie::default();
        let mut allow_domains = DomainTrie::default();
        let mut block_domain_list: BTreeMap<String, bool> = BTreeMap::new();
        let mut allow_domain_list: BTreeSet<String> = BTreeSet::new();
        let mut block_domain_paths = Vec::new();

        let mut block_raw_patterns = Vec::new();
        let mut block_patterns = Vec::new();

        let mut allow_raw_patterns = Vec::new();
        let mut allow_patterns = Vec::new();

        let mut generic_cosmetics_set = BTreeSet::new();
        let mut generic_cosmetic_exceptions = BTreeSet::new();
        let mut domain_cosmetics: HashMap<String, Vec<String>> = HashMap::new();
        let mut domain_cosmetic_exceptions: HashMap<String, BTreeSet<String>> = HashMap::new();

        for rule in parsed {
            match rule {
                ParsedRule::DomainBlock {
                    domain,
                    raw_rule,
                    category,
                    third_party_only,
                } => {
                    let normalized = normalize_domain(&domain);
                    if normalized.is_empty() || is_protected_domain(&normalized) {
                        continue;
                    }
                    rule_count += 1;
                    block_domains.insert(
                        &normalized,
                        DomainEntry {
                            raw_rule,
                            category,
                            third_party_only,
                        },
                    );
                    block_domain_list
                        .entry(normalized)
                        .and_modify(|existing_3p| {
                            if !third_party_only {
                                *existing_3p = false;
                            }
                        })
                        .or_insert(third_party_only);
                }
                ParsedRule::DomainException { domain, raw_rule } => {
                    let normalized = normalize_domain(&domain);
                    if normalized.is_empty() {
                        continue;
                    }
                    rule_count += 1;
                    allow_domains.insert(
                        &normalized,
                        DomainEntry {
                            raw_rule,
                            category: "exception".to_string(),
                            third_party_only: false,
                        },
                    );
                    allow_domain_list.insert(normalized);
                }
                ParsedRule::DomainPathBlock {
                    domain,
                    path_pattern,
                    raw_rule,
                    category,
                    third_party_only,
                } => {
                    let normalized = normalize_domain(&domain);
                    if normalized.is_empty() || is_protected_domain(&normalized) {
                        continue;
                    }
                    rule_count += 1;
                    block_domain_paths.push(DomainPathRule {
                        domain: normalized,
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
                    if !pattern.is_empty() && !pattern_targets_protected_domain(&pattern) {
                        rule_count += 1;
                        block_raw_patterns.push(pattern.clone());
                        block_patterns.push(PatternMeta {
                            pattern,
                            raw_rule,
                            category,
                            third_party_only,
                        });
                    }
                }
                ParsedRule::PatternException { pattern, raw_rule } => {
                    if !pattern.is_empty() {
                        rule_count += 1;
                        allow_raw_patterns.push(pattern);
                        allow_patterns.push(raw_rule);
                    }
                }
                ParsedRule::CosmeticGeneric { selector } => {
                    if !is_excluded_cosmetic_selector(&selector) {
                        rule_count += 1;
                        generic_cosmetics_set.insert(selector);
                    }
                }
                ParsedRule::CosmeticDomain { domains, selector } => {
                    if !is_excluded_cosmetic_selector(&selector) {
                        rule_count += 1;
                        for domain in domains {
                            domain_cosmetics
                                .entry(domain)
                                .or_default()
                                .push(selector.clone());
                        }
                    }
                }
                ParsedRule::CosmeticExceptionGeneric { selector } => {
                    rule_count += 1;
                    generic_cosmetic_exceptions.insert(selector);
                }
                ParsedRule::CosmeticExceptionDomain { domains, selector } => {
                    rule_count += 1;
                    for domain in domains {
                        domain_cosmetic_exceptions
                            .entry(domain)
                            .or_default()
                            .insert(selector.clone());
                    }
                }
            }
        }

        // Remove globally excepted cosmetic selectors from generic & domain cosmetic maps.
        for exc in &generic_cosmetic_exceptions {
            generic_cosmetics_set.remove(exc);
            for list in domain_cosmetics.values_mut() {
                list.retain(|sel| sel != exc);
            }
        }
        domain_cosmetics.retain(|_, list| !list.is_empty());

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
            block_domain_list,
            allow_domain_list,
            block_domain_paths,
            block_ac,
            block_patterns,
            allow_ac,
            allow_patterns,
            generic_cosmetics: generic_cosmetics_set.into_iter().collect(),
            domain_cosmetics,
            domain_cosmetic_exceptions,
            rule_count,
        }
    }

    /// Returns the total number of parsed rules compiled into this engine.
    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    /// Returns active cosmetic selectors for an optional page host, excluding protected YouTube
    /// player overlay selectors and honoring `#@#` cosmetic exceptions.
    pub fn cosmetic_selectors_for_domain(&self, page_host: Option<&str>) -> Vec<String> {
        self.collect_cosmetic_selectors(page_host)
    }

    /// Compiles active domain, domain+path, and URL pattern block rules into Chrome Manifest V3
    /// `declarativeNetRequest` rules, enforcing protected-domain exclusions and MV3 rule limits.
    pub fn compile_dnr_rules(&self) -> Vec<DnrRule> {
        let mut rules = Vec::new();
        let mut seen_filters: BTreeSet<String> = BTreeSet::new();
        let mut next_id: u32 = 1;

        let resource_types: Vec<String> = DEFAULT_DNR_RESOURCE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let protected_excluded: Vec<String> = PROTECTED_DOMAINS
            .iter()
            .map(|d| (*d).to_string())
            .collect();

        // 1. Domain block rules (`||domain^`)
        for (domain, &third_party_only) in &self.block_domain_list {
            if rules.len() >= MAX_DNR_DYNAMIC_RULES {
                break;
            }
            if is_protected_domain(domain) || self.allow_domain_list.contains(domain) {
                continue;
            }
            // Skip if a parent domain is explicitly whitelisted
            if self
                .allow_domain_list
                .iter()
                .any(|allowed| domain_matches_suffix(domain, allowed))
            {
                continue;
            }

            let url_filter = format!("||{domain}^");
            if !url_filter.is_ascii() || !seen_filters.insert(url_filter.clone()) {
                continue;
            }

            // Preserve subdomain exceptions via `excludedRequestDomains`
            let mut excluded: Vec<String> = self
                .allow_domain_list
                .iter()
                .filter(|allowed| domain_matches_suffix(allowed, domain))
                .cloned()
                .collect();
            excluded.sort();
            excluded.dedup();

            rules.push(DnrRule {
                id: next_id,
                priority: 1,
                action: DnrAction {
                    action_type: "block".to_string(),
                },
                condition: DnrCondition {
                    url_filter,
                    resource_types: resource_types.clone(),
                    domain_type: if third_party_only {
                        Some("thirdParty".to_string())
                    } else {
                        None
                    },
                    excluded_request_domains: if excluded.is_empty() {
                        None
                    } else {
                        Some(excluded)
                    },
                },
            });
            next_id += 1;
        }

        // 2. Domain + path block rules (`||domain/path`)
        for rule in &self.block_domain_paths {
            if rules.len() >= MAX_DNR_DYNAMIC_RULES {
                break;
            }
            if is_protected_domain(&rule.domain) {
                continue;
            }
            let url_filter = format!("||{}{}", rule.domain, rule.path_pattern);
            if !url_filter.is_ascii() || !seen_filters.insert(url_filter.clone()) {
                continue;
            }
            rules.push(DnrRule {
                id: next_id,
                priority: 1,
                action: DnrAction {
                    action_type: "block".to_string(),
                },
                condition: DnrCondition {
                    url_filter,
                    resource_types: resource_types.clone(),
                    domain_type: if rule.third_party_only {
                        Some("thirdParty".to_string())
                    } else {
                        None
                    },
                    excluded_request_domains: None,
                },
            });
            next_id += 1;
        }

        // 3. URL path/substring block patterns (always exclude protected domains)
        for meta in &self.block_patterns {
            if rules.len() >= MAX_DNR_DYNAMIC_RULES {
                break;
            }
            let url_filter = meta.pattern.trim().to_string();
            if url_filter.len() < 3
                || !url_filter.is_ascii()
                || pattern_targets_protected_domain(&url_filter)
                || !seen_filters.insert(url_filter.clone())
            {
                continue;
            }
            rules.push(DnrRule {
                id: next_id,
                priority: 1,
                action: DnrAction {
                    action_type: "block".to_string(),
                },
                condition: DnrCondition {
                    url_filter,
                    resource_types: resource_types.clone(),
                    domain_type: if meta.third_party_only {
                        Some("thirdParty".to_string())
                    } else {
                        None
                    },
                    excluded_request_domains: Some(protected_excluded.clone()),
                },
            });
            next_id += 1;
        }

        rules
    }

    /// Exports compiled Manifest V3 DNR rules as pretty-printed JSON to `output_path`.
    pub fn export_dnr_ruleset(&self, output_path: &Path) -> Result<usize, String> {
        let rules = self.compile_dnr_rules();
        let count = rules.len();
        write_dnr_rules_file(&rules, output_path)?;
        Ok(count)
    }

    /// Evaluates a full URL or bare domain against protected domains, exception rules,
    /// domain-trie, pattern, and cosmetic rules.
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

        // 0. Protected domains invariant: never block core YouTube/Google media & API hosts.
        if let Some(host) = host_opt.as_deref() {
            if is_protected_domain(host) {
                return CheckResult {
                    blocked: false,
                    rule: None,
                    category: "protected".to_string(),
                    cosmetic_selectors,
                    error: None,
                };
            }
        }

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
        let mut selectors: BTreeSet<String> = self
            .generic_cosmetics
            .iter()
            .filter(|s| !is_excluded_cosmetic_selector(s))
            .cloned()
            .collect();

        if let Some(host) = page_host {
            let normalized = normalize_domain(host);
            let labels: Vec<&str> = normalized.split('.').collect();
            for start in 0..labels.len() {
                let suffix = labels[start..].join(".");
                if let Some(domain_rules) = self.domain_cosmetics.get(&suffix) {
                    for sel in domain_rules {
                        if !is_excluded_cosmetic_selector(sel) {
                            selectors.insert(sel.clone());
                        }
                    }
                }
            }
            for start in 0..labels.len() {
                let suffix = labels[start..].join(".");
                if let Some(excluded) = self.domain_cosmetic_exceptions.get(&suffix) {
                    for sel in excluded {
                        selectors.remove(sel);
                    }
                }
            }
        }

        selectors.into_iter().collect()
    }
}

/// Serializes and writes compiled DNR rules to disk cleanly (creating parent dirs if needed).
pub fn write_dnr_rules_file(rules: &[DnrRule], output_path: &Path) -> Result<(), String> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create output directory {}: {e}",
                    parent.display()
                )
            })?;
        }
    }

    let json = serde_json::to_string_pretty(rules)
        .map_err(|e| format!("failed to serialize DNR rules: {e}"))?;

    let tmp_path = output_path.with_extension("json.tmp");
    if fs::write(&tmp_path, &json).is_ok() {
        if fs::rename(&tmp_path, output_path).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_file(&tmp_path);
    }

    fs::write(output_path, &json)
        .map_err(|e| format!("failed to write DNR rules to {}: {e}", output_path.display()))
}

fn pattern_targets_protected_domain(pattern: &str) -> bool {
    let lower = pattern.to_ascii_lowercase();
    PROTECTED_DOMAINS
        .iter()
        .any(|protected| lower.contains(protected))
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
