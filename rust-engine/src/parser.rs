/// Parsed rule variants supporting EasyList network/cosmetic/exception rules and hosts files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedRule {
    DomainBlock {
        domain: String,
        raw_rule: String,
        category: String,
        third_party_only: bool,
    },
    DomainException {
        domain: String,
        raw_rule: String,
    },
    DomainPathBlock {
        domain: String,
        path_pattern: String,
        raw_rule: String,
        category: String,
        third_party_only: bool,
    },
    PatternBlock {
        pattern: String,
        raw_rule: String,
        category: String,
        third_party_only: bool,
    },
    PatternException {
        pattern: String,
        raw_rule: String,
    },
    CosmeticGeneric {
        selector: String,
    },
    CosmeticDomain {
        domains: Vec<String>,
        selector: String,
    },
    CosmeticExceptionGeneric {
        selector: String,
    },
    CosmeticExceptionDomain {
        domains: Vec<String>,
        selector: String,
    },
}

const IGNORED_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "0.0.0.0",
    "127.0.0.1",
    "::1",
];

/// Parses multi-line EasyList and hosts format content into structured rules.
pub fn parse_rules(content: &str) -> Vec<ParsedRule> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('!')
            || line.starts_with("[Adblock")
        {
            continue;
        }

        // Cosmetic exception rules: `#@#selector` or `domain1,domain2#@#selector`
        if let Some(idx) = line.find("#@#") {
            let domain_part = line[..idx].trim();
            let selector = line[idx + 3..].trim();
            if selector.is_empty() {
                continue;
            }
            if domain_part.is_empty() {
                rules.push(ParsedRule::CosmeticExceptionGeneric {
                    selector: selector.to_string(),
                });
            } else {
                let domains: Vec<String> = domain_part
                    .split(',')
                    .map(|d| normalize_domain(d.trim()))
                    .filter(|d| !d.is_empty() && !d.starts_with('~'))
                    .collect();
                if !domains.is_empty() {
                    rules.push(ParsedRule::CosmeticExceptionDomain {
                        domains,
                        selector: selector.to_string(),
                    });
                }
            }
            continue;
        }

        // Ignore hosts-style `# comment` lines, while preserving `##selector` cosmetic rules.
        if line.starts_with('#') && !line.starts_with("##") {
            continue;
        }

        // Cosmetic hiding rules: `##selector` or `domain1,domain2##selector`
        if let Some(idx) = line.find("##") {
            let domain_part = line[..idx].trim();
            let selector = line[idx + 2..].trim();
            if selector.is_empty() {
                continue;
            }
            if domain_part.is_empty() {
                rules.push(ParsedRule::CosmeticGeneric {
                    selector: selector.to_string(),
                });
            } else {
                let domains: Vec<String> = domain_part
                    .split(',')
                    .map(|d| normalize_domain(d.trim()))
                    .filter(|d| !d.is_empty() && !d.starts_with('~'))
                    .collect();
                if !domains.is_empty() {
                    rules.push(ParsedRule::CosmeticDomain {
                        domains,
                        selector: selector.to_string(),
                    });
                }
            }
            continue;
        }

        // Hosts format: `0.0.0.0 domain1 [domain2 ...] [# comment]` or `127.0.0.1 domain`
        if let Some(host_rules) = try_parse_hosts_line(line) {
            rules.extend(host_rules);
            continue;
        }

        // Exception / allowlist rules (`@@...`)
        if let Some(rest) = line.strip_prefix("@@") {
            if let Some(rule) = parse_exception_rule(line, rest) {
                rules.push(rule);
            }
            continue;
        }

        // Standard EasyList network block rule
        if let Some(rule) = parse_network_block_rule(line) {
            rules.push(rule);
        }
    }
    rules
}

fn try_parse_hosts_line(line: &str) -> Option<Vec<ParsedRule>> {
    let stripped = match line.find('#') {
        Some(idx) => line[..idx].trim(),
        None => line,
    };
    let mut parts = stripped.split_whitespace();
    let ip = parts.next()?;
    if ip != "0.0.0.0" && ip != "127.0.0.1" && ip != "::" && ip != "::0" {
        return None;
    }

    let mut out = Vec::new();
    for host in parts {
        let domain = normalize_domain(host);
        if domain.is_empty() || !domain.contains('.') || IGNORED_HOSTS.contains(&domain.as_str()) {
            continue;
        }
        out.push(ParsedRule::DomainBlock {
            domain,
            raw_rule: stripped.to_string(),
            category: "hosts".to_string(),
            third_party_only: false,
        });
    }
    Some(out)
}

fn parse_exception_rule(raw_line: &str, body: &str) -> Option<ParsedRule> {
    let (rule_part, _opts) = split_options(body);
    let rule_part = rule_part.trim();
    if rule_part.is_empty() {
        return None;
    }

    if let Some(anchored) = rule_part.strip_prefix("||") {
        let cleaned = anchored.trim_end_matches('^').trim_end_matches('|');
        if !cleaned.contains('/') && !cleaned.contains('*') {
            let domain = normalize_domain(cleaned);
            if !domain.is_empty() {
                return Some(ParsedRule::DomainException {
                    domain,
                    raw_rule: raw_line.to_string(),
                });
            }
        }
        let pattern = cleaned.trim_end_matches('^').to_ascii_lowercase();
        if !pattern.is_empty() {
            return Some(ParsedRule::PatternException {
                pattern,
                raw_rule: raw_line.to_string(),
            });
        }
        return None;
    }

    let pattern = rule_part
        .trim_matches('|')
        .trim_end_matches('^')
        .to_ascii_lowercase();
    if pattern.is_empty() {
        return None;
    }
    Some(ParsedRule::PatternException {
        pattern,
        raw_rule: raw_line.to_string(),
    })
}

fn parse_network_block_rule(raw_line: &str) -> Option<ParsedRule> {
    let (rule_part, options) = split_options(raw_line);
    let rule_part = rule_part.trim();
    if rule_part.is_empty() {
        return None;
    }

    let (third_party_only, is_popup_opt) = parse_options(options);
    let category = infer_category(raw_line, is_popup_opt);

    // Wildcard host rule: `*://*.adnetwork.com/*`
    if let Some(after_scheme) = rule_part.strip_prefix("*://*.") {
        let stripped = after_scheme.trim_end_matches("/*").trim_end_matches('*');
        if !stripped.contains('/') && !stripped.contains('*') {
            let domain = normalize_domain(stripped);
            if !domain.is_empty() {
                return Some(ParsedRule::DomainBlock {
                    domain,
                    raw_rule: raw_line.to_string(),
                    category,
                    third_party_only,
                });
            }
        }
    }

    // Domain anchor rule: `||doubleclick.net^` or `||example.com/ads/banner.js`
    if let Some(anchored) = rule_part.strip_prefix("||") {
        let trimmed = anchored.trim_end_matches('^').trim_end_matches('|');
        if let Some(slash_idx) = trimmed.find('/') {
            let domain = normalize_domain(&trimmed[..slash_idx]);
            let path_pattern = trimmed[slash_idx..]
                .trim_end_matches('^')
                .replace('*', "")
                .to_ascii_lowercase();
            if !domain.is_empty() && !path_pattern.is_empty() {
                return Some(ParsedRule::DomainPathBlock {
                    domain,
                    path_pattern,
                    raw_rule: raw_line.to_string(),
                    category,
                    third_party_only,
                });
            }
        } else if !trimmed.contains('*') {
            let domain = normalize_domain(trimmed);
            if !domain.is_empty() {
                return Some(ParsedRule::DomainBlock {
                    domain,
                    raw_rule: raw_line.to_string(),
                    category,
                    third_party_only,
                });
            }
        }
    }

    // Substring / path rule (strip EasyList boundary markers and surrounding wildcards)
    let cleaned = rule_part
        .trim_matches('|')
        .trim_matches('*')
        .trim_end_matches('^')
        .to_ascii_lowercase();
    if cleaned.len() < 3 {
        return None;
    }

    // If a bare domain line is supplied (e.g. `ads.badsite.com`), index it in the domain trie.
    if !cleaned.contains('/') && !cleaned.contains('*') && is_plausible_domain(&cleaned) {
        return Some(ParsedRule::DomainBlock {
            domain: normalize_domain(&cleaned),
            raw_rule: raw_line.to_string(),
            category,
            third_party_only,
        });
    }

    Some(ParsedRule::PatternBlock {
        pattern: cleaned.replace('*', ""),
        raw_rule: raw_line.to_string(),
        category,
        third_party_only,
    })
}

fn split_options(rule: &str) -> (&str, Option<&str>) {
    match rule.rfind('$') {
        Some(idx) if idx > 0 => (&rule[..idx], Some(&rule[idx + 1..])),
        _ => (rule, None),
    }
}

fn parse_options(options: Option<&str>) -> (bool, bool) {
    let mut third_party_only = false;
    let mut is_popup = false;
    if let Some(opts) = options {
        for opt in opts.split(',') {
            match opt.trim().to_ascii_lowercase().as_str() {
                "third-party" | "3p" => third_party_only = true,
                "popup" | "popunder" => is_popup = true,
                _ => {}
            }
        }
    }
    (third_party_only, is_popup)
}

fn infer_category(raw_rule: &str, is_popup_opt: bool) -> String {
    let lower = raw_rule.to_ascii_lowercase();
    if is_popup_opt
        || lower.contains("popunder")
        || lower.contains("popads")
        || lower.contains("popcash")
        || lower.contains("propellerads")
        || lower.contains("adcash")
        || lower.contains("onclickads")
    {
        return "popunder".to_string();
    }
    if lower.contains("malware")
        || lower.contains("phish")
        || lower.contains("cryptominer")
        || lower.contains("coinhive")
    {
        return "malware".to_string();
    }
    if lower.contains("analytics")
        || lower.contains("tracker")
        || lower.contains("telemetry")
        || lower.contains("scorecardresearch")
        || lower.contains("hotjar")
        || lower.contains("mixpanel")
        || lower.contains("segment.io")
        || lower.contains("fullstory")
        || lower.contains("mouseflow")
        || lower.contains("crazyegg")
        || lower.contains("googletagmanager")
        || lower.contains("metrics.")
    {
        return "tracker".to_string();
    }
    "ad".to_string()
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_plausible_domain(s: &str) -> bool {
    if !s.contains('.') || s.starts_with('.') || s.ends_with('.') {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}
