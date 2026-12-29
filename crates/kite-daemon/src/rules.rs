//! Domain suffix matcher with strict anti-leak precedence:
//! `proxy_domains` ALWAYS overrides `direct_domains`.

use crate::config::PolicyConfig;
use std::collections::{HashMap, HashSet};

/// Compact starter list of high-confidence domestic suffixes (opt-in via config).
pub const DEFAULT_CN_DIRECT_SUFFIXES: &[&str] = &[
    "cn",
    "qq.com",
    "baidu.com",
    "taobao.com",
    "tmall.com",
    "jd.com",
    "miui.com",
    "xiaomi.com",
    "aliyun.com",
    "aliyuncs.com",
    "bilibili.com",
    "163.com",
    "126.com",
    "zhihu.com",
    "meituan.com",
    "bytedance.com",
    "douyin.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DomainMatch {
    Direct,
    Proxy,
    Unmatched,
}

#[derive(Debug, Clone, Default)]
pub struct DomainRules {
    direct_suffixes: HashSet<String>,
    proxy_suffixes: HashSet<String>,
    domain_pins: HashMap<String, String>,
    block_suffixes: HashSet<String>,
    block_quic_suffixes: HashSet<String>,
}

impl DomainRules {
    pub fn build(direct: &[String], proxy: &[String], include_cn_defaults: bool) -> Self {
        Self::build_full(
            direct,
            proxy,
            include_cn_defaults,
            &HashMap::new(),
            &[],
            &[],
        )
    }

    pub fn build_full(
        direct: &[String],
        proxy: &[String],
        include_cn_defaults: bool,
        domain_pins: &HashMap<String, String>,
        block_domains: &[String],
        block_quic_domains: &[String],
    ) -> Self {
        let mut direct_suffixes: HashSet<String> = direct
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();
        if include_cn_defaults {
            for &s in DEFAULT_CN_DIRECT_SUFFIXES {
                direct_suffixes.insert(s.to_string());
            }
        }
        let proxy_suffixes: HashSet<String> = proxy
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();
        let domain_pins: HashMap<String, String> = domain_pins
            .iter()
            .filter_map(|(k, v)| {
                let norm = normalize_suffix(k);
                let node = v.trim();
                (!norm.is_empty() && !node.is_empty()).then_some((norm, node.to_string()))
            })
            .collect();
        let block_suffixes: HashSet<String> = block_domains
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();
        let block_quic_suffixes: HashSet<String> = block_quic_domains
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            direct_suffixes,
            proxy_suffixes,
            domain_pins,
            block_suffixes,
            block_quic_suffixes,
        }
    }

    pub fn from_policy_config(cfg: &PolicyConfig) -> Self {
        let mut direct_domains = cfg.direct_domains.clone();
        if let Some(ref p) = cfg.direct_domains_file {
            direct_domains.extend(Self::load_suffix_file(std::path::Path::new(p)));
        }
        let mut proxy_domains = cfg.proxy_domains.clone();
        if let Some(ref p) = cfg.proxy_domains_file {
            proxy_domains.extend(Self::load_suffix_file(std::path::Path::new(p)));
        }
        let mut domain_pins: HashMap<String, String> = HashMap::new();
        for (path, node) in &cfg.domain_pin_files {
            for suffix in Self::load_suffix_file(std::path::Path::new(path)) {
                domain_pins.insert(suffix, node.clone());
            }
        }
        for (suffix, node) in &cfg.domain_pins {
            domain_pins.insert(suffix.clone(), node.clone());
        }
        let mut block_domains = cfg.block_domains.clone();
        if let Some(ref p) = cfg.block_domains_file {
            block_domains.extend(Self::load_suffix_file(std::path::Path::new(p)));
        }
        let mut block_quic_domains = cfg.block_quic_domains.clone();
        if let Some(ref p) = cfg.block_quic_domains_file {
            block_quic_domains.extend(Self::load_suffix_file(std::path::Path::new(p)));
        }
        Self::build_full(
            &direct_domains,
            &proxy_domains,
            cfg.direct_cn_defaults,
            &domain_pins,
            &block_domains,
            &block_quic_domains,
        )
    }

    /// Parse newline-delimited domain suffixes (ignoring blank lines and `#` comments).
    pub fn parse_suffix_list(content: &str) -> Vec<String> {
        content
            .lines()
            .map(|line| line.split('#').next().unwrap_or("").trim())
            .filter(|s| !s.is_empty())
            .map(normalize_suffix)
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn load_suffix_file(path: &std::path::Path) -> Vec<String> {
        match std::fs::read_to_string(path) {
            Ok(content) => Self::parse_suffix_list(&content),
            Err(_) => Vec::new(),
        }
    }

    /// Match a domain name against suffix rules in `O(labels)` time.
    /// Proxy rules always win on conflict.
    pub fn match_domain(&self, domain: &str) -> DomainMatch {
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return DomainMatch::Unmatched;
        }
        if matches_any_suffix(&host, &self.proxy_suffixes) {
            return DomainMatch::Proxy;
        }
        if matches_any_suffix(&host, &self.direct_suffixes) {
            return DomainMatch::Direct;
        }
        DomainMatch::Unmatched
    }

    /// Return the pinned node name if `domain` matches a suffix in `domain_pins`
    /// (most-specific suffix wins).
    pub fn match_pin(&self, domain: &str) -> Option<&str> {
        if self.domain_pins.is_empty() {
            return None;
        }
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        if let Some(node) = self.domain_pins.get(&host) {
            return Some(node.as_str());
        }
        let mut rest = host.as_str();
        while let Some((_, tail)) = rest.split_once('.') {
            if let Some(node) = self.domain_pins.get(tail) {
                return Some(node.as_str());
            }
            rest = tail;
        }
        None
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        if self.block_suffixes.is_empty() {
            return false;
        }
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        !host.is_empty() && matches_any_suffix(&host, &self.block_suffixes)
    }

    pub fn is_quic_blocked(&self, domain: &str) -> bool {
        if self.block_quic_suffixes.is_empty() {
            return false;
        }
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        !host.is_empty() && matches_any_suffix(&host, &self.block_quic_suffixes)
    }
}

fn matches_any_suffix(host: &str, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(host) {
        return true;
    }
    let mut rest = host;
    while let Some((_, tail)) = rest.split_once('.') {
        if set.contains(tail) {
            return true;
        }
        rest = tail;
    }
    false
}

fn normalize_suffix(s: &str) -> String {
    s.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_suffix_boundaries_and_prefers_proxy() {
        let rules = DomainRules::build(&[], &["blocked.qq.com".into()], true);
        assert_eq!(rules.match_domain("www.baidu.com"), DomainMatch::Direct);
        assert_eq!(rules.match_domain("connect.rom.miui.com"), DomainMatch::Direct);
        assert_eq!(rules.match_domain("foo.cn."), DomainMatch::Direct);
        // Must not false-match unrelated suffix!
        assert_eq!(rules.match_domain("evilbaidu.com"), DomainMatch::Unmatched);
        // Proxy rule ALWAYS beats domestic direct rule.
        assert_eq!(rules.match_domain("blocked.qq.com"), DomainMatch::Proxy);
        assert_eq!(rules.match_domain("api.blocked.qq.com"), DomainMatch::Proxy);
        assert_eq!(rules.match_domain("www.google.com"), DomainMatch::Unmatched);
    }

    #[test]
    fn parses_external_suffix_rule_files_with_comments() {
        let raw = "\
# domestic domains
.cn
  jd.com   # inline comment

taobao.com.
";
        let list = DomainRules::parse_suffix_list(raw);
        assert_eq!(list, vec!["cn", "jd.com", "taobao.com"]);
    }

    #[test]
    fn matches_domain_pins_and_blocks_by_specificity() {
        let mut pins = HashMap::new();
        pins.insert("instagram.com".into(), "SG".into());
        pins.insert("sub.instagram.com".into(), "HK".into());
        let rules = DomainRules::build_full(
            &["instagram.com".into()],
            &[],
            false,
            &pins,
            &["doubleclick.net".into()],
            &["youtube.com".into()],
        );
        assert_eq!(rules.match_pin("cdn.instagram.com"), Some("SG"));
        assert_eq!(rules.match_pin("api.sub.instagram.com"), Some("HK"));
        assert_eq!(rules.match_pin("evilinstagram.com"), None);
        assert!(rules.is_blocked("ad.doubleclick.net"));
        assert!(!rules.is_blocked("example.com"));
        assert!(rules.is_quic_blocked("rr1.googlevideo.com") == false);
        assert!(rules.is_quic_blocked("www.youtube.com"));
    }
}
