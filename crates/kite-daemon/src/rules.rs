//! Domain suffix matcher with strict anti-leak precedence:
//! `proxy_domains` ALWAYS overrides `direct_domains`.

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
    direct_suffixes: Vec<String>,
    proxy_suffixes: Vec<String>,
}

impl DomainRules {
    pub fn build(direct: &[String], proxy: &[String], include_cn_defaults: bool) -> Self {
        let mut direct_suffixes: Vec<String> = direct
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();
        if include_cn_defaults {
            for &s in DEFAULT_CN_DIRECT_SUFFIXES {
                direct_suffixes.push(s.to_string());
            }
        }
        let proxy_suffixes: Vec<String> = proxy
            .iter()
            .map(|s| normalize_suffix(s))
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            direct_suffixes,
            proxy_suffixes,
        }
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

    /// Match a domain name against suffix rules. Proxy rules win on conflict.
    pub fn match_domain(&self, domain: &str) -> DomainMatch {
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return DomainMatch::Unmatched;
        }
        if self
            .proxy_suffixes
            .iter()
            .any(|s| matches_suffix(&host, s))
        {
            return DomainMatch::Proxy;
        }
        if self
            .direct_suffixes
            .iter()
            .any(|s| matches_suffix(&host, s))
        {
            return DomainMatch::Direct;
        }
        DomainMatch::Unmatched
    }
}

fn normalize_suffix(s: &str) -> String {
    s.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn matches_suffix(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    host.strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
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
}
