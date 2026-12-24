//! Android `/data/system/packages.list` UID -> full package name resolver.
//!
//! Eliminates `TASK_COMM_LEN` (15-byte) truncation collisions on Android by
//! mapping kernel UIDs directly to full package names (e.g. `com.tencent.mm`).

use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const DEFAULT_PACKAGES_LIST: &str = "/data/system/packages.list";

#[derive(Debug, Default)]
pub struct PackageMap {
    by_uid: HashMap<u32, String>,
}

impl PackageMap {
    /// Load from `/data/system/packages.list`. Returns an empty map cleanly
    /// on desktop Linux or when unreadable.
    pub fn load_default() -> Self {
        Self::load_from(Path::new(DEFAULT_PACKAGES_LIST))
    }

    pub fn load_from(path: &Path) -> Self {
        let Ok(content) = fs::read_to_string(path) else {
            return Self::default();
        };
        Self::parse(&content)
    }

    pub fn parse(content: &str) -> Self {
        let mut by_uid = HashMap::new();
        for line in content.lines() {
            let mut cols = line.split_whitespace();
            let Some(pkg) = cols.next() else {
                continue;
            };
            let Some(uid_str) = cols.next() else {
                continue;
            };
            let Ok(uid) = uid_str.parse::<u32>() else {
                continue;
            };
            // Keep the first package seen for a shared UID (deterministic).
            by_uid.entry(uid).or_insert_with(|| pkg.to_string());
        }
        Self { by_uid }
    }

    pub fn get(&self, uid: u32) -> Option<&str> {
        self.by_uid
            .get(&uid)
            .or_else(|| self.by_uid.get(&(uid % 100_000)))
            .map(String::as_str)
    }

    pub fn uids_for_package(&self, pkg: &str) -> Vec<u32> {
        self.by_uid
            .iter()
            .filter_map(|(&uid, p)| (p == pkg).then_some(uid))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.by_uid.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &str)> {
        self.by_uid.iter().map(|(&uid, pkg)| (uid, pkg.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_android_packages_list_lines() {
        let sample = "\
com.nb4a.throne 10218 0 /data/user/0/com.nb4a.throne default:targetSdkVersion=35 3003,3003 0 110999 1 com.android.packageinstaller
com.tencent.mm 10150 0 /data/user/0/com.tencent.mm default:targetSdkVersion=34 3003 0 123 1 null
invalid_line_without_uid
com.example.shared 10150 0 /data/user/0/com.example.shared default
";
        let map = PackageMap::parse(sample);
        assert_eq!(map.len(), 2);
        assert_eq!(map.get(10218), Some("com.nb4a.throne"));
        assert_eq!(map.get(10150), Some("com.tencent.mm"));
        // Android dual-app / work-profile UID (user 999 -> 99900000 + app_id).
        assert_eq!(map.get(99910150), Some("com.tencent.mm"));
        assert_eq!(map.get(99999), None);
        assert_eq!(map.uids_for_package("com.tencent.mm"), vec![10150]);
    }
}
