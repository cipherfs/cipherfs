//! Gitignore matching for local-only entries, layered like git: shared policy
//! patterns, then this device's patterns, then in-tree rule files where the
//! nearest directory wins.

use crate::core::{Error, Result};
use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::sync::Arc;

/// Reject a pattern list that does not parse under gitignore syntax.
pub(in crate::core) fn check_patterns(patterns: &[String]) -> Result<()> {
    let mut builder = GitignoreBuilder::new(".");
    for pattern in patterns {
        builder
            .add_line(None, pattern)
            .map_err(|_| Error::InvalidConfig(format!("Invalid gitignore pattern: {pattern}")))?;
    }
    builder
        .build()
        .map(drop)
        .map_err(|_| Error::InvalidConfig("Invalid gitignore pattern list".into()))
}

/// Compile lines, skipping any that do not parse: a signed record or a rule
/// file written elsewhere must never make local file creation fail.
pub(in crate::core) fn compile<'a>(lines: impl IntoIterator<Item = &'a str>) -> Gitignore {
    let mut builder = GitignoreBuilder::new(".");
    for line in lines {
        if builder.add_line(None, line).is_err() {
            tracing::debug!(
                error_code = "local_only_pattern_skipped",
                "Skipped an invalid local-only pattern"
            );
        }
    }
    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

/// Compiled rules of one source with the lines that produced them.
#[derive(Clone)]
pub(in crate::core) struct Compiled {
    pub(in crate::core) lines: Vec<String>,
    pub(in crate::core) rules: Arc<Gitignore>,
}

impl Compiled {
    pub(in crate::core) fn new(lines: Vec<String>) -> Self {
        let rules = Arc::new(compile(lines.iter().map(String::as_str)));
        Self { lines, rules }
    }
}

/// The rule layers that apply to one path.
pub(in crate::core) struct Layers<'a> {
    pub(in crate::core) policy: &'a Gitignore,
    pub(in crate::core) local: &'a Gitignore,
    /// Rule files of ancestor directories: (directory, rules), any order.
    pub(in crate::core) trees: &'a [(String, Arc<Gitignore>)],
}

fn verdict(matched: Match<&ignore::gitignore::Glob>) -> Option<bool> {
    match matched {
        Match::Ignore(_) => Some(true),
        Match::Whitelist(_) => Some(false),
        Match::None => None,
    }
}

impl Layers<'_> {
    /// The decision for exactly `path`, ignoring its parents.
    fn decide(&self, path: &str, is_dir: bool) -> bool {
        // Deepest rule file directory first.
        let mut order: Vec<&(String, Arc<Gitignore>)> = self
            .trees
            .iter()
            .filter(|(directory, _)| {
                directory.is_empty()
                    || path
                        .strip_prefix(directory.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .collect();
        order.sort_by_key(|(directory, _)| std::cmp::Reverse(directory.len()));
        for (directory, rules) in order {
            let relative = if directory.is_empty() {
                path
            } else {
                &path[directory.len() + 1..]
            };
            if let Some(decision) = verdict(rules.matched(relative, is_dir)) {
                return decision;
            }
        }
        if let Some(decision) = verdict(self.local.matched(path, is_dir)) {
            return decision;
        }
        verdict(self.policy.matched(path, is_dir)).unwrap_or(false)
    }

    /// Whether a new entry at `path` is local-only: the entry itself or any
    /// parent directory is ignored, so a parent cannot be re-included.
    pub(in crate::core) fn is_ignored(&self, path: &str, is_dir: bool) -> bool {
        let mut end = 0;
        loop {
            let next = path[end..].find('/');
            let (prefix, directory) = match next {
                Some(offset) => (&path[..end + offset], true),
                None => (path, is_dir),
            };
            if self.decide(prefix, directory) {
                return true;
            }
            match next {
                Some(offset) => end += offset + 1,
                None => return false,
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn rules(lines: &[&str]) -> Arc<Gitignore> {
        Arc::new(compile(lines.iter().copied()))
    }

    #[test]
    fn invalid_patterns_are_rejected_for_publication_but_skipped_when_compiling() {
        assert!(check_patterns(&["*.o".into(), "target/".into()]).is_ok());
        assert!(check_patterns(&["{a".into()]).is_err());
        assert!(check_patterns(&["a/[z-a]".into()]).is_err());
        let compiled = compile(["{a", "*.tmp"]);
        assert!(compiled.matched("x.tmp", false).is_ignore());
    }

    #[test]
    fn layers_apply_policy_then_local_then_nearest_rule_file_with_negation() {
        let policy = rules(&[".DS_Store", "build/"]);
        let local = rules(&["*.log", "!keep.log"]);
        let trees = [
            (String::new(), rules(&["!build/", "root.tmp"])),
            ("src".to_owned(), rules(&["*.gen", "!root.tmp"])),
            ("src/deep".to_owned(), rules(&["!*.gen"])),
        ];
        let layers = Layers {
            policy: &policy,
            local: &local,
            trees: &trees,
        };
        // Policy only.
        assert!(layers.is_ignored("a/.DS_Store", false));
        // Local overrides nothing here, negates its own pattern.
        assert!(layers.is_ignored("x/debug.log", false));
        assert!(!layers.is_ignored("x/keep.log", false));
        // The root rule file re-includes a directory the policy ignores.
        assert!(!layers.is_ignored("build", true));
        assert!(!layers.is_ignored("build/out.bin", false));
        // Nearest directory wins.
        assert!(layers.is_ignored("src/a.gen", false));
        assert!(!layers.is_ignored("src/deep/a.gen", false));
        assert!(layers.is_ignored("root.tmp", false));
        assert!(!layers.is_ignored("src/root.tmp", false));
        // A file below an ignored directory is ignored even if it matches a negation.
        let ignored_dir = Layers {
            policy: &rules(&["target/"]),
            local: &rules(&["!*.keep"]),
            trees: &[],
        };
        assert!(ignored_dir.is_ignored("target/x.keep", false));
        assert!(ignored_dir.is_ignored("target", true));
        assert!(!ignored_dir.is_ignored("target", false));
        assert!(ignored_dir.is_ignored("a/target/b/c", false));
    }
}
