use crate::model::{Secret, Subscription};
use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

pub(super) struct Filter {
    mode: u8,
    include: Option<AhoCorasick>,
    exclude: Option<AhoCorasick>,
}
fn words(rows: &[Secret]) -> Option<Vec<&str>> {
    if !crate::model::bounded_keywords(rows) {
        return None;
    }
    let mut list: Vec<_> = rows
        .iter()
        .flat_map(|s| s.0.split('|'))
        .filter(|w| !w.is_empty())
        .collect();
    list.sort_unstable();
    list.dedup();
    Some(list)
}
fn compile(rows: &[Secret], active: bool) -> Option<Option<AhoCorasick>> {
    let terms = words(rows)?;
    if !active || terms.is_empty() {
        return Some(None);
    }
    // Only membership matters. Lexical ordering puts shorter prefixes first.
    // Avoid accumulating all suffix matches or constructing a full DFA.
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostFirst)
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .build(terms)
        .ok()
        .map(Some)
}
impl Filter {
    pub(super) fn new(s: &Subscription) -> Option<Self> {
        let mode = s.filter_mode;
        if mode > 4 {
            return None;
        }
        Some(Self {
            mode,
            include: compile(&s.include, matches!(mode, 2..=4))?,
            exclude: compile(&s.exclude, matches!(mode, 1 | 3 | 4))?,
        })
    }
    pub(super) fn accepts(&self, name: &str) -> bool {
        let keep = || self.include.as_ref().is_some_and(|ac| ac.is_match(name));
        let discard = || self.exclude.as_ref().is_some_and(|ac| ac.is_match(name));
        match self.mode {
            0 => true,
            1 => !discard(),
            2 => keep(),
            3 => keep() || !discard(),
            4 => !discard() && keep(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn long_patterns_with_dense_suffix_matches_have_bounded_storage() {
        let mut rows: Vec<Secret> = (1..=64).map(|n| "a".repeat(n).into()).collect();
        for n in 64..256 {
            rows.push(format!("{n:03}{}", "a".repeat(253)).into());
        }
        let matcher = compile(&rows, true).unwrap().unwrap();
        assert!(matcher.is_match("zab"));
        assert!(!matcher.is_match(&"b".repeat(1024)));
        assert!(
            matcher.memory_usage() < 4 * 1024 * 1024,
            "{} matcher bytes",
            matcher.memory_usage()
        );
    }
    #[test]
    fn remove_duplicates_after_enforcing_the_input_budget() {
        let mut list = vec![Secret::from("a|aa|aa|a"); 256];
        assert_eq!(words(&list).unwrap(), ["a", "aa"]);
        list[0] = "a|a|a|a|a".into();
        assert!(words(&list).is_none());
    }
}
