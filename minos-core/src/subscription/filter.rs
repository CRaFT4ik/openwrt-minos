use crate::model::{Secret, Subscription};

pub(super) struct Filter<'a> {
    mode: u8,
    include: Vec<&'a str>,
    exclude: Vec<&'a str>,
}
fn words(rows: &[Secret]) -> Option<Vec<&str>> {
    crate::model::bounded_keywords(rows).then(|| {
        rows.iter()
            .flat_map(|s| s.0.split('|'))
            .filter(|w| !w.is_empty())
            .collect()
    })
}

impl<'a> Filter<'a> {
    pub(super) fn new(s: &'a Subscription) -> Option<Self> {
        // Stored legacy mode 5 has no authoritative global defaults.
        if s.filter_mode > 4 {
            return None;
        }
        Some(Self {
            mode: s.filter_mode,
            include: words(&s.include)?,
            exclude: words(&s.exclude)?,
        })
    }
    pub(super) fn accepts(&self, name: &str) -> bool {
        let keep = || self.include.iter().any(|kw| name.contains(kw));
        let discard = || self.exclude.iter().any(|kw| name.contains(kw));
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
