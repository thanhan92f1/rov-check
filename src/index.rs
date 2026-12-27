//! A prefix index for covering-prefix lookups.
//!
//! Entries are kept in one hash table per prefix length and address family.
//! Finding every entry that covers a prefix of length `L` therefore costs at
//! most `L + 1` hash lookups, and in practice far fewer because only lengths
//! that actually occur are probed (real VRP sets use about 25 IPv4 and 40
//! IPv6 lengths). Memory use is one hash entry per distinct prefix, which is
//! smaller than a bitwise trie for the ~1 million VRPs of the global RPKI.

use std::collections::HashMap;

use crate::prefix::{Afi, Prefix};

#[derive(Clone, Debug)]
struct FamilyIndex<T> {
    /// `by_len[l]` maps left-aligned network bits to the entries for that
    /// exact prefix of length `l`.
    by_len: Vec<HashMap<u128, Vec<T>>>,
    /// Lengths that hold at least one entry, ascending.
    present: Vec<u8>,
}

impl<T> FamilyIndex<T> {
    fn new(afi: Afi) -> Self {
        FamilyIndex {
            by_len: (0..=afi.max_len()).map(|_| HashMap::new()).collect(),
            present: Vec::new(),
        }
    }

    fn insert(&mut self, prefix: Prefix, value: T) {
        let len = prefix.len();
        let table = &mut self.by_len[usize::from(len)];
        if table.is_empty() {
            if let Err(pos) = self.present.binary_search(&len) {
                self.present.insert(pos, len);
            }
        }
        table.entry(prefix.bits()).or_default().push(value);
    }
}

/// Maps prefixes to values and answers "which entries cover this prefix?".
#[derive(Clone, Debug)]
pub struct PrefixIndex<T> {
    v4: FamilyIndex<T>,
    v6: FamilyIndex<T>,
    len: usize,
}

impl<T> Default for PrefixIndex<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PrefixIndex<T> {
    /// Creates an empty index.
    pub fn new() -> Self {
        PrefixIndex {
            v4: FamilyIndex::new(Afi::V4),
            v6: FamilyIndex::new(Afi::V6),
            len: 0,
        }
    }

    fn family(&self, afi: Afi) -> &FamilyIndex<T> {
        match afi {
            Afi::V4 => &self.v4,
            Afi::V6 => &self.v6,
        }
    }

    /// Adds `value` under `prefix`. Several values may share a prefix.
    pub fn insert(&mut self, prefix: Prefix, value: T) {
        match prefix.afi() {
            Afi::V4 => self.v4.insert(prefix, value),
            Afi::V6 => self.v6.insert(prefix, value),
        }
        self.len += 1;
    }

    /// Number of values stored.
    pub fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing has been inserted.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// All stored values, in no particular order.
    pub fn values(&self) -> impl Iterator<Item = &T> + '_ {
        self.v4
            .by_len
            .iter()
            .chain(&self.v6.by_len)
            .flat_map(|table| table.values())
            .flatten()
    }

    /// All values stored under prefixes that cover `prefix` (including an
    /// exact match), from the least to the most specific prefix.
    pub fn covering<'a>(&'a self, prefix: &Prefix) -> impl Iterator<Item = &'a T> + 'a {
        let family = self.family(prefix.afi());
        let prefix = *prefix;
        family
            .present
            .iter()
            .take_while(move |&&l| l <= prefix.len())
            .filter_map(move |&l| family.by_len[usize::from(l)].get(&prefix.truncate(l).bits()))
            .flatten()
    }
}

impl<T> FromIterator<(Prefix, T)> for PrefixIndex<T> {
    fn from_iter<I: IntoIterator<Item = (Prefix, T)>>(iter: I) -> Self {
        let mut index = PrefixIndex::new();
        for (prefix, value) in iter {
            index.insert(prefix, value);
        }
        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn finds_all_covering_entries_in_order() {
        let index: PrefixIndex<&str> = [
            (p("192.0.2.0/24"), "a"),
            (p("192.0.2.0/25"), "b"),
            (p("192.0.2.128/25"), "c"),
            (p("0.0.0.0/0"), "default"),
            (p("192.0.2.0/24"), "a2"),
            (p("2001:db8::/32"), "v6"),
        ]
        .into_iter()
        .collect();
        assert_eq!(index.len(), 6);
        assert_eq!(index.values().count(), 6);
        let got: Vec<_> = index.covering(&p("192.0.2.0/26")).copied().collect();
        assert_eq!(got, vec!["default", "a", "a2", "b"]);
        let got: Vec<_> = index.covering(&p("192.0.2.0/24")).copied().collect();
        assert_eq!(got, vec!["default", "a", "a2"]);
        let got: Vec<_> = index.covering(&p("192.0.2.200/32")).copied().collect();
        assert_eq!(got, vec!["default", "a", "a2", "c"]);
        let got: Vec<_> = index.covering(&p("198.51.100.0/24")).copied().collect();
        assert_eq!(got, vec!["default"]);
        // The IPv4 default route never covers IPv6.
        let got: Vec<_> = index.covering(&p("2001:db8:1::/48")).copied().collect();
        assert_eq!(got, vec!["v6"]);
        assert_eq!(index.covering(&p("::/0")).count(), 0);
    }

    #[test]
    fn host_routes_and_empty_index() {
        let empty: PrefixIndex<u8> = PrefixIndex::default();
        assert!(empty.is_empty());
        assert_eq!(empty.covering(&p("192.0.2.1/32")).count(), 0);

        let mut index = PrefixIndex::new();
        index.insert(p("2001:db8::1/128"), 1);
        index.insert(p("192.0.2.1/32"), 2);
        assert_eq!(index.covering(&p("2001:db8::1/128")).count(), 1);
        assert_eq!(index.covering(&p("2001:db8::/127")).count(), 0);
        assert_eq!(
            index
                .covering(&p("192.0.2.1/32"))
                .copied()
                .collect::<Vec<_>>(),
            vec![2]
        );
    }
}
