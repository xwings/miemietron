//! Names that refer to others until they come back to themselves.

use std::collections::{BTreeMap, BTreeSet};

/// The names on a way that leads back to its beginning, if there is one.
pub fn find<'a>(leads_to: &BTreeMap<&'a str, Vec<&'a str>>) -> Option<Vec<&'a str>> {
    // Whatever leads to none that is left is not on such a way.
    let mut left: BTreeSet<&str> = leads_to.keys().copied().collect();
    loop {
        let is_end = |name: &&str| !leads_to[name].iter().any(|next| left.contains(next));
        let ends: Vec<&str> = left.iter().copied().filter(is_end).collect();
        if ends.is_empty() {
            break;
        }
        for name in ends {
            left.remove(name);
        }
    }
    // The others all lead to one another, so any way among them returns.
    let mut way = vec![*left.first()?];
    loop {
        let mut further = leads_to[way.last()?].iter().copied();
        let next = further.find(|next| left.contains(next))?;
        if let Some(at) = way.iter().position(|name| *name == next) {
            return Some(way.split_off(at));
        }
        way.push(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ways_that_return_are_found() {
        let find = |names: &[(&'static str, &[&'static str])]| {
            find(
                &names
                    .iter()
                    .map(|(name, to)| (*name, to.to_vec()))
                    .collect(),
            )
        };
        assert_eq!(find(&[]), None);
        // Two ways to the same place are none, nor is one to something else.
        let tree: &[_] = &[
            ("a", &["b", "c"][..]),
            ("b", &["d"]),
            ("c", &["d", "x"]),
            ("d", &[]),
        ];
        assert_eq!(find(tree), None);
        assert_eq!(find(&[("a", &["x", "a"])]), Some(vec!["a"]));
        // What leads to it, and what it leads to, is not part of it.
        let names: &[_] = &[
            ("a", &["b"][..]),
            ("b", &["z", "c"]),
            ("c", &["d"]),
            ("d", &["b"]),
            ("z", &[]),
        ];
        assert_eq!(find(names), Some(vec!["b", "c", "d"]));
    }
}
