//! The .dat files of V2Ray: a protobuf message with lists that have a name.
//!
//! mihomo compat: component/geodata/router/config.proto. `GeoSiteList` and
//! `GeoIPList` are alike as far as the lists.

use std::collections::{BTreeSet, HashMap};

use anyhow::{bail, ensure, Result};
use tracing::warn;

/// The fields of a message, each with its number.
pub struct Fields<'a>(pub &'a [u8]);

pub enum Field<'a> {
    Number(u64),
    /// A string, another message, or a number of a fixed size.
    Bytes(&'a [u8]),
}

impl<'a> Fields<'a> {
    fn read(&mut self) -> Result<(u64, Field<'a>)> {
        let tag = self.varint()?;
        let field = match tag & 7 {
            0 => Field::Number(self.varint()?),
            1 => Field::Bytes(self.take(8)?),
            2 => {
                let len = self.varint()?;
                Field::Bytes(self.take(len)?)
            }
            5 => Field::Bytes(self.take(4)?),
            kind => bail!("there is no field of kind {kind}"),
        };
        Ok((tag >> 3, field))
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("a number does not end");
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8]> {
        ensure!(len <= self.0.len() as u64, "the end is missing");
        let (taken, rest) = self.0.split_at(len as usize);
        self.0 = rest;
        Ok(taken)
    }
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u64, Field<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let field = self.read();
        if field.is_err() {
            self.0 = &[];
        }
        Some(field)
    }
}

/// The lists of a file that something refers to, by what it calls them:
/// `[!]name[@attribute…]`. With the `!`, everything but that list is meant. One
/// the file does not have is `None`.
pub struct Lists<T>(HashMap<String, Option<(bool, T)>>);

impl<T> Lists<T> {
    /// Have `parse` read the lists `wanted`, each from its message and the
    /// attributes named.
    ///
    /// mihomo compat: component/geodata/utils.go LoadGeoSiteMatcher and
    /// LoadGeoIPMatcher. A config that refers to a list there is not gets a
    /// warning, where mihomo refuses it.
    pub fn parse(
        content: &[u8],
        wanted: &BTreeSet<String>,
        parse: impl Fn(&[u8], &[String]) -> Result<T>,
    ) -> Result<Self> {
        let messages = messages(content)?;
        let mut lists = HashMap::new();
        for reference in wanted {
            let name = reference.strip_prefix('!').unwrap_or(reference);
            let mut parts = name.split('@').map(|part| part.trim().to_lowercase());
            let message = messages.get(&parts.next().unwrap_or_default());
            let attributes: Vec<_> = parts.filter(|part| !part.is_empty()).collect();
            let list = match message {
                Some(message) => Some((name != reference, parse(message, &attributes)?)),
                None => {
                    warn!("There is no list {reference} in the geo database, it matches nothing");
                    None
                }
            };
            lists.insert(reference.clone(), list);
        }
        Ok(Self(lists))
    }

    pub fn get(&self, reference: &str) -> Option<&T> {
        self.0.get(reference)?.as_ref().map(|(_, list)| list)
    }

    /// Whether what `is_in` a list is what the reference to it stands for.
    pub fn matches(&self, reference: &str, is_in: impl FnOnce(&T) -> bool) -> bool {
        let list = self.0.get(reference).and_then(Option::as_ref);
        list.is_some_and(|(is_negated, list)| is_in(list) != *is_negated)
    }
}

/// The messages with the lists in a file by the names of those, in lower case.
fn messages(content: &[u8]) -> Result<HashMap<String, &[u8]>> {
    let mut messages = HashMap::new();
    for field in Fields(content) {
        let (1, Field::Bytes(message)) = field? else {
            continue;
        };
        let name = Fields(message).find_map(|field| match field {
            Ok((1, Field::Bytes(name))) => Some(String::from_utf8_lossy(name).to_lowercase()),
            _ => None,
        });
        if let Some(name) = name {
            messages.entry(name).or_insert(message);
        }
    }
    ensure!(!messages.is_empty(), "there is no list in it");
    Ok(messages)
}

#[cfg(test)]
pub(super) mod test_support {
    /// A field with bytes.
    pub fn bytes(number: u8, content: &[u8]) -> Vec<u8> {
        let mut field = vec![number << 3 | 2];
        let mut len = content.len();
        while len > 0x7f {
            field.push(len as u8 | 0x80);
            len >>= 7;
        }
        field.push(len as u8);
        field.extend_from_slice(content);
        field
    }

    /// A field with a small number.
    pub fn number(number: u8, value: u8) -> Vec<u8> {
        vec![number << 3, value]
    }

    /// A file with these lists, each with its name and its entries.
    pub fn file(lists: &[(&str, &[Vec<u8>])]) -> Vec<u8> {
        let list = |(name, entries): &(&str, &[Vec<u8>])| {
            let entries = entries.iter().map(|entry| bytes(2, entry));
            let list = [bytes(1, name.as_bytes()), entries.flatten().collect()].concat();
            bytes(1, &list)
        };
        lists.iter().flat_map(list).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{bytes, file, number};
    use super::*;

    #[test]
    fn a_message_is_read_field_by_field() {
        let long = [7; 300];
        let message = [
            number(1, 5),
            vec![2 << 3, 0xac, 0x02],
            bytes(3, b"name"),
            vec![4 << 3 | 1, 1, 2, 3, 4, 5, 6, 7, 8],
            vec![5 << 3 | 5, 1, 2, 3, 4],
            bytes(6, &long),
        ]
        .concat();
        let fields: Result<Vec<_>> = Fields(&message).collect();
        let fields = fields.unwrap();
        let read = fields.iter().map(|(number, field)| match field {
            Field::Number(value) => format!("{number}: {value}"),
            Field::Bytes(bytes) => format!("{number}: {} bytes", bytes.len()),
        });
        let expected = "1: 5, 2: 300, 3: 4 bytes, 4: 8 bytes, 5: 4 bytes, 6: 300 bytes";
        assert_eq!(read.collect::<Vec<_>>().join(", "), expected);

        // One that is cut off has an error where it ends.
        for end in 1..message.len() {
            let fields: Vec<_> = Fields(&message[..end]).collect();
            let errors = fields.iter().filter(|field| field.is_err()).count();
            let is_whole = [2, 5, 11, 20, 25].contains(&end);
            assert_eq!(errors, usize::from(!is_whole), "{end}");
        }
        assert!(Fields(&[0xff; 11]).next().unwrap().is_err());
    }

    #[test]
    fn lists_are_found_by_what_refers_to_them() {
        let entries = [b"a".to_vec(), b"b".to_vec()];
        let content = file(&[("CN", &entries), ("google", &[]), ("cn", &[])]);
        let references = ["cn", "CN", "!cn", " cn @x@ Y ", "google", "gone", "!gone"];
        let wanted = references.map(str::to_string).into();
        let read = |message: &[u8], attributes: &[String]| {
            Ok((Fields(message).count(), attributes.join(",")))
        };
        let lists = Lists::parse(&content, &wanted, read).unwrap();
        for (reference, list) in [
            ("cn", Some((3, ""))),
            ("CN", Some((3, ""))),
            ("!cn", Some((3, ""))),
            (" cn @x@ Y ", Some((3, "x,y"))),
            ("google", Some((1, ""))),
            ("gone", None),
            ("!gone", None),
            // It is there, only nobody wanted it.
            ("!google", None),
        ] {
            let found = lists.get(reference);
            let found = found.map(|(fields, attributes)| (*fields, &attributes[..]));
            assert_eq!(found, list, "{reference}");
            let is_negated = reference.starts_with('!');
            for is_in in [true, false] {
                let matches = list.is_some() && is_in != is_negated;
                assert_eq!(lists.matches(reference, |_| is_in), matches, "{reference}");
            }
        }
        let refused = Lists::parse(&content, &wanted, |_, _| -> Result<()> { bail!("no") });
        assert!(refused.is_err());
    }

    /// Regression: the error page of a server passed for a database without
    /// any list.
    #[test]
    fn what_has_no_list_is_no_such_file() {
        let content = file(&[("cn", &[vec![0; 200]])]);
        assert!(messages(&content).is_ok());
        for content in [
            &b""[..],
            b"<html><head><title>404 Not Found</title></head></html>",
            &content[..100],
            &number(1, 1),
        ] {
            assert!(messages(content).is_err(), "{content:?}");
        }
    }
}
