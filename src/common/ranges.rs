//! Numbers given one by one or by ranges, like `80/443/8000-8100`.

use anyhow::{anyhow, bail, Result};

/// The most ranges one string may have.
const MOST: usize = 28;

/// Parse a string of numbers and ranges, separated by `/` or `,`. None at all
/// stand for every number, and so does `*`: see [`contains`].
///
/// mihomo compat: common/utils/ranges.go newIntRanges. `convert` is Go's
/// `T(val)`: a number too large for the type wraps around.
pub fn parse<T: Ord + Copy>(text: &str, convert: fn(u64) -> T) -> Result<Vec<(T, T)>> {
    let text = text.trim();
    if text.is_empty() || text == "*" {
        return Ok(Vec::new());
    }
    let items: Vec<&str> = text.split(['/', ',']).collect();
    if items.len() > MOST {
        bail!("intRanges error, too many ranges to use, maximum support {MOST} ranges");
    }
    parse_list(items, convert)
}

/// Parse a list of numbers and ranges. The ends of one may trade places, and a
/// blank stands for 0.
///
/// mihomo compat: ranges.go newIntRangesFromList, range.go newIntRange.
pub fn parse_list<'a, T: Ord + Copy>(
    items: impl IntoIterator<Item = &'a str>,
    convert: fn(u64) -> T,
) -> Result<Vec<(T, T)>> {
    let mut ranges = Vec::new();
    for item in items.into_iter().filter(|item| !item.is_empty()) {
        let item = item.trim();
        let number = |text: &str| {
            let digits = text.trim_matches(['[', ' ', ']']);
            let is_number = digits.bytes().all(|byte| byte.is_ascii_digit());
            let number = digits.parse().ok().filter(|_| is_number);
            let number = number.ok_or_else(|| anyhow!("invalid range: {item}"))?;
            anyhow::Ok(convert(number))
        };
        let (one, other) = match item.split_once('-') {
            _ if item.is_empty() => (convert(0), convert(0)),
            Some((one, other)) => (number(one)?, number(other)?),
            None => (number(item)?, number(item)?),
        };
        ranges.push((one.min(other), one.max(other)));
    }
    Ok(ranges)
}

/// Whether `number` is in one of `ranges`, or there are none.
///
/// mihomo compat: ranges.go IntRanges.Check.
pub fn contains<T: PartialOrd>(ranges: &[(T, T)], number: T) -> bool {
    ranges.is_empty()
        || ranges
            .iter()
            .any(|(first, last)| *first <= number && number <= *last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_ranges_of_them() {
        let ports = |text: &str| parse(text, |port| port as u16);
        for (text, expected) in [
            ("80", &[(80, 80)][..]),
            ("80/443,8000-8100", &[(80, 80), (443, 443), (8000, 8100)]),
            (" 90 - 80 ", &[(80, 90)]),
            ("[80]/[90 - 100]", &[(80, 80), (90, 100)]),
            ("/80//", &[(80, 80)]),
            ("80/ ", &[(80, 80)]),
            ("80/ /443", &[(80, 80), (0, 0), (443, 443)]),
            ("65616", &[(80, 80)]),
            ("*", &[]),
            ("", &[]),
        ] {
            assert_eq!(ports(text).unwrap(), expected, "{text:?}");
        }
        for text in ["x", "80/x", "80-", "-80", "80-90-100", "+80", "8 0", "80/*"] {
            let item = text.rsplit('/').next().unwrap();
            let error = ports(text).unwrap_err().to_string();
            assert_eq!(error, format!("invalid range: {item}"));
        }
        ports(&["1"; 28].join("/")).unwrap();
        assert!(ports(&["1"; 29].join("/")).is_err());

        for (text, number, expected) in [
            ("", 7, true),
            ("7", 7, true),
            ("1-6/8-10", 7, false),
            ("1-6/7-10", 7, true),
            ("10-7", 7, true),
        ] {
            assert_eq!(contains(&ports(text).unwrap(), number), expected, "{text}");
        }
    }
}
