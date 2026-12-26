//! Reading YAML with the types mihomo makes of it.

use anyhow::Result;
use serde::de::value::{MapDeserializer, SeqDeserializer};
use serde::de::{DeserializeOwned, Deserializer, IntoDeserializer, Visitor};
use serde::forward_to_deserialize_any;
use serde_yaml::{Error, Value};

/// Read a document. Merge keys are resolved, and fields without a value count
/// as missing.
///
/// mihomo compat: gopkg.in/yaml.v3 resolves merge keys (`<<: *anchor`)
/// natively. serde_yaml does not unless we call `apply_merge` on the raw value
/// first — without this, Chinese subscription/OpenClash templates that share
/// group/provider defaults via `<<:` silently lose the merged fields.
pub fn parse<T: DeserializeOwned>(yaml: &str) -> Result<T> {
    let mut value: Value = serde_yaml::from_str(yaml)?;
    value
        .apply_merge()
        .map_err(|e| anyhow::anyhow!("failed to resolve YAML merge keys: {e}"))?;
    drop_empty_fields(&mut value);
    Ok(decode(value)?)
}

/// Make a `T` of a value, converting scalars of another type.
///
/// mihomo compat: common/structure with `WeaklyTypedInput`, through which go
/// proxies, groups and providers, and yaml.v3, which reads the rest: strings
/// may be numbers, numbers strings, and a bool a number or `yes` and `on`.
pub fn decode<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    T::deserialize(Loose(value))
}

/// Remove fields without a value, and such items of plain lists.
///
/// mihomo compat: yaml.v3 leaves the default in place for `secret:`, where
/// serde sees a null, and skips an empty item in a list of strings. In `sniff:`
/// a protocol without options is still one to sniff for.
fn drop_empty_fields(value: &mut Value) {
    match value {
        Value::Mapping(fields) => {
            fields.retain(|_, value| !value.is_null());
            for (name, value) in fields.iter_mut() {
                if name != "sniff" {
                    drop_empty_fields(value);
                }
            }
        }
        Value::Sequence(items) => {
            if !items.iter().any(Value::is_mapping) {
                items.retain(|item| !item.is_null());
            }
            items.iter_mut().for_each(drop_empty_fields);
        }
        _ => {}
    }
}

/// A value that turns into the type it is asked for if it can.
struct Loose(Value);

impl Loose {
    fn number(self) -> Value {
        let Value::String(text) = &self.0 else {
            return match self.0.as_f64() {
                Some(float) if self.0.is_f64() => Value::from(float as i64),
                _ => self.0,
            };
        };
        // mihomo compat: strconv.ParseInt with base 0.
        let digits = |prefix, radix| {
            let digits = text.strip_prefix(prefix)?;
            i64::from_str_radix(digits, radix).ok()
        };
        let signed = text.parse().ok();
        let signed = signed.or_else(|| digits("0x", 16).or_else(|| digits("0o", 8)));
        match (signed, text.parse::<u64>()) {
            (Some(number), _) => Value::from(number),
            (None, Ok(number)) => Value::from(number),
            (None, Err(_)) => self.0,
        }
    }

    fn bool(self) -> Value {
        let is_true = match &self.0 {
            Value::Number(number) => number.as_i64().map(|number| number != 0),
            Value::String(text) => match text.to_ascii_lowercase().as_str() {
                "y" | "yes" | "on" => Some(true),
                "n" | "no" | "off" => Some(false),
                _ => None,
            },
            _ => None,
        };
        is_true.map_or(self.0, Value::Bool)
    }

    /// An empty document, or an entry without a value, has no fields.
    fn fields(self) -> Self {
        match self.0 {
            Value::Null => Loose(Value::Mapping(Default::default())),
            _ => self,
        }
    }

    fn string(self) -> Value {
        match self.0 {
            Value::Number(number) => Value::String(number.to_string()),
            Value::Bool(is_true) => Value::String(is_true.to_string()),
            other => other,
        }
    }
}

macro_rules! convert {
    ($($method:ident => $conversion:ident,)*) => {
        $(fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            self.$conversion().deserialize_any(visitor)
        })*
    };
}

impl<'de> Deserializer<'de> for Loose {
    type Error = Error;

    convert! {
        deserialize_bool => bool,
        deserialize_u8 => number,
        deserialize_u16 => number,
        deserialize_u32 => number,
        deserialize_u64 => number,
        deserialize_i8 => number,
        deserialize_i16 => number,
        deserialize_i32 => number,
        deserialize_i64 => number,
        deserialize_str => string,
        deserialize_string => string,
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            Value::Mapping(fields) => {
                let fields = fields.into_iter().map(|(name, v)| (Loose(name), Loose(v)));
                visitor.visit_map(MapDeserializer::new(fields))
            }
            Value::Sequence(items) => {
                visitor.visit_seq(SeqDeserializer::new(items.into_iter().map(Loose)))
            }
            other => other.deserialize_any(visitor),
        }
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.fields().deserialize_any(visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.fields().deserialize_any(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            Value::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.0.deserialize_enum(name, variants, visitor)
    }

    forward_to_deserialize_any! {
        i128 u128 f32 f64 char bytes byte_buf unit unit_struct seq tuple
        tuple_struct identifier ignored_any
    }
}

impl<'de> IntoDeserializer<'de, Error> for Loose {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[derive(Debug, PartialEq, serde::Deserialize)]
    struct Options {
        text: Option<String>,
        count: Option<u16>,
        flag: Option<bool>,
        list: Option<Vec<String>>,
        #[serde(flatten)]
        rest: HashMap<String, Value>,
    }

    fn options(yaml: &str) -> Result<Options> {
        parse(yaml)
    }

    /// mihomo compat: structure.go decodeString, decodeInt and decodeBool with
    /// `WeaklyTypedInput`, and yaml.v3 decode.go scalar.
    #[test]
    fn scalars_turn_into_the_type_of_the_field() {
        for (yaml, expected) in [
            ("123456", Some("123456")),
            ("12345678901234567890", Some("12345678901234567890")),
            ("0123", Some("0123")),
            ("true", Some("true")),
            ("''", Some("")),
            ("", None),
        ] {
            let got = options(&format!("text: {yaml}")).unwrap();
            assert_eq!(got.text.as_deref(), expected, "{yaml}");
        }
        for (yaml, expected) in [
            ("'443'", Some(443)),
            ("443.0", Some(443)),
            ("'0x10'", Some(16)),
            ("70000", None),
            ("'-1'", None),
            ("many", None),
        ] {
            let got = options(&format!("count: {yaml}"));
            assert_eq!(got.ok().and_then(|got| got.count), expected, "{yaml}");
        }
        for (yaml, expected) in [
            ("1", Some(true)),
            ("0", Some(false)),
            ("yes", Some(true)),
            ("Off", Some(false)),
            ("maybe", None),
        ] {
            let got = options(&format!("flag: {yaml}"));
            assert_eq!(got.ok().and_then(|got| got.flag), expected, "{yaml}");
        }
        let got = options("list: [1, b]").unwrap();
        assert_eq!(got.list.unwrap(), ["1", "b"]);
        let got = options("list:\n  -\n  - b\n").unwrap();
        assert_eq!(got.list.unwrap(), ["b"]);
        assert!(options("text: [a]").is_err() && options("list: a").is_err());
        assert!(options("").unwrap().rest.is_empty());
    }

    /// What nobody asks for in particular stays as it is.
    #[test]
    fn other_values_keep_their_type() {
        let yaml = "one: 1\nmany: [1, '1', true]\nnested: {number: 1.5, text: '2'}\n";
        let rest: Value = serde_yaml::from_str(yaml).unwrap();
        let got = options(yaml).unwrap();
        assert_eq!(serde_yaml::to_value(got.rest).unwrap(), rest);
        assert_eq!(decode::<Value>(rest.clone()).unwrap(), rest);
    }
}
