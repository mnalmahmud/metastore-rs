//! Shared rules of the snapshot's JSON form.
#![forbid(unsafe_code)]
use serde::{
    Deserialize, Deserializer, Serializer,
    de::{Error, IntoDeserializer, MapAccess, SeqAccess, Visitor},
};
use std::{collections::BTreeMap, fmt, marker::PhantomData};

/// An optional field that rejects an explicit null.
pub fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}
/// A field that is left out instead of being written empty.
pub fn filled<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default + PartialEq,
{
    let value = T::deserialize(d)?;
    if empty(&value) {
        return Err(D::Error::custom("empty value"));
    }
    Ok(value)
}
pub fn empty<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Reads a struct only from an object and a plain enum only from a string.
/// Serde's derived types would also take a list of fields or `{"file":null}`.
pub struct Strict<D>(pub D);
impl<'de, D: Deserializer<'de>> Deserializer<'de> for Strict<D> {
    type Error = D::Error;
    fn deserialize_any<V: Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, D::Error> {
        self.0.deserialize_map(v)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        v: V,
    ) -> std::result::Result<V::Value, D::Error> {
        struct Word<V>(V);
        impl<'de, V: Visitor<'de>> Visitor<'de> for Word<V> {
            type Value = V::Value;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a name")
            }
            fn visit_str<E: Error>(self, s: &str) -> std::result::Result<V::Value, E> {
                self.0.visit_enum(s.into_deserializer())
            }
        }
        self.0.deserialize_str(Word(v))
    }
    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}
/// Decode a type marked `#[serde(remote = "Self")]` through [`Strict`].
macro_rules! strict {
    ($name:ident, write) => {
        crate::wire::strict!($name);
        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                Self::serialize(self, s)
            }
        }
    };
    ($name:ident) => {
        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<Self, D::Error> {
                Self::deserialize(crate::wire::Strict(d))
            }
        }
    };
}
pub(crate) use strict;

/// A map whose keys may not repeat. Serde would keep the last one.
pub fn unique<'de, D, K, V>(d: D) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct Unique<K, V>(PhantomData<(K, V)>);
    impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Visitor<'de> for Unique<K, V> {
        type Value = BTreeMap<K, V>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry()? {
                if out.insert(key, value).is_some() {
                    return Err(M::Error::custom("duplicate key"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Unique(PhantomData))
}

/// Names in their written order, each with the bit it stands for.
pub type Names = [Bit];
pub type Bit = (&'static str, u64);
/// Read a list of words one at a time, as a snapshot can have millions of them.
pub fn words<'de, D: Deserializer<'de>>(
    d: D,
    each: impl FnMut(&str) -> Result<(), String>,
) -> Result<(), D::Error> {
    struct Words<F>(F);
    impl<'de, F: FnMut(&str) -> Result<(), String>> Visitor<'de> for Words<F> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a list of words")
        }
        fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
            while let Some(word) = seq.next_element::<String>()? {
                (self.0)(&word).map_err(A::Error::custom)?;
            }
            Ok(())
        }
    }
    d.deserialize_seq(Words(each))
}
/// People also write these lists, so any order is read.
pub fn read_names<'de, D: Deserializer<'de>>(
    d: D,
    names: impl Iterator<Item = Bit> + Clone,
) -> Result<u64, D::Error> {
    let mut bits = 0;
    words(d, |word| {
        let known = names.clone().find(|(name, _)| *name == word);
        let (_, bit) = known.ok_or_else(|| unknown(word, names.clone()))?;
        if bits & bit != 0 {
            return Err(format!("{word:?} is there twice"));
        }
        bits |= bit;
        Ok(())
    })?;
    Ok(bits)
}
pub fn unknown(word: &str, names: impl Iterator<Item = Bit>) -> String {
    let names: Vec<_> = names.map(|(name, _)| name).collect();
    format!("unknown word {word:?}, use {}", names.join(", "))
}
pub fn write_names<S: Serializer>(
    s: S,
    bits: u64,
    names: impl Iterator<Item = Bit>,
) -> std::result::Result<S::Ok, S::Error> {
    let set = names.filter(|(_, bit)| bits & bit != 0);
    s.collect_seq(set.map(|(name, _)| name))
}

/// Define a set that is written as an ordered list of names.
macro_rules! names {
    ($(#[$meta:meta])* $set:ident { $($bit:ident = $name:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
        pub struct $set(u64);
        const _: () = {
            #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
            enum Index { $($bit),+ }
            #[allow(dead_code)]
            impl $set {
                $(pub const $bit: Self = Self(1 << Index::$bit as u64);)+
                pub const NAMES: &crate::wire::Names = &[$(($name, Self::$bit.0)),+];
                pub const ALL: Self = Self($(Self::$bit.0)|+);
                pub fn named(name: &str) -> Option<Self> {
                    let known = Self::NAMES.iter().find(|(known, _)| *known == name);
                    known.map(|(_, bit)| Self(*bit))
                }
                pub fn names(self) -> impl Iterator<Item = &'static str> {
                    let set = Self::NAMES.iter().filter(move |(_, bit)| self.0 & bit != 0);
                    set.map(|(name, _)| *name)
                }
                pub fn contains(self, other: Self) -> bool {
                    self.0 & other.0 == other.0
                }
                pub fn is_empty(self) -> bool {
                    self.0 == 0
                }
                pub fn intersects(self, other: Self) -> bool {
                    self.0 & other.0 != 0
                }
                pub fn and(self, other: Self) -> Self {
                    Self(self.0 & other.0)
                }
                pub const fn or(self, other: Self) -> Self {
                    Self(self.0 | other.0)
                }
                pub fn without(self, other: Self) -> Self {
                    Self(self.0 & !other.0)
                }
                pub fn set(&mut self, other: Self, on: bool) {
                    if on { self.0 |= other.0 } else { self.0 &= !other.0 }
                }
            }
            impl serde::Serialize for $set {
                fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
                    crate::wire::write_names(s, self.0, Self::NAMES.iter().copied())
                }
            }
            impl<'de> serde::Deserialize<'de> for $set {
                fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
                    crate::wire::read_names(d, Self::NAMES.iter().copied()).map(Self)
                }
            }
        };
    };
}
pub(crate) use names;
