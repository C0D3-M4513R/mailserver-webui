use serde::de::{self, Deserialize, Deserializer};
use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;
use std::str::FromStr;

pub trait HashMapField {
    const NAME: &str;

    type K: Eq + Hash;
    type V;

    fn from_hash_map(hash_map: HashMap<Self::K, Self::V>) -> Self;
}

struct HashMapKey<T: HashMapField>(T::K);

impl<'de, T: HashMapField> Deserialize<'de> for HashMapKey<T>
where
    T::K: FromStr<Err: fmt::Display>,
    T::V: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Visitor<T: HashMapField>(PhantomData<fn() -> T>);

        impl<'de, T: HashMapField> de::Visitor<'de> for Visitor<T>
        where
            T::K: FromStr<Err: fmt::Display>,
            T::V: Deserialize<'de>,
        {
            type Value = HashMapKey<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a map key")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let (field_name, rest) = value
                    .split_once('[')
                    .ok_or_else(|| E::custom("expected `[` in key name"))?;

                if field_name != T::NAME {
                    return Err(E::custom("invalid field name"));
                }

                let (key, "") = rest
                    .split_once(']')
                    .ok_or_else(|| E::custom("expected `]` in key name"))?
                else {
                    return Err(E::custom("trailing characters after `]`"));
                };

                <T::K as FromStr>::from_str(key)
                    .map(HashMapKey)
                    .map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Visitor(PhantomData))
    }
}

pub fn deserialize_hash_map_field<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: HashMapField,
    T::K: FromStr<Err: fmt::Display>,
    T::V: Deserialize<'de>,
{
    struct Visitor<T: HashMapField>(PhantomData<fn() -> T>);

    impl<'de, T: HashMapField> de::Visitor<'de> for Visitor<T>
    where
        T::K: FromStr<Err: fmt::Display>,
        T::V: Deserialize<'de>,
    {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "a map")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: de::MapAccess<'de>,
        {
            let size_hint = access.size_hint().unwrap_or(0);
            let mut map = HashMap::<T::K, T::V>::with_capacity(size_hint);

            while let Some((k, v)) = access.next_entry::<HashMapKey<T>, T::V>()? {
                map.insert(k.0, v);
            }

            Ok(T::from_hash_map(map))
        }
    }

    deserializer.deserialize_map(Visitor(PhantomData))
}

macro_rules! map_struct {
    ($struct_name:ident, $serialization_name: literal, $key:ty, $val:ty) => {
        #[derive(Debug, Default)]
        pub struct $struct_name(HashMap<$key, $val>);
        impl core::ops::Deref for $struct_name {
            type Target = HashMap<$key, $val>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }
        impl core::ops::DerefMut for $struct_name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }
        impl $struct_name {
            #[allow(dead_code)]
            pub fn into_inner(self) -> HashMap<$key, $val> {
                self.0
            }
        }
        impl HashMapField for $struct_name {
            const NAME: &str = $serialization_name;

            type K = $key;
            type V = $val;

            fn from_hash_map(hash_map: HashMap<Self::K, Self::V>) -> Self {
                Self(hash_map)
            }
        }
    };
}
pub(crate) use map_struct;
