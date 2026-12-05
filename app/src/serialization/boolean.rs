use serde::{Deserialize, Deserializer};
#[derive(serde::Serialize, Default, Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug)]
#[repr(transparent)]
pub struct Boolean(pub bool);
impl std::ops::Deref for Boolean {
    type Target = bool;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for Boolean {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<'de> Deserialize<'de> for Boolean {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BooleanVisitor;
        impl serde::de::Visitor<'_> for BooleanVisitor {
            type Value = Boolean;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a boolean string")
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                match v {
                    "true" | "1" | "yes" | "on" => Ok(Boolean(true)),
                    "false" | "0" | "no" | "off" => Ok(Boolean(false)),
                    _ => Err(E::custom(format!("invalid boolean string: {}", v))),
                }
            }
        }
        deserializer.deserialize_string(BooleanVisitor)
    }
}
