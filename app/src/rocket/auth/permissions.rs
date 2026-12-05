use crate::rocket::auth::session::Session;
use std::collections::HashMap;

#[derive(Debug, Default, Copy, Clone, serde::Serialize, serde::Deserialize)]
pub struct Enabled<T> {
    pub enabled: crate::serialization::boolean::Boolean,
    pub value: T,
}

#[derive(Debug, Default, Copy, Clone, serde::Serialize, serde::Deserialize)]
pub enum PermissionValue {
    True,
    #[default]
    Unset,
    False
}
impl From<PermissionValue> for Option<bool> {
    fn from(value: PermissionValue) -> Self {
        match value{
            PermissionValue::True => Some(true),
            PermissionValue::Unset => None,
            PermissionValue::False => Some(false),
        }
    }
}

mailserver_web_macro::query!();
