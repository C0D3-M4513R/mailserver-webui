use crate::rocket::auth::session::Session;
use std::collections::HashMap;

#[derive(Debug, Default, Copy, Clone, serde::Serialize, serde::Deserialize)]
pub struct Enabled<T> {
    pub enabled: bool,
    pub value: T,
}

mailserver_web_macro::query!();
