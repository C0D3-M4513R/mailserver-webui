use askama::{FastWritable, Template};
use std::fmt::Display;

#[derive(Template)]
#[template(path = "authenticated/domain_base.html")]
pub struct DomainBase<'a, T: FastWritable + Display> {
    pub domain: std::borrow::Cow<'a, str>,
    pub content: T,
}
