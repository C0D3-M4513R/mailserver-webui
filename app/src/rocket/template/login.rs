use askama::Template;
use std::borrow::Cow;

#[derive(Template, Default)]
#[template(path = "login.html")]
pub struct Login {
    pub error: Option<Cow<'static, str>>,
}
