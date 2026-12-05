use super::auth::session::Session;
use super::response::Return;
pub mod admin;
pub mod change_pw;
pub mod index;
mod style;

pub use admin::{
    admin_domain_account_get, admin_domain_accounts_get, admin_domain_aliases_get,
    admin_domain_get, admin_domain_permissions_get, admin_domain_subdomains_get, admin_get,
};
pub use change_pw::admin_get_change_pw;
pub use index::index_get;
pub use style::get_styles_css;
