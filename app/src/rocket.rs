mod api;
mod auth;
mod content;
mod messages;
mod response;
mod template;

pub use api::{
    admin_domain__accepts_email__put, admin_domain_account_aliases_delete,
    admin_domain_account_disable, admin_domain_account_email_put,
    admin_domain_account_password_put, admin_domain_account_permissions_put,
    admin_domain_account_user_permission_put, admin_domain_accounts_delete,
    admin_domain_accounts_delete_post, admin_domain_accounts_put,
    admin_domain_accounts_restore_post, admin_domain_aliases_delete, admin_domain_aliases_put,
    admin_domain_name_put, admin_domain_owner_put, admin_domain_permissions_put,
    admin_domain_subdomains_delete, admin_domain_subdomains_delete_post,
    admin_domain_subdomains_put, admin_domain_subdomains_recover_post, admin_put_change_pw,
    auth_check_login, index_post, logout_post,
};
pub use auth::session::session_middleware;
pub use content::{
    admin_domain_account_get, admin_domain_accounts_get, admin_domain_aliases_get,
    admin_domain_get, admin_domain_permissions_get, admin_domain_subdomains_get, admin_get,
    admin_get_change_pw, get_styles_css, index_get,
};
