use crate::rocket::auth::session::Permission;
use askama::Template;
use pkcs1::der::Encode;

#[derive(Template)]
#[template(path = "authenticated/domain/index.html")]
pub struct DomainIndex<'a> {
    pub domain: std::borrow::Cow<'a, str>,
    pub permissions: &'a Permission,
    pub rename: Option<DomainName>,
    pub accounts: Vec<DomainAccount>,
    pub dkim: Option<Vec<Dkim>>,
}

pub struct DomainAccount {
    pub id: i64,
    pub true_owner: bool,
    pub email: String,
    pub domain: String,
}
pub struct DomainName {
    pub self_name: String,
    pub super_name: String,
}

pub struct Dkim {
    pub selector: String,
    pub domain: String,
    pub key: Result<DkimKey, String>,
    pub active: bool,
}
impl Dkim {
    pub fn to_dns_name(&self) -> String {
        format!(r#"{}._domainkey.{}. "#, self.selector, self.domain)
    }
    fn to_dns_value(&self) -> Result<String, String> {
        match &self.key {
            Ok(v) => Ok(v.to_dns_value()),
            Err(v) => Err(v.clone()),
        }
    }
}
pub enum DkimKey {
    RSA(Vec<u8>),
}
impl DkimKey {
    pub fn from_data(private_key_data: &[u8]) -> Result<Self, String> {
        let der = {
            use pkcs8::der::Decode;
            pkcs8::PrivateKeyInfoRef::from_der(private_key_data).map_err(|e| e.to_string())?
        };
        match der.algorithm.oid {
            const_oid::db::rfc5912::RSA_ENCRYPTION => {
                use pkcs1::der::Decode;
                Ok(Self::RSA(
                    pkcs1::RsaPrivateKeyRef::from_der(der.private_key.as_bytes())
                        .map_err(|v| v.to_string())?
                        .public_key()
                        .to_der()
                        .map_err(|v| v.to_string())?,
                ))
            }
            id => Err(format!("Unrecognised key type: {id}")),
        }
    }
    pub fn to_dns_value(&self) -> String {
        match self {
            Self::RSA(rsa) => format!(
                r#""v=DKIM1; k=rsa; p={}""#,
                data_encoding::BASE64.encode(rsa.as_slice())
            ),
        }
    }
}
