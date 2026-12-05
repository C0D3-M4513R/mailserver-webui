#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Error Getting Password from DB: {0}")]
    GetPassword(sqlx::Error),
    #[error("Error Parsing Password Hash or Parameters: {0}")]
    ParsePassword(password_hash::phc::Error),
    #[error("Error Verifying Password: {0}")]
    VerifyPassword(password_hash::Error),
    #[error("Error Verifying Password. Panicked: {0}")]
    VerifyPasswordPanic(tokio::task::JoinError),
    #[error("Error Hashing new Password: {0}")]
    HashNewPassword(password_hash::Error),
    #[error("Error hashing new Password. Panicked: {0}")]
    HashNewPasswordPanic(tokio::task::JoinError),
    #[error("Error Setting new Password-Hash: {0}")]
    SetNewPassword(sqlx::Error),
    #[error(
        "Didn't set new Password-Hash, because the user doesn't have permission to change it."
    )]
    NoPermissionToChangePassword,
}

use password_hash::phc::PasswordHash;
use password_hash::PasswordHasher;

const ARGON2_ALGO: argon2::Algorithm = argon2::Algorithm::Argon2id;
const ARGON2_VERSION: argon2::Version = argon2::Version::V0x13;
const ARGON2_PARAMS: argon2::Params = match argon2::Params::new(
    256 * 1024,
    2,
    8,
    Some(password_hash::phc::Output::MAX_LENGTH),
) {
    Ok(v) => v,
    Err(_) => panic!("Error creating argon2 params"),
};

pub async fn check_password(
    db: sqlx::PgPool,
    user_id: i64,
    slf_user_id: i64,
    password: String,
    new_password: Option<String>,
) -> Result<(), Error> {
    let password_hash = sqlx::query!(
        r#"
SELECT
    password AS "password!"
FROM virtual_users
WHERE id = $1
"#,
        user_id
    )
    .fetch_one(&db)
    .await
    .map_err(|err| Error::GetPassword(err))?
    .password;
    log::debug!("got Password-Hash: {password_hash:?}");
    let (set, password) = verify_password(password_hash, password).await?;

    let set_pw = new_password.or(set.then(|| password));
    if let Some(pw) = set_pw {
        set_password(db, Ok(user_id), slf_user_id, pw).await?;
    }

    Ok(())
}

pub async fn get_password_hash(password: String) -> Result<String, Error> {
    tokio::task::spawn_blocking(move || {
        let argon = argon2::Argon2::new(ARGON2_ALGO, ARGON2_VERSION, ARGON2_PARAMS);
        // hash_password generates its own random salt and returns Result<PasswordHash, password_hash::Error>
        Ok(argon
            .hash_password(password.as_bytes())
            .map_err(Error::HashNewPassword)?
            .to_string())
    })
    .await
    .unwrap_or_else(|e| Err(Error::HashNewPasswordPanic(e)))
}

pub async fn set_password(
    db: sqlx::PgPool,
    user: Result<i64, (&str, i64)>,
    slf_user_id: i64,
    password: String,
) -> Result<(), Error> {
    let hash = get_password_hash(password).await?;
    match match user {
        Ok(v) => {
            sqlx::query!("SELECT set_user_password($1, $2, '{ARGON2ID}', $3) as id", v, hash, slf_user_id)
                .fetch_optional(&db).await.map(|v|v.map(|v|v.id).flatten())
        },
        Err((email, domain_id)) => {
            sqlx::query!("SELECT set_user_password(users.id, $3, '{ARGON2ID}', $4) as id FROM users WHERE users.email = $1 AND users.domain_id = $2 ", email, domain_id, hash, slf_user_id)
                .fetch_optional(&db).await.map(|v|v.map(|v|v.id).flatten())
        }
    } {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(Error::NoPermissionToChangePassword),
        Err(err) => Err(Error::SetNewPassword(err)),
    }
}

/**
 * Return bool is set, if the password should be re-hashed.
 */
async fn verify_password(password_hash: String, password: String) -> Result<(bool, String), Error> {
    tokio::task::spawn_blocking(move || {
        // PasswordHash::new returns Result<PasswordHash, phc::Error>
        let password_hash =
            PasswordHash::new(password_hash.as_str()).map_err(Error::ParsePassword)?;
        log::debug!("decoded Password-Hash: {password_hash:?}");

        use password_hash::PasswordVerifier;
        match Algorithms::try_from(password_hash.algorithm) {
            Ok(Algorithms::Argon(algorithm)) => {
                log::debug!("argon algorithm: {algorithm:?}");

                let params =
                    argon2::Params::try_from(&password_hash).map_err(Error::VerifyPassword)?;
                log::debug!("argon params: {params:?}");

                let version = password_hash
                    .version
                    .map(|v| {
                        argon2::Version::try_from(v).map_err(|_| password_hash::Error::Version)
                    })
                    .transpose()
                    .map_err(Error::VerifyPassword)?
                    .unwrap_or_default();
                log::debug!("argon version: {version:?}");

                let needs_rehash = algorithm != ARGON2_ALGO
                    || version != ARGON2_VERSION
                    || params != ARGON2_PARAMS;
                argon2::Argon2::new(algorithm, version, params)
                    .verify_password(password.as_bytes(), &password_hash)
                    .map_err(Error::VerifyPassword)?;
                Ok((needs_rehash, password))
            }
            Ok(Algorithms::Bcrypt(_)) => {
                let params = super::bcrypt::BcryptParams::try_from(&password_hash)
                    .map_err(Error::VerifyPassword)?;
                log::debug!("bcrypt params: {params:?}");
                super::bcrypt::Bcrypt {}
                    .verify_password(password.as_bytes(), &password_hash)
                    .map_err(Error::VerifyPassword)?;
                Ok((true, password))
            }
            #[cfg(feature = "sha-crypt")]
            Ok(Algorithms::Sha256) => {
                let params = super::sha::Sha256Params::try_from(&password_hash)
                    .map_err(Error::VerifyPassword)?;
                log::debug!("sha256 params: {params:?}");
                super::sha::Sha256::new(params)
                    .verify_password(password.as_bytes(), &password_hash)
                    .map_err(Error::VerifyPassword)?;
                Ok((true, password))
            }
            #[cfg(feature = "sha-crypt")]
            Ok(Algorithms::Sha512) => {
                let params = super::sha::Sha512Params::try_from(&password_hash)
                    .map_err(Error::VerifyPassword)?;
                log::debug!("sha512 params: {params:?}");
                super::sha::Sha512::new(params)
                    .verify_password(password.as_bytes(), &password_hash)
                    .map_err(Error::VerifyPassword)?;
                Ok((true, password))
            }
            Err(_) => Err(Error::VerifyPassword(password_hash::Error::Algorithm)),
        }
    })
    .await
    .map_or_else(|e| Err(Error::VerifyPasswordPanic(e)), |v| v)
}

macro_rules! ident {
    ($vis:vis $ident: ident, $($name:ident, $value:path),*) => {
$vis enum $ident{
    $($name),*
}
$crate::rocket::auth::check_password::ident!(impl, $ident, $(Self::$name, $value),*);
    };
    (impl, $ident: ident, $($name:expr, $value:path),*) => {
impl TryFrom<password_hash::phc::Ident> for $ident {
    type Error = password_hash::phc::Error;

    fn try_from(value: password_hash::phc::Ident) -> Result<Self, Self::Error> {
        match value {
            $($value => Ok($name ),)*
            _ => Err(password_hash::phc::Error::ParamNameInvalid),
        }
    }
}
    };
}
pub(super) use ident;

ident!(
    impl,
    Algorithms,
    Self::Argon(argon2::Algorithm::Argon2i),
    argon2::ARGON2I_IDENT,
    Self::Argon(argon2::Algorithm::Argon2d),
    argon2::ARGON2D_IDENT,
    Self::Argon(argon2::Algorithm::Argon2id),
    argon2::ARGON2ID_IDENT,
    Self::Bcrypt(super::bcrypt::BcryptAlgorithm::A),
    super::bcrypt::BCRYPT_A // Self::Sha512, super::sha::SHA512_CRYPT
                            // Self::Sha256, super::sha::SHA256_CRYPT
);

enum Algorithms {
    Argon(argon2::Algorithm),
    #[allow(dead_code)]
    Bcrypt(super::bcrypt::BcryptAlgorithm),
    #[cfg(feature = "sha-crypt")]
    Sha512,
    #[cfg(feature = "sha-crypt")]
    Sha256,
}
