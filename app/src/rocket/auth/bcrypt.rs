use password_hash::phc::{Ident, Output, ParamsString, PasswordHash, Salt};

pub const BCRYPT_A: Ident = Ident::new_unwrap("2a");

super::check_password::ident!(pub BcryptAlgorithm,
    A, BCRYPT_A
);
pub struct Bcrypt {}
const DEFAULT_ROUNDS: u32 = 5_000;
#[derive(Debug, Clone)]
pub struct BcryptParams {
    rounds: u32,
    output_length: usize,
    algorithm: Ident,
}
impl<'a> TryFrom<&'a PasswordHash> for BcryptParams {
    type Error = password_hash::Error;

    fn try_from(value: &'a PasswordHash) -> Result<Self, Self::Error> {
        let rounds = value
            .params
            .get("rounds")
            .map_or(Ok(DEFAULT_ROUNDS), |v| v.decimal())?;
        let len = match value.hash {
            None => return Err(password_hash::Error::ParamInvalid { name: "hash" }),
            Some(v) => v.len(),
        };

        Ok(BcryptParams {
            rounds,
            output_length: len,
            algorithm: value.algorithm.clone(),
        })
    }
}
impl TryFrom<&'_ BcryptParams> for ParamsString {
    type Error = password_hash::phc::Error;

    fn try_from(value: &'_ BcryptParams) -> Result<Self, Self::Error> {
        let mut out = Self::new();
        match value.rounds {
            DEFAULT_ROUNDS => {}
            v => out.add_decimal("rounds", v)?,
        }
        Ok(out)
    }
}
impl Default for BcryptParams {
    fn default() -> Self {
        Self {
            rounds: 5_000,
            output_length: 32,
            algorithm: BCRYPT_A,
        }
    }
}

impl password_hash::CustomizedPasswordHasher<PasswordHash> for Bcrypt {
    type Params = BcryptParams;

    fn hash_password_customized(
        &self,
        password: &[u8],
        salt: &[u8],
        algorithm: Option<&str>,
        _: Option<u32>,
        params: Self::Params,
    ) -> password_hash::Result<PasswordHash> {
        if let Some(algo) = algorithm {
            if !params.algorithm.eq_ignore_ascii_case(algo) {
                return Err(password_hash::Error::ParamsInvalid);
            }
        }

        let mut out = Vec::with_capacity(params.output_length);
        out.resize(params.output_length, 0);
        match bcrypt_pbkdf::bcrypt_pbkdf(password, salt, params.rounds, out.as_mut_slice()) {
            Ok(()) => {}
            Err(_) => return Err(password_hash::Error::Crypto),
        }

        Ok(PasswordHash {
            algorithm: algorithm
                .map(Ident::new)
                .map(Result::ok)
                .flatten()
                .unwrap_or(BCRYPT_A),
            version: None,
            params: (&params).try_into()?,
            salt: Some(Salt::from_b64(&data_encoding::BASE64.encode(salt))?),
            hash: Some(Output::new(out.as_slice())?),
        })
    }
}
