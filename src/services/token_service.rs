use sha2::{Digest, Sha256};
use sqlx::PgPool;
use time::{Duration, OffsetDateTime};

use crate::{errors::AppError, repositories::token_repository, services::auth_service};

#[derive(Clone, Copy)]
pub enum TokenPurpose {
    PasswordReset,
    EmailVerification,
}

impl TokenPurpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password_reset",
            Self::EmailVerification => "email_verification",
        }
    }

    fn lifetime(self) -> Duration {
        match self {
            Self::PasswordReset => Duration::minutes(30),
            Self::EmailVerification => Duration::hours(24),
        }
    }
}

pub async fn issue(
    pool: &PgPool,
    email: &str,
    purpose: TokenPurpose,
) -> Result<Option<String>, AppError> {
    let token = uuid::Uuid::new_v4().simple().to_string();
    let token_hash = Sha256::digest(token.as_bytes()).to_vec();
    let created = token_repository::create_token(
        pool,
        &email.trim().to_ascii_lowercase(),
        purpose.as_str(),
        &token_hash,
        OffsetDateTime::now_utc() + purpose.lifetime(),
    )
    .await?;
    Ok(created.then_some(token))
}

pub async fn consume_password_reset(
    pool: &PgPool,
    token: &str,
    new_password: &str,
) -> Result<(), AppError> {
    let Some(token_hash) = hash_token(token) else {
        return Err(AppError::Unauthenticated);
    };
    if !(12..=128).contains(&new_password.chars().count()) {
        return Err(AppError::Validation(std::collections::BTreeMap::from([(
            "new_password".to_owned(),
            vec!["Password must be between 12 and 128 characters".to_owned()],
        )])));
    }
    let password_hash = auth_service::hash_password_for_token(new_password.to_owned()).await?;
    let reset =
        token_repository::reset_password_with_token(pool, &token_hash, &password_hash).await?;
    if !reset {
        return Err(AppError::Unauthenticated);
    }
    Ok(())
}

pub async fn consume_email_verification(pool: &PgPool, token: &str) -> Result<(), AppError> {
    let Some(token_hash) = hash_token(token) else {
        return Err(AppError::Unauthenticated);
    };
    if !token_repository::verify_email_with_token(pool, &token_hash).await? {
        return Err(AppError::Unauthenticated);
    }
    Ok(())
}

fn hash_token(token: &str) -> Option<Vec<u8>> {
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(Sha256::digest(token.as_bytes()).to_vec())
}
