use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    config::Settings,
    errors::AppError,
    models::user::User,
    repositories::user_repository,
    services::{auth_service, email_service, token_service, token_service::TokenPurpose},
};

pub async fn create_user(
    pool: &PgPool,
    settings: &Settings,
    name: &str,
    email: &str,
    role: &str,
) -> Result<(User, bool), AppError> {
    let email = email.trim().to_ascii_lowercase();
    let password = Uuid::new_v4().simple().to_string();
    let password_hash = auth_service::hash_password_for_token(password).await?;
    let user =
        user_repository::create_user_with_role(pool, &email, name.trim(), &password_hash, role)
            .await?;
    let setup_email_sent = send_password_setup(settings, pool, &user.email).await;
    Ok((user, setup_email_sent))
}

pub async fn update_user(
    pool: &PgPool,
    settings: &Settings,
    actor_id: Uuid,
    user_id: Uuid,
    name: &str,
    email: &str,
    role: &str,
) -> Result<Option<(User, bool)>, AppError> {
    let email = email.trim().to_ascii_lowercase();
    let updated =
        user_repository::update_user_as_admin(pool, actor_id, user_id, name.trim(), &email, role)
            .await?;
    let Some((user, email_changed)) = updated else {
        return Ok(None);
    };

    let verification_email_sent = if email_changed {
        send_verification(settings, pool, &user.email).await
    } else {
        false
    };
    Ok(Some((user, verification_email_sent)))
}

pub async fn delete_user(pool: &PgPool, user_id: Uuid, actor_id: Uuid) -> Result<bool, AppError> {
    user_repository::delete_user_as_admin(pool, user_id, actor_id).await
}

pub async fn set_user_active(
    pool: &PgPool,
    user_id: Uuid,
    actor_id: Uuid,
    is_active: bool,
) -> Result<Option<User>, AppError> {
    user_repository::set_user_active_as_admin(pool, user_id, actor_id, is_active).await
}

async fn send_password_setup(settings: &Settings, pool: &PgPool, email: &str) -> bool {
    let result = async {
        let token = token_service::issue(pool, email, TokenPurpose::PasswordReset)
            .await?
            .ok_or(AppError::NotFound)?;
        email_service::send_password_reset(settings, email, &token).await
    }
    .await;

    match result {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(error = %error, "user created but setup email could not be sent");
            false
        }
    }
}

async fn send_verification(settings: &Settings, pool: &PgPool, email: &str) -> bool {
    let result = async {
        let token = token_service::issue(pool, email, TokenPurpose::EmailVerification)
            .await?
            .ok_or(AppError::NotFound)?;
        email_service::send_email_verification(settings, email, &token).await
    }
    .await;

    match result {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(error = %error, "email changed but verification email could not be sent");
            false
        }
    }
}
