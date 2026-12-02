use sqlx::{PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    errors::AppError,
    models::user::{AuthenticatedUser, User},
};

pub async fn create_user(
    pool: &PgPool,
    email: &str,
    name: &str,
    password_hash: &str,
) -> Result<User, AppError> {
    sqlx::query_as::<_, User>(
        "INSERT INTO users (id, name, email, password_hash) \
         VALUES ($1, $2, $3, $4) \
         RETURNING id, name, email, password_hash, role, is_active, email_verified_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(email)
    .bind(password_hash)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn find_by_email(pool: &PgPool, email: &str) -> Result<Option<User>, AppError> {
    sqlx::query_as::<_, User>(
        "SELECT id, name, email, password_hash, role, is_active, email_verified_at, created_at \
         FROM users WHERE LOWER(email) = $1",
    )
    .bind(email)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

pub async fn find_by_id(pool: &PgPool, id: Uuid) -> Result<Option<User>, AppError> {
    sqlx::query_as::<_, User>(
        "SELECT id, name, email, password_hash, role, is_active, email_verified_at, created_at \
         FROM users WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)
}

pub async fn update_profile(
    pool: &PgPool,
    user_id: Uuid,
    name: &str,
    email: &str,
) -> Result<Option<(User, bool)>, AppError> {
    let mut transaction = pool.begin().await?;
    let current_email =
        sqlx::query_scalar::<_, String>("SELECT LOWER(email) FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let Some(current_email) = current_email else {
        transaction.commit().await?;
        return Ok(None);
    };
    let email_changed = current_email != email;

    let user = sqlx::query_as::<_, User>(
        "UPDATE users SET name = $2, email = $3, \
         email_verified_at = CASE WHEN $4 THEN NULL ELSE email_verified_at END, \
         updated_at = NOW() WHERE id = $1 \
         RETURNING id, name, email, password_hash, role, is_active, email_verified_at, created_at",
    )
    .bind(user_id)
    .bind(name)
    .bind(email)
    .bind(email_changed)
    .fetch_one(&mut *transaction)
    .await?;

    if email_changed {
        sqlx::query("DELETE FROM auth_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
    }

    transaction.commit().await?;
    Ok(Some((user, email_changed)))
}

pub async fn list_users_page(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<User>, i64), AppError> {
    let (users, total_items) = tokio::try_join!(
        sqlx::query_as::<_, User>(
            "SELECT id, name, email, password_hash, role, is_active, email_verified_at, created_at \
             FROM users ORDER BY created_at DESC, id LIMIT $1 OFFSET $2",
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(pool),
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users").fetch_one(pool),
    )?;
    Ok((users, total_items))
}

pub async fn create_user_with_role(
    pool: &PgPool,
    email: &str,
    name: &str,
    password_hash: &str,
    role: &str,
) -> Result<User, AppError> {
    sqlx::query_as::<_, User>(
        "INSERT INTO users (id, name, email, password_hash, role) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING id, name, email, password_hash, role, is_active, email_verified_at, created_at",
    )
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(email)
    .bind(password_hash)
    .bind(role)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn update_user_as_admin(
    pool: &PgPool,
    actor_id: Uuid,
    user_id: Uuid,
    name: &str,
    email: &str,
    role: &str,
) -> Result<Option<(User, bool)>, AppError> {
    let mut transaction = pool.begin().await?;
    let current = sqlx::query_as::<_, (String, String, bool)>(
        "SELECT LOWER(email), role, is_active FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((current_email, current_role, current_is_active)) = current else {
        transaction.commit().await?;
        return Ok(None);
    };

    if actor_id == user_id && role != current_role {
        return Err(AppError::Forbidden);
    }

    if current_role == "admin" && current_is_active && role != "admin" {
        let admins = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE role = 'admin' AND is_active = TRUE ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *transaction)
        .await?;
        if admins.len() <= 1 {
            return Err(AppError::Forbidden);
        }
    }

    let email_changed = current_email != email;
    let user = sqlx::query_as::<_, User>(
        "UPDATE users SET name = $2, email = $3, role = $4, \
         email_verified_at = CASE WHEN $5 THEN NULL ELSE email_verified_at END, \
         updated_at = NOW() WHERE id = $1 \
         RETURNING id, name, email, password_hash, role, is_active, email_verified_at, created_at",
    )
    .bind(user_id)
    .bind(name)
    .bind(email)
    .bind(role)
    .bind(email_changed)
    .fetch_one(&mut *transaction)
    .await?;

    if email_changed {
        sqlx::query("DELETE FROM auth_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
    }

    transaction.commit().await?;
    Ok(Some((user, email_changed)))
}

pub async fn delete_user_as_admin(
    pool: &PgPool,
    user_id: Uuid,
    actor_id: Uuid,
) -> Result<bool, AppError> {
    if user_id == actor_id {
        return Err(AppError::Forbidden);
    }

    let mut transaction = pool.begin().await?;
    let user = sqlx::query_as::<_, (String, bool)>(
        "SELECT role, is_active FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((role, is_active)) = user else {
        transaction.commit().await?;
        return Ok(false);
    };

    if role == "admin" && is_active {
        let admins = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE role = 'admin' AND is_active = TRUE ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *transaction)
        .await?;
        if admins.len() <= 1 {
            return Err(AppError::Forbidden);
        }
    }

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(true)
}

pub async fn set_user_active_as_admin(
    pool: &PgPool,
    user_id: Uuid,
    actor_id: Uuid,
    is_active: bool,
) -> Result<Option<User>, AppError> {
    if user_id == actor_id && !is_active {
        return Err(AppError::Forbidden);
    }

    let mut transaction = pool.begin().await?;
    let current = sqlx::query_as::<_, (String, bool)>(
        "SELECT role, is_active FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((role, was_active)) = current else {
        transaction.commit().await?;
        return Ok(None);
    };

    if !is_active && was_active && role == "admin" {
        let admins = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE role = 'admin' AND is_active = TRUE ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *transaction)
        .await?;
        if admins.len() <= 1 {
            return Err(AppError::Forbidden);
        }
    }

    let user = sqlx::query_as::<_, User>(
        "UPDATE users SET is_active = $2, updated_at = NOW() WHERE id = $1 \
         RETURNING id, name, email, password_hash, role, is_active, email_verified_at, created_at",
    )
    .bind(user_id)
    .bind(is_active)
    .fetch_one(&mut *transaction)
    .await?;

    if !is_active {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("DELETE FROM auth_tokens WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
    }

    transaction.commit().await?;
    Ok(Some(user))
}

pub async fn role_has_permission(
    pool: &PgPool,
    role: &str,
    permission: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM role_permissions WHERE role = $1 AND permission = $2)",
    )
    .bind(role)
    .bind(permission)
    .fetch_one(pool)
    .await
    .map_err(AppError::from)
}

pub async fn create_session(
    pool: &PgPool,
    session_id: Uuid,
    user_id: Uuid,
    csrf_token: &str,
    expires_at: OffsetDateTime,
) -> Result<(), AppError> {
    let mut transaction = pool.begin().await?;
    let is_active =
        sqlx::query_scalar::<_, bool>("SELECT is_active FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if is_active != Some(true) {
        return Err(AppError::Unauthenticated);
    }

    sqlx::query("DELETE FROM sessions WHERE expires_at <= NOW()")
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "DELETE FROM sessions WHERE user_id = $1 AND id NOT IN \
         (SELECT id FROM sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 9)",
    )
    .bind(user_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, csrf_token, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(csrf_token)
    .bind(expires_at)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(())
}

pub async fn find_active_session(
    pool: &PgPool,
    session_id: Uuid,
) -> Result<Option<AuthenticatedUser>, AppError> {
    sqlx::query_as::<_, (Uuid, Uuid, String, String, String)>(
        "SELECT s.id, u.id, u.email, u.role, s.csrf_token \
         FROM sessions s JOIN users u ON u.id = s.user_id \
         WHERE s.id = $1 AND s.expires_at > NOW() AND u.is_active = TRUE",
    )
    .bind(session_id)
    .fetch_optional(pool)
    .await
    .map(|record| {
        record.map(
            |(session_id, id, email, role, csrf_token)| AuthenticatedUser {
                session_id,
                id,
                email,
                role,
                csrf_token,
            },
        )
    })
    .map_err(AppError::from)
}

pub async fn revoke_session(pool: &PgPool, session_id: Uuid) -> Result<(), AppError> {
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(session_id)
        .execute(pool)
        .await
        .map_err(AppError::from)?;
    Ok(())
}

pub async fn change_password_and_revoke_sessions(
    pool: &PgPool,
    user_id: Uuid,
    password_hash: &str,
) -> Result<(), AppError> {
    let mut transaction: Transaction<'_, Postgres> = pool.begin().await?;
    sqlx::query("UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1")
        .bind(user_id)
        .bind(password_hash)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(())
}
