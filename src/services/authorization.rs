use uuid::Uuid;

use crate::errors::AppError;
use crate::repositories::user_repository;

pub fn require_role(user_role: &str, required_role: &str) -> Result<(), AppError> {
    if user_role == required_role {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

pub fn require_owner(owner_id: Uuid, authenticated_user_id: Uuid) -> Result<(), AppError> {
    if owner_id == authenticated_user_id {
        Ok(())
    } else {
        Err(AppError::NotFound)
    }
}

pub async fn require_permission(
    pool: &sqlx::PgPool,
    role: &str,
    permission: &str,
) -> Result<(), AppError> {
    if user_repository::role_has_permission(pool, role, permission).await? {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_check_hides_other_users_resources() {
        assert!(require_owner(Uuid::nil(), Uuid::nil()).is_ok());
        assert!(matches!(
            require_owner(Uuid::new_v4(), Uuid::new_v4()),
            Err(AppError::NotFound)
        ));
    }

    #[test]
    fn role_check_denies_non_admin_users() {
        assert!(require_role("admin", "admin").is_ok());
        assert!(matches!(
            require_role("member", "admin"),
            Err(AppError::Forbidden)
        ));
    }
}
