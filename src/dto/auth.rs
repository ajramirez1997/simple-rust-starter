use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;
use validator::ValidateEmail;

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterRequest {
    #[schema(min_length = 1, max_length = 100)]
    pub name: String,
    #[schema(max_length = 254, format = Email)]
    pub email: String,
    #[schema(min_length = 12, max_length = 128)]
    pub password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    #[schema(max_length = 254, format = Email)]
    pub email: String,
    #[schema(min_length = 1, max_length = 128)]
    pub password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    #[schema(min_length = 1, max_length = 128)]
    pub current_password: String,
    #[schema(min_length = 12, max_length = 128)]
    pub new_password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileUpdateRequest {
    #[schema(min_length = 1, max_length = 100)]
    pub name: String,
    #[schema(max_length = 254, format = Email)]
    pub email: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordResetRequest {
    #[schema(max_length = 254, format = Email)]
    pub email: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminUserCreateRequest {
    #[schema(min_length = 1, max_length = 100)]
    pub name: String,
    #[schema(max_length = 254, format = Email)]
    pub email: String,
    pub role: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminUserUpdateRequest {
    #[schema(min_length = 1, max_length = 100)]
    pub name: String,
    #[schema(max_length = 254, format = Email)]
    pub email: String,
    pub role: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminUserStatusRequest {
    pub is_active: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordResetConfirmRequest {
    #[schema(min_length = 32, max_length = 32)]
    pub token: String,
    #[schema(min_length = 12, max_length = 128)]
    pub new_password: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmailVerificationConfirmRequest {
    #[schema(min_length = 32, max_length = 32)]
    pub token: String,
}

pub trait ValidateRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>>;
}

impl ValidateRequest for RegisterRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_name(&self.name, &mut errors);
        validate_email(&self.email, &mut errors);
        validate_password(&self.password, "password", &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for LoginRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_email(&self.email, &mut errors);
        let length = self.password.chars().count();
        if !(1..=128).contains(&length) {
            add_error(
                &mut errors,
                "password",
                "Must be between 1 and 128 characters",
            );
        }
        complete_validation(errors)
    }
}

impl ValidateRequest for ProfileUpdateRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_name(&self.name, &mut errors);
        validate_email(&self.email, &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for PasswordResetRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_email(&self.email, &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for AdminUserCreateRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_name(&self.name, &mut errors);
        validate_email(&self.email, &mut errors);
        validate_role(&self.role, &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for AdminUserUpdateRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_name(&self.name, &mut errors);
        validate_email(&self.email, &mut errors);
        validate_role(&self.role, &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for ChangePasswordRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        let current_length = self.current_password.chars().count();
        if !(1..=128).contains(&current_length) {
            add_error(
                &mut errors,
                "current_password",
                "Must be between 1 and 128 characters",
            );
        }
        validate_password(&self.new_password, "new_password", &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for PasswordResetConfirmRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_token(&self.token, &mut errors);
        validate_password(&self.new_password, "new_password", &mut errors);
        complete_validation(errors)
    }
}

impl ValidateRequest for EmailVerificationConfirmRequest {
    fn validate_request(&self) -> Result<(), BTreeMap<String, Vec<String>>> {
        let mut errors = BTreeMap::new();
        validate_token(&self.token, &mut errors);
        complete_validation(errors)
    }
}

fn validate_name(name: &str, errors: &mut BTreeMap<String, Vec<String>>) {
    let trimmed = name.trim();
    let length = trimmed.chars().count();
    if !(1..=100).contains(&length) {
        add_error(errors, "name", "Must be between 1 and 100 characters");
    } else if trimmed.chars().any(char::is_control) {
        add_error(errors, "name", "Must not contain control characters");
    }
}

fn validate_email(email: &str, errors: &mut BTreeMap<String, Vec<String>>) {
    if email.len() > 254 || !email.validate_email() {
        add_error(
            errors,
            "email",
            "Must be a valid email address (maximum 254 bytes)",
        );
    }
}

fn validate_role(role: &str, errors: &mut BTreeMap<String, Vec<String>>) {
    if !matches!(role, "member" | "admin") {
        add_error(errors, "role", "Must be either member or admin");
    }
}

fn validate_password(password: &str, field: &str, errors: &mut BTreeMap<String, Vec<String>>) {
    if !(12..=128).contains(&password.chars().count()) {
        add_error(errors, field, "Must be between 12 and 128 characters");
    }
}

fn validate_token(token: &str, errors: &mut BTreeMap<String, Vec<String>>) {
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        add_error(errors, "token", "Must be a valid 32-character token");
    }
}

fn add_error(errors: &mut BTreeMap<String, Vec<String>>, field: &str, message: &str) {
    errors
        .entry(field.to_owned())
        .or_default()
        .push(message.to_owned());
}

fn complete_validation(
    errors: BTreeMap<String, Vec<String>>,
) -> Result<(), BTreeMap<String, Vec<String>>> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct UserResponse {
    pub id: uuid::Uuid,
    pub name: String,
    pub email: String,
    pub role: String,
    pub is_active: bool,
    pub email_verified: bool,
    pub created_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ProfileUpdateData {
    pub user: UserResponse,
    pub verification_email_sent: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminUserCreateData {
    pub user: UserResponse,
    pub setup_email_sent: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminUserUpdateData {
    pub user: UserResponse,
    pub verification_email_sent: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminUsersPagination {
    pub page: u32,
    pub page_size: u32,
    pub total_items: i64,
    pub total_pages: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AdminUserListResponse {
    pub success: bool,
    pub message: &'static str,
    pub data: Vec<UserResponse>,
    pub meta: AdminUsersPagination,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiResponse<T: Serialize> {
    pub success: bool,
    pub message: &'static str,
    pub data: Option<T>,
    pub meta: Option<serde_json::Value>,
}

impl<T: Serialize> ApiResponse<T> {
    pub fn success(message: &'static str, data: T) -> Self {
        Self {
            success: true,
            message,
            data: Some(data),
            meta: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_requires_a_valid_email_and_long_password() {
        let invalid = RegisterRequest {
            name: " ".to_owned(),
            email: "not-an-email".to_owned(),
            password: "short".to_owned(),
        };
        let errors = invalid
            .validate_request()
            .expect_err("invalid input rejected");
        assert!(errors.contains_key("email"));
        assert!(errors.contains_key("password"));
        assert!(errors.contains_key("name"));
    }

    #[test]
    fn registration_accepts_a_trimmed_multibyte_name() {
        let valid = RegisterRequest {
            name: "  José 東京  ".to_owned(),
            email: "jose@example.test".to_owned(),
            password: "a-very-long-password".to_owned(),
        };
        assert!(valid.validate_request().is_ok());
    }

    #[test]
    fn reset_tokens_must_be_fixed_length_hex() {
        let invalid = EmailVerificationConfirmRequest {
            token: "not-a-token".to_owned(),
        };
        assert!(
            invalid
                .validate_request()
                .expect_err("invalid token rejected")
                .contains_key("token")
        );
    }
}
