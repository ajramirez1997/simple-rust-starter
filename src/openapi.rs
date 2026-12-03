use axum::Json;
use utoipa::{
    OpenApi,
    openapi::{
        Components,
        security::{ApiKey, ApiKeyValue, SecurityRequirement, SecurityScheme},
    },
};

use crate::{
    dto::auth::{
        AdminUserCreateData, AdminUserCreateRequest, AdminUserListResponse, AdminUserStatusRequest,
        AdminUserUpdateData, AdminUserUpdateRequest, AdminUsersPagination, ApiResponse,
        ChangePasswordRequest, EmailVerificationConfirmRequest, LoginRequest,
        PasswordResetConfirmRequest, PasswordResetRequest, ProfileUpdateData, ProfileUpdateRequest,
        RegisterRequest, UserResponse,
    },
    errors::ErrorResponse,
    handlers::health_handler,
    handlers::{
        admin_user_handler,
        auth_handler::{self, CurrentSessionData, EmptyData, LoginData, VerificationRequestData},
    },
};

#[derive(OpenApi)]
#[openapi(
    paths(
        auth_handler::register,
        auth_handler::login,
        auth_handler::current_user,
        auth_handler::update_profile,
        auth_handler::logout,
        auth_handler::change_password,
        auth_handler::request_password_reset,
        auth_handler::confirm_password_reset,
        auth_handler::request_email_verification,
        auth_handler::confirm_email_verification,
        auth_handler::admin_ping,
        admin_user_handler::list_users,
        admin_user_handler::get_user,
        admin_user_handler::create_user,
        admin_user_handler::update_user,
        admin_user_handler::set_user_status,
        admin_user_handler::delete_user,
        health_handler::liveness,
        health_handler::versioned_liveness,
        health_handler::readiness,
        crate::openapi::openapi,
    ),
    components(schemas(
        RegisterRequest,
        LoginRequest,
        ChangePasswordRequest,
        ProfileUpdateRequest,
        PasswordResetRequest,
        AdminUserCreateRequest,
        AdminUserUpdateRequest,
        AdminUserStatusRequest,
        PasswordResetConfirmRequest,
        EmailVerificationConfirmRequest,
        UserResponse,
        ProfileUpdateData,
        AdminUserCreateData,
        AdminUserUpdateData,
        AdminUserListResponse,
        AdminUsersPagination,
        LoginData,
        CurrentSessionData,
        VerificationRequestData,
        EmptyData
        , ApiResponse<LoginData>,
        ApiResponse<CurrentSessionData>,
        ApiResponse<UserResponse>,
        ApiResponse<ProfileUpdateData>,
        ApiResponse<AdminUserCreateData>,
        ApiResponse<AdminUserUpdateData>,
        ApiResponse<Vec<UserResponse>>,
        ApiResponse<VerificationRequestData>,
        ApiResponse<EmptyData>,
        health_handler::HealthResponse
        , ErrorResponse
    )),
    info(
        title = "Rust REST API Starter",
        version = env!("CARGO_PKG_VERSION"),
        description = "Versioned, frontend-independent REST API contract"
    ),
    tags((name = "Authentication", description = "Session-based authentication endpoints"))
)]
pub struct ApiDoc;

#[utoipa::path(
    get,
    path = "/api-doc/openapi.json",
    responses((status = 200, description = "OpenAPI API contract"))
)]
pub async fn openapi() -> Json<utoipa::openapi::OpenApi> {
    let mut document = ApiDoc::openapi();
    let components = document.components.get_or_insert_with(Components::new);
    components.add_security_scheme(
        "sessionCookie",
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
            "api_session",
            "HttpOnly session cookie; production uses __Host-api_session. Mutating authenticated requests also require X-CSRF-Token.",
        ))),
    );

    for (path, method) in [
        ("/api/v1/auth/me", "get"),
        ("/api/v1/auth/me", "patch"),
        ("/api/v1/auth/logout", "post"),
        ("/api/v1/auth/password/change", "post"),
        ("/api/v1/auth/email-verification/request", "post"),
        ("/api/v1/admin/ping", "get"),
        ("/api/v1/admin/users", "get"),
        ("/api/v1/admin/users", "post"),
        ("/api/v1/admin/users/{user_id}", "get"),
        ("/api/v1/admin/users/{user_id}", "patch"),
        ("/api/v1/admin/users/{user_id}", "delete"),
        ("/api/v1/admin/users/{user_id}/status", "patch"),
    ] {
        if let Some(item) = document.paths.paths.get_mut(path) {
            let operation = match method {
                "get" => item.get.as_mut(),
                "post" => item.post.as_mut(),
                "patch" => item.patch.as_mut(),
                "delete" => item.delete.as_mut(),
                _ => None,
            };
            if let Some(operation) = operation {
                operation.security = Some(vec![SecurityRequirement::new(
                    "sessionCookie",
                    Vec::<String>::new(),
                )]);
            }
        }
    }

    Json(document)
}
