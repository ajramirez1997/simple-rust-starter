use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{errors::AppError, state::AppState};

pub async fn verify_origin(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let origin = request.headers().get(axum::http::header::ORIGIN);
    if let Some(origin) = origin
        && !state.settings.cors_origins.contains(origin)
    {
        return AppError::Forbidden.into_response();
    }

    next.run(request).await
}
