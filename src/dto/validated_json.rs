use axum::{
    Json,
    extract::{FromRequest, Request},
    response::IntoResponse,
};
use serde::de::DeserializeOwned;
use std::collections::BTreeMap;

use crate::{dto::auth::ValidateRequest, errors::AppError};

pub struct ValidatedJson<T>(pub T);

impl<S, T> FromRequest<S> for ValidatedJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned + ValidateRequest,
{
    type Rejection = AppError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(request, state)
            .await
            .map_err(|rejection| {
                if rejection.into_response().status() == axum::http::StatusCode::PAYLOAD_TOO_LARGE {
                    AppError::PayloadTooLarge
                } else {
                    AppError::Validation(BTreeMap::from([(
                        "body".to_owned(),
                        vec!["Invalid JSON request".to_owned()],
                    )]))
                }
            })?;

        value.validate_request().map_err(AppError::Validation)?;

        Ok(Self(value))
    }
}
