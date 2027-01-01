//! # JWT Authentication
//!
//! JSON Web Token implementation.

use jsonwebtoken::{
    DecodingKey, EncodingKey, Header, Validation, decode as jwt_decode, encode as jwt_encode,
};
use serde::{Deserialize, Serialize};

/// JWT Claims
#[derive(Serialize, Deserialize, Clone)]
pub struct JWTClaims {
    pub sub: String,
    pub exp: usize,
}

/// Encode JWT token
pub fn encode(claims: &JWTClaims, secret: &str) -> Result<String, AppError> {
    let encode_error = |error| AppError::Internal(format!("Failed to encode token: {error}"));
    let key = EncodingKey::from_secret(secret.as_bytes()).map_err(encode_error)?;
    jwt_encode(&Header::default(), claims, &key).map_err(encode_error)
}

/// Decode JWT token
pub fn decode(token: &str, secret: &str) -> Result<JWTClaims, AppError> {
    let mut validation = Validation::default();
    validation.leeway = 0;
    let invalid_token = |_| AppError::Unauthorized("Invalid token".to_string());
    let key = DecodingKey::from_secret(secret.as_bytes()).map_err(invalid_token)?;
    let token_data = jwt_decode::<JWTClaims>(token, &key, &validation).map_err(invalid_token)?;

    Ok(token_data.claims)
}

use crate::serve::error::AppError;
