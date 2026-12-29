use std::env;

use aliyun_captcha_rust_sdk::{
    AliyunCaptchaClient, CaptchaEndpoint, SceneIdEncryptor, VerifyIntelligentCaptchaRequest,
    VerifyIntelligentCaptchaResponse,
};
use axum::{
    Json, Router,
    http::StatusCode,
    response::Html,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

const INDEX_HTML: &str = include_str!("index.html");

#[derive(Clone)]
struct AppState {
    client: AliyunCaptchaClient,
    scene_id_encryptor: Option<SceneIdEncryptor>,
}

#[tokio::main]
async fn main() {
    let access_key_id = required_env("ALIYUN_ACCESS_KEY_ID");
    let access_key_secret = required_env("ALIYUN_ACCESS_KEY_SECRET");
    let endpoint = endpoint_from_env();

    let mut client = AliyunCaptchaClient::new(access_key_id, access_key_secret, endpoint.clone())
        .expect("failed to create Aliyun Captcha client");
    if let Ok(security_token) = env::var("ALIYUN_SECURITY_TOKEN")
        && !security_token.is_empty()
    {
        client = client.with_security_token(security_token);
    }

    let scene_id_encryptor = env::var("ALIYUN_CAPTCHA_EKEY")
        .ok()
        .filter(|ekey| !ekey.is_empty())
        .map(|ekey| SceneIdEncryptor::new(&ekey).expect("invalid ALIYUN_CAPTCHA_EKEY"));

    let app = Router::new()
        .route("/", get(index))
        .route("/api/verify", post(verify))
        .route("/api/encrypt-scene-id", post(encrypt_scene_id))
        .with_state(AppState {
            client,
            scene_id_encryptor,
        });

    let address = "127.0.0.1:3000";
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("failed to bind local test server");
    println!("Captcha test page: http://{address}");
    println!("Server endpoint: {}", endpoint.as_str());

    axum::serve(listener, app).await.expect("server error");
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn verify(
    axum::extract::State(state): axum::extract::State<AppState>,
    Json(payload): Json<VerifyRequest>,
) -> Result<Json<VerifyIntelligentCaptchaResponse>, (StatusCode, Json<ErrorResponse>)> {
    if payload.captcha_verify_param.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "captcha_verify_param must not be empty",
        ));
    }

    let mut request = VerifyIntelligentCaptchaRequest::new(payload.captcha_verify_param);
    if let Some(scene_id) = payload.scene_id.filter(|value| !value.is_empty()) {
        request = request.with_scene_id(scene_id);
    }

    state
        .client
        .verify(request)
        .await
        .map(Json)
        .map_err(|error| error_response(StatusCode::BAD_GATEWAY, error.to_string()))
}

async fn encrypt_scene_id(
    axum::extract::State(state): axum::extract::State<AppState>,
    Json(payload): Json<EncryptSceneIdRequest>,
) -> Result<Json<EncryptSceneIdResponse>, (StatusCode, Json<ErrorResponse>)> {
    let Some(encryptor) = state.scene_id_encryptor else {
        return Err(error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "ALIYUN_CAPTCHA_EKEY is not configured on the server",
        ));
    };

    let scene_id = payload.scene_id.trim();
    if scene_id.is_empty() {
        return Err(error_response(
            StatusCode::BAD_REQUEST,
            "scene_id must not be empty",
        ));
    }

    encryptor
        .encrypt(scene_id, payload.expire_seconds.unwrap_or(3_600))
        .map(|encrypted_scene_id| Json(EncryptSceneIdResponse { encrypted_scene_id }))
        .map_err(|error| error_response(StatusCode::BAD_REQUEST, error.to_string()))
}

fn required_env(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("missing required environment variable: {name}"))
}

fn endpoint_from_env() -> CaptchaEndpoint {
    let value = env::var("ALIYUN_CAPTCHA_ENDPOINT").unwrap_or_else(|_| "cn-ipv4".to_owned());
    match value.as_str() {
        "cn-ipv4" => CaptchaEndpoint::CnIpv4,
        "cn-dualstack" => CaptchaEndpoint::CnDualStack,
        "cn-vpc" => CaptchaEndpoint::CnVpc,
        "sgp-ipv4" => CaptchaEndpoint::SgpIpv4,
        "sgp-dualstack" => CaptchaEndpoint::SgpDualStack,
        "sgp-vpc" => CaptchaEndpoint::SgpVpc,
        _ if value.starts_with("custom:") && value.len() > "custom:".len() => {
            CaptchaEndpoint::Custom(value["custom:".len()..].to_owned())
        }
        _ => panic!(
            "invalid ALIYUN_CAPTCHA_ENDPOINT: {value}; expected cn-ipv4, cn-dualstack, cn-vpc, sgp-ipv4, sgp-dualstack, sgp-vpc, or custom:host"
        ),
    }
}

fn error_response(
    status: StatusCode,
    message: impl Into<String>,
) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: message.into(),
        }),
    )
}

#[derive(Debug, Deserialize)]
struct VerifyRequest {
    captcha_verify_param: String,
    #[serde(default)]
    scene_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EncryptSceneIdRequest {
    scene_id: String,
    expire_seconds: Option<u32>,
}

#[derive(Debug, Serialize)]
struct EncryptSceneIdResponse {
    #[serde(rename = "EncryptedSceneId")]
    encrypted_scene_id: String,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}
