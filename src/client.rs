use std::fmt;

use hmac::{Hmac, Mac};
use reqwest::{StatusCode, Url};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, macros::format_description};
use uuid::Uuid;

use crate::config::CaptchaEndpoint;

const API_ACTION: &str = "VerifyIntelligentCaptcha";
const API_VERSION: &str = "2023-03-05";
const SIGNATURE_ALGORITHM: &str = "ACS3-HMAC-SHA256";
const CONTENT_TYPE_FORM: &str = "application/x-www-form-urlencoded";

type HmacSha256 = Hmac<Sha256>;

/// Aliyun Captcha 2.0 server API client.
#[derive(Clone)]
pub struct AliyunCaptchaClient {
    access_key_id: String,
    access_key_secret: String,
    security_token: Option<String>,
    endpoint: CaptchaEndpoint,
    endpoint_url: Url,
    host: String,
    http_client: reqwest::Client,
}

impl AliyunCaptchaClient {
    /// Creates a client using an Aliyun AccessKey pair.
    pub fn new(
        access_key_id: impl Into<String>,
        access_key_secret: impl Into<String>,
        endpoint: CaptchaEndpoint,
    ) -> Result<Self, Error> {
        let host = endpoint.as_str();
        if host.is_empty()
            || host.chars().any(char::is_whitespace)
            || host.contains(['/', '?', '#', '@'])
        {
            return Err(Error::InvalidEndpoint);
        }

        let endpoint_url =
            Url::parse(&format!("https://{host}")).map_err(|_| Error::InvalidEndpoint)?;
        if endpoint_url.host_str().is_none()
            || !endpoint_url.username().is_empty()
            || endpoint_url.password().is_some()
            || endpoint_url.path() != "/"
            || endpoint_url.query().is_some()
            || endpoint_url.fragment().is_some()
        {
            return Err(Error::InvalidEndpoint);
        }

        let host = endpoint_url.authority().trim_end_matches(':').to_owned();
        let http_client = reqwest::Client::builder()
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()?;

        Ok(Self {
            access_key_id: access_key_id.into(),
            access_key_secret: access_key_secret.into(),
            security_token: None,
            endpoint,
            endpoint_url,
            host,
            http_client,
        })
    }

    /// Sets the STS security token used by temporary credentials.
    #[must_use]
    pub fn with_security_token(mut self, security_token: impl Into<String>) -> Self {
        self.security_token = Some(security_token.into());
        self
    }

    /// Replaces the underlying HTTP client, for example to configure proxies or timeouts.
    #[must_use]
    pub fn with_http_client(mut self, http_client: reqwest::Client) -> Self {
        self.http_client = http_client;
        self
    }

    /// Calls `VerifyIntelligentCaptcha`.
    ///
    /// A successful HTTP response is returned even when `Success` is `false` or
    /// `Result.VerifyResult` is `false`. Transport, HTTP and decoding failures
    /// are returned as errors.
    pub async fn verify(
        &self,
        request: VerifyIntelligentCaptchaRequest,
    ) -> Result<VerifyIntelligentCaptchaResponse, Error> {
        let body = serde_urlencoded::to_string(&request)?;
        let payload_hash = hex::encode(Sha256::digest(body.as_bytes()));
        let timestamp = timestamp(OffsetDateTime::now_utc());
        let nonce = Uuid::new_v4().to_string();

        let mut signed_headers = vec![
            ("content-type", CONTENT_TYPE_FORM),
            ("host", self.host.as_str()),
            ("x-acs-action", API_ACTION),
            ("x-acs-content-sha256", payload_hash.as_str()),
            ("x-acs-date", timestamp.as_str()),
            ("x-acs-signature-nonce", nonce.as_str()),
            ("x-acs-version", API_VERSION),
        ];
        if let Some(token) = self.security_token.as_deref() {
            signed_headers.push(("x-acs-security-token", token));
        }
        signed_headers.sort_unstable_by_key(|(name, _)| *name);

        let authorization = authorization(
            &self.access_key_id,
            &self.access_key_secret,
            "",
            &signed_headers,
            &payload_hash,
        );

        let mut request_builder = self
            .http_client
            .post(self.endpoint_url.clone())
            .header(reqwest::header::HOST, &self.host)
            .header("x-acs-action", API_ACTION)
            .header("x-acs-version", API_VERSION)
            .header("x-acs-signature-nonce", &nonce)
            .header("x-acs-date", &timestamp)
            .header("x-acs-content-sha256", &payload_hash)
            .header(reqwest::header::CONTENT_TYPE, CONTENT_TYPE_FORM)
            .header(reqwest::header::AUTHORIZATION, authorization);
        if let Some(token) = self.security_token.as_deref() {
            request_builder = request_builder.header("x-acs-security-token", token);
        }

        let response = request_builder.body(body).send().await?;

        let status = response.status();
        let response_body = response.bytes().await.map_err(Error::ReadResponseBody)?;

        if !status.is_success() {
            if let Ok(api_response) =
                serde_json::from_slice::<VerifyIntelligentCaptchaResponse>(&response_body)
            {
                return Err(Error::Api {
                    status,
                    request_id: api_response.request_id,
                    code: api_response.code,
                    message: api_response.message,
                });
            }

            return Err(Error::Http {
                status,
                body: String::from_utf8_lossy(&response_body).into_owned(),
            });
        }

        serde_json::from_slice(&response_body).map_err(Error::Decode)
    }
}

impl fmt::Debug for AliyunCaptchaClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AliyunCaptchaClient")
            .field("access_key_id", &self.access_key_id)
            .field("access_key_secret", &"<redacted>")
            .field(
                "security_token",
                &self.security_token.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("http_client", &self.http_client)
            .finish()
    }
}

/// Request parameters for `VerifyIntelligentCaptcha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct VerifyIntelligentCaptchaRequest {
    /// The raw `CaptchaVerifyParam` value returned by the captcha client.
    /// Do not parse, normalize or modify it before sending.
    pub captcha_verify_param: String,

    /// The scene ID configured on the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scene_id: Option<String>,
}

impl VerifyIntelligentCaptchaRequest {
    pub fn new(captcha_verify_param: impl Into<String>) -> Self {
        Self {
            captcha_verify_param: captcha_verify_param.into(),
            scene_id: None,
        }
    }

    #[must_use]
    pub fn with_scene_id(mut self, scene_id: impl Into<String>) -> Self {
        self.scene_id = Some(scene_id.into());
        self
    }
}

/// Response body from `VerifyIntelligentCaptcha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VerifyIntelligentCaptchaResponse {
    #[serde(default)]
    pub request_id: Option<String>,

    #[serde(default)]
    pub success: bool,

    #[serde(default)]
    pub code: Option<String>,

    #[serde(default)]
    pub message: Option<String>,

    #[serde(default)]
    pub result: Option<VerifyIntelligentCaptchaResult>,
}

/// Verification result details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VerifyIntelligentCaptchaResult {
    #[serde(default)]
    pub verify_result: bool,

    #[serde(default)]
    pub verify_code: String,

    #[serde(default)]
    pub certify_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "invalid captcha endpoint: expected a hostname without a scheme, path, query or userinfo"
    )]
    InvalidEndpoint,

    #[error("failed to build HTTP client: {0}")]
    BuildHttpClient(#[source] reqwest::Error),

    #[error("failed to encode captcha request form: {0}")]
    EncodeForm(#[source] serde_urlencoded::ser::Error),

    #[error("HTTP request failed: {0}")]
    Transport(#[source] reqwest::Error),

    #[error("failed to read HTTP response body: {0}")]
    ReadResponseBody(#[source] reqwest::Error),

    #[error("failed to decode JSON response: {0}")]
    Decode(#[source] serde_json::Error),

    #[error(
        "Aliyun Captcha API returned HTTP {status} (code: {code:?}, message: {message:?}, request_id: {request_id:?})"
    )]
    Api {
        status: StatusCode,
        request_id: Option<String>,
        code: Option<String>,
        message: Option<String>,
    },

    #[error("Aliyun Captcha API returned HTTP {status}: {body}")]
    Http { status: StatusCode, body: String },
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        if error.is_builder() {
            Self::BuildHttpClient(error)
        } else {
            Self::Transport(error)
        }
    }
}

impl From<serde_urlencoded::ser::Error> for Error {
    fn from(error: serde_urlencoded::ser::Error) -> Self {
        Self::EncodeForm(error)
    }
}

fn timestamp(time: OffsetDateTime) -> String {
    let format = format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z");
    time.format(format)
        .expect("ISO 8601 timestamp formatting with static parameters cannot fail")
}

fn authorization(
    access_key_id: &str,
    access_key_secret: &str,
    canonical_query_string: &str,
    signed_headers: &[(&str, &str)],
    payload_hash: &str,
) -> String {
    let canonical_headers = signed_headers
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect::<String>();
    let signed_header_names = signed_headers
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "POST\n/\n{canonical_query_string}\n{canonical_headers}\n{signed_header_names}\n{payload_hash}"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("{SIGNATURE_ALGORITHM}\n{canonical_request_hash}");

    let mut mac = HmacSha256::new_from_slice(access_key_secret.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any size");
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());

    format!(
        "{SIGNATURE_ALGORITHM} Credential={access_key_id},SignedHeaders={signed_header_names},Signature={signature}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_form_preserves_raw_verify_parameter() {
        let request = VerifyIntelligentCaptchaRequest::new("a=b&c==\n").with_scene_id("scene");
        let encoded = serde_urlencoded::to_string(request).unwrap();

        assert_eq!(
            encoded,
            "CaptchaVerifyParam=a%3Db%26c%3D%3D%0A&SceneId=scene"
        );
    }

    #[test]
    fn response_accepts_certify_id_and_defaults_optional_fields() {
        let response: VerifyIntelligentCaptchaResponse = serde_json::from_str(
            r#"{
                "RequestId": "request-id",
                "Success": true,
                "Code": "Success",
                "Message": "success",
                "Result": {
                    "VerifyResult": true,
                    "VerifyCode": "T001",
                    "CertifyId": "certify-id"
                }
            }"#,
        )
        .unwrap();

        assert_eq!(response.request_id.as_deref(), Some("request-id"));
        assert!(response.success);
        let result = response.result.unwrap();
        assert!(result.verify_result);
        assert_eq!(result.verify_code, "T001");
        assert_eq!(result.certify_id.as_deref(), Some("certify-id"));
    }

    #[test]
    fn endpoint_must_not_include_scheme_or_path() {
        assert!(
            AliyunCaptchaClient::new(
                "id",
                "secret",
                CaptchaEndpoint::Custom("https://captcha.example.com".into()),
            )
            .is_err()
        );
        assert!(
            AliyunCaptchaClient::new(
                "id",
                "secret",
                CaptchaEndpoint::Custom("captcha.example.com/path".into()),
            )
            .is_err()
        );
    }

    #[test]
    fn authorization_matches_official_acs3_test_vector() {
        let payload_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let headers = vec![
            ("host", "ecs.cn-shanghai.aliyuncs.com"),
            ("x-acs-action", "RunInstances"),
            ("x-acs-content-sha256", payload_hash),
            ("x-acs-date", "2023-10-26T10:22:32Z"),
            ("x-acs-signature-nonce", "3156853299f313e23d1673dc12e1703d"),
            ("x-acs-version", "2014-05-26"),
        ];

        let authorization = authorization(
            "YourAccessKeyId",
            "YourAccessKeySecret",
            "ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai",
            &headers,
            payload_hash,
        );

        assert_eq!(
            authorization,
            "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
        );
    }

    #[test]
    fn authorization_uses_acs3_format_and_includes_sts_token() {
        let headers = vec![
            ("host", "captcha.cn-shanghai.aliyuncs.com"),
            ("x-acs-action", API_ACTION),
            ("x-acs-content-sha256", "payload-hash"),
            ("x-acs-date", "2026-12-29T12:00:00Z"),
            ("x-acs-security-token", "token"),
            ("x-acs-signature-nonce", "nonce"),
            ("x-acs-version", API_VERSION),
        ];

        let authorization = authorization("id", "secret", "", &headers, "payload-hash");

        assert!(authorization.starts_with(
            "ACS3-HMAC-SHA256 Credential=id,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-security-token;x-acs-signature-nonce;x-acs-version,Signature="
        ));
        assert_eq!(authorization.len(), "ACS3-HMAC-SHA256 Credential=id,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-security-token;x-acs-signature-nonce;x-acs-version,Signature=".len() + 64);
    }

    #[test]
    fn debug_does_not_expose_credentials() {
        let client = AliyunCaptchaClient::new(
            "my-access-key-id",
            "my-access-key-secret",
            CaptchaEndpoint::CnIpv4,
        )
        .unwrap()
        .with_security_token("my-security-token");
        let debug = format!("{client:?}");

        assert!(!debug.contains("my-access-key-secret"));
        assert!(!debug.contains("my-security-token"));
        assert!(debug.contains("my-access-key-id"));
    }
}
