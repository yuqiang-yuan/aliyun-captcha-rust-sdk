#![doc = include_str!("../README.md")]

mod client;
mod config;
mod scene_id;

pub use client::{
    AliyunCaptchaClient, Error, VerifyIntelligentCaptchaRequest, VerifyIntelligentCaptchaResponse,
    VerifyIntelligentCaptchaResult,
};
pub use config::{CaptchaEndpoint, CaptchaRegion};
pub use scene_id::{Error as SceneIdError, SceneIdEncryptor};
