# Aliyun Captcha 2.0 Rust SDK

[![Crates.io Version](https://img.shields.io/crates/v/aliyun-captcha-rust-sdk?_ts_=20261229)](https://crates.io/crates/aliyun-captcha-rust-sdk)
![Crates.io MSRV](https://img.shields.io/crates/msrv/aliyun-captcha-rust-sdk?_ts_=20261229)
[![docs.rs](https://img.shields.io/docsrs/aliyun-captcha-rust-sdk)](https://docs.rs/aliyun-captcha-rust-sdk)
[![Crates.io License](https://img.shields.io/crates/l/aliyun-captcha-rust-sdk?_ts_=20261229)](https://github.com/yuqiang-yuan/aliyun-captcha-rust-sdk?tab=License-1-ov-file)

阿里云验证码 2.0 服务端验签 SDK。

## TLS Features

默认使用 `native-tls`：

```toml
[dependencies]
aliyun-captcha-rust-sdk = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

改用 `rustls-tls` 时关闭默认 features：

```toml
[dependencies]
aliyun-captcha-rust-sdk = { version = "0.1", default-features = false, features = ["rustls-tls"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## 使用示例

`CaptchaVerifyParam` 由前端验证码回调原样传给服务端，不要解析、修改或重新序列化。

```rust,no_run
use std::env;

use aliyun_captcha_rust_sdk::{
    AliyunCaptchaClient, CaptchaEndpoint, VerifyIntelligentCaptchaRequest,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let access_key_id = env::var("ALIYUN_ACCESS_KEY_ID")?;
    let access_key_secret = env::var("ALIYUN_ACCESS_KEY_SECRET")?;
    let captcha_verify_param = env::var("CAPTCHA_VERIFY_PARAM")?;

    let mut client = AliyunCaptchaClient::new(
        access_key_id,
        access_key_secret,
        CaptchaEndpoint::CnIpv4,
    )?;

    // 使用 STS 临时凭证时设置。
    if let Ok(security_token) = env::var("ALIYUN_SECURITY_TOKEN")
        && !security_token.is_empty()
    {
        client = client.with_security_token(security_token);
    }

    let request = VerifyIntelligentCaptchaRequest::new(captcha_verify_param)
        .with_scene_id("你的 SceneId");

    let response = client.verify(request).await?;
    println!("RequestId: {:?}", response.request_id);

    if !response.success {
        println!(
            "API 调用失败：Code={:?}, Message={:?}",
            response.code, response.message
        );
        return Ok(());
    }

    match response.result {
        Some(result) if result.verify_result => {
            println!("验证码校验通过：{}", result.verify_code);
            println!("CertifyId: {:?}", result.certify_id);
        }
        Some(result) => {
            println!("验证码校验未通过：{}", result.verify_code);
        }
        None => {
            println!("响应中没有验证结果");
        }
    }

    Ok(())
}
```

新加坡地域将 `CaptchaEndpoint::CnIpv4` 改为 `CaptchaEndpoint::SgpIpv4`。HTTP、网络和解析错误通过 `client.verify(...).await?` 返回；是否在异常时放行应由业务自行决定，SDK 不会自动放行。

### V3 加密模式

ekey 只保存在服务端，不能下发到浏览器。生成的 `EncryptedSceneId` 传给前端，与明文 `SceneId` 一起用于初始化验证码：

```rust,no_run
use aliyun_captcha_rust_sdk::SceneIdEncryptor;

fn create_encrypted_scene_id(
    scene_id: &str,
    ekey: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let encryptor = SceneIdEncryptor::new(ekey)?;
    let encrypted_scene_id = encryptor.encrypt(scene_id, 3600)?;
    Ok(encrypted_scene_id)
}
```

## 本地浏览器测试

`examples/captcha-server` 提供一个仅监听 `127.0.0.1:3000` 的测试服务和原生测试页面。AccessKey 只通过服务端进程环境变量传入，不会发送到浏览器；示例不会自动读取 `.env`。

在当前终端设置：

```bash
export ALIYUN_ACCESS_KEY_ID="你的 AccessKey ID"
export ALIYUN_ACCESS_KEY_SECRET="你的 AccessKey Secret"
```

使用 STS 临时凭证时，额外设置：

```bash
export ALIYUN_SECURITY_TOKEN="你的 SecurityToken"
```

选择与验证码前端 `region` 一致的服务端 Endpoint：

```bash
# 中国内地（上海），公网 IPv4，默认值
export ALIYUN_CAPTCHA_ENDPOINT="cn-ipv4"

# 可选值：
# cn-ipv4 / cn-dualstack / cn-vpc
# sgp-ipv4 / sgp-dualstack / sgp-vpc
# 自定义 host：custom:captcha.example.com
```

使用 V3 加密模式时，额外设置控制台中的 ekey（Base64 编码的 32 字节密钥）：

```bash
export ALIYUN_CAPTCHA_EKEY="你的 ekey"
```

启动：

```bash
cargo run --example captcha-server
```

打开 <http://127.0.0.1:3000>，填写控制台中的 Prefix（身份标）和 Web/H5 场景 SceneId，然后按页面提示完成验证。启用加密模式时，勾选“V3 加密模式”，页面会先调用 `POST /api/encrypt-scene-id` 获取 `EncryptedSceneId`，有效期为 3600 秒。

验签接口为 `POST /api/verify`。HTTP 请求或 SDK 错误不会被当作“验证通过”；页面会分别展示 API 调用状态、`Success`、`Result.VerifyResult`、`VerifyCode` 和完整响应。

> 该示例仅用于本地联调，没有鉴权、限流和生产环境所需的访问控制。不要直接暴露到公网。
