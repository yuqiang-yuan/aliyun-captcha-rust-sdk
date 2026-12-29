use std::fmt::Display;

/// Client config `region` enum
///
/// 客户端接入 Region 值
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaptchaRegion {
    /// 中国内地（上海）
    Cn,

    /// 非中国内地（新加坡）
    Sgp,
}

impl Display for CaptchaRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Cn => "cn",
            Self::Sgp => "sgp",
        })
    }
}

/// Client config `endpoint`
///
/// 客户端接入端点
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CaptchaEndpoint {
    /// 中国公网 IPv4
    CnIpv4,

    /// 中国公网双栈，同时支持 IPv4 和 IPv6
    CnDualStack,

    /// 仅限上海地域 VPC 内云资源访问
    CnVpc,

    /// 新加坡公网 IPv4
    SgpIpv4,

    /// 新加坡公网双栈，同时支持 IPv4 和 IPv6
    SgpDualStack,

    /// 仅限新加坡地域 VPC 内云资源访问
    SgpVpc,

    /// 自定义接入端点。注意：不要携带 `https://` 部分，直接从 host 开始写
    Custom(String),
}

impl CaptchaEndpoint {
    pub fn as_str(&self) -> &str {
        match self {
            Self::CnIpv4 => "captcha.cn-shanghai.aliyuncs.com",
            Self::CnDualStack => "captcha-dualstack.cn-shanghai.aliyuncs.com",
            Self::CnVpc => "captcha-vpc.cn-shanghai.aliyuncs.com",
            Self::SgpIpv4 => "captcha.ap-southeast-1.aliyuncs.com",
            Self::SgpDualStack => "captcha-dualstack.ap-southeast-1.aliyuncs.com",
            Self::SgpVpc => "captcha-vpc.ap-southeast-1.aliyuncs.com",
            Self::Custom(host) => host,
        }
    }
}

impl Display for CaptchaEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
