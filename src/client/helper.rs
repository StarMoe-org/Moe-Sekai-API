use std::path::Path;
use std::sync::Arc;

use parking_lot::Mutex;
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// Build a `Cookie` request header from every `Set-Cookie` response header:
/// keep the `name=value` pairs, drop attributes (`Path`, `Expires`, flags...).
fn extract_request_cookies(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|segment| {
            let (name, value) = segment.trim().split_once('=')?;
            let name = name.trim();
            if name.is_empty() || is_set_cookie_attribute(name) {
                return None;
            }
            Some(format!("{}={}", name, value.trim()))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn is_set_cookie_attribute(name: &str) -> bool {
    [
        "domain",
        "path",
        "expires",
        "max-age",
        "samesite",
        "priority",
        "version",
        "comment",
        "commenturl",
        "port",
        "partitioned",
    ]
    .iter()
    .any(|attribute| name.eq_ignore_ascii_case(attribute))
}

pub struct CookieHelper {
    url: String,
    cookies: Arc<Mutex<String>>,
}

impl CookieHelper {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            cookies: Arc::new(Mutex::new(String::new())),
        }
    }

    pub async fn get_cookies(&self, proxy: Option<&str>) -> Result<String, AppError> {
        let mut client_builder = Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .user_agent("ProductName/134 CFNetwork/1408.0.4 Darwin/22.5.0");
        if let Some(proxy_url) = proxy {
            if !proxy_url.is_empty() {
                client_builder =
                    client_builder
                        .proxy(reqwest::Proxy::all(proxy_url).map_err(|e| {
                            AppError::NetworkError(format!("Invalid proxy: {}", e))
                        })?);
            }
        }
        let client = client_builder
            .build()
            .map_err(|e| AppError::NetworkError(e.to_string()))?;

        let mut last_error = None;
        for attempt in 0..4 {
            let result = client
                .post(&self.url)
                .header("Accept", "*/*")
                .header("Connection", "keep-alive")
                .header("Accept-Language", "zh-CN,zh-Hans;q=0.9")
                .header("Accept-Encoding", "gzip, deflate, br")
                .header("X-Unity-Version", "2022.3.21f1")
                .send()
                .await;

            match result {
                Ok(resp) => {
                    if resp.status().is_success() {
                        // Forward every cookie pair (the service may send several
                        // Set-Cookie headers, or several pairs in one), without the
                        // response-only attributes.
                        let cookie_str = extract_request_cookies(resp.headers());
                        if !cookie_str.is_empty() {
                            *self.cookies.lock() = cookie_str.clone();
                            return Ok(cookie_str);
                        }
                    }
                    last_error = Some(AppError::NetworkError("No cookie in response".to_string()));
                }
                Err(e) => {
                    last_error = Some(AppError::NetworkError(e.to_string()));
                }
            }
            if attempt < 3 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
        Err(last_error
            .unwrap_or_else(|| AppError::NetworkError("Failed to fetch cookies".to_string())))
    }
    pub fn cached_cookies(&self) -> String {
        self.cookies.lock().clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VersionInfo {
    #[serde(rename = "appVersion")]
    pub app_version: String,
    #[serde(rename = "appHash")]
    pub app_hash: String,
    #[serde(rename = "dataVersion")]
    pub data_version: String,
    #[serde(rename = "assetVersion")]
    pub asset_version: String,
    #[serde(rename = "assetHash", default)]
    pub asset_hash: String,
    #[serde(rename = "cdnVersion", default)]
    pub cdn_version: i32,
}
pub struct VersionHelper {
    version_file_path: String,
    version_info: Arc<Mutex<VersionInfo>>,
}

impl VersionHelper {
    pub fn new(version_file_path: &str) -> Self {
        Self {
            version_file_path: version_file_path.to_string(),
            version_info: Arc::new(Mutex::new(VersionInfo::default())),
        }
    }

    pub async fn load(&self) -> Result<VersionInfo, AppError> {
        let path = Path::new(&self.version_file_path);
        let data = tokio::fs::read(path)
            .await
            .map_err(|e| AppError::ParseError(format!("Failed to read version file: {}", e)))?;

        let info: VersionInfo = sonic_rs::from_slice(&data)
            .map_err(|e| AppError::ParseError(format!("Failed to parse version file: {}", e)))?;

        *self.version_info.lock() = info.clone();
        Ok(info)
    }

    pub fn get(&self) -> VersionInfo {
        self.version_info.lock().clone()
    }

    pub fn update(&self, info: VersionInfo) {
        *self.version_info.lock() = info;
    }

    pub async fn fetch_and_update_from_remote(
        &self,
        url: &str,
        proxy: Option<&str>,
    ) -> Result<VersionInfo, AppError> {
        let mut builder = Client::builder().timeout(std::time::Duration::from_secs(10));
        if let Some(proxy_url) = proxy {
            if !proxy_url.is_empty() {
                builder =
                    builder
                        .proxy(reqwest::Proxy::all(proxy_url).map_err(|e| {
                            AppError::NetworkError(format!("Invalid proxy: {}", e))
                        })?);
            }
        }
        let client = builder
            .build()
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AppError::NetworkError(format!(
                "Remote version fetch returned {}",
                resp.status()
            )));
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| AppError::NetworkError(e.to_string()))?;
        let remote: VersionInfo = sonic_rs::from_slice(&body)
            .map_err(|e| AppError::ParseError(format!("Failed to parse remote version: {}", e)))?;

        // Merge remote fields into local version file
        let path = Path::new(&self.version_file_path);
        let mut existing: serde_json::Map<String, serde_json::Value> =
            if tokio::fs::try_exists(path).await.unwrap_or(false) {
                let data = tokio::fs::read(path).await?;
                sonic_rs::from_slice(&data).unwrap_or_default()
            } else {
                serde_json::Map::new()
            };
        existing.insert(
            "appVersion".to_string(),
            serde_json::Value::String(remote.app_version.clone()),
        );
        existing.insert(
            "appHash".to_string(),
            serde_json::Value::String(remote.app_hash.clone()),
        );
        existing.insert(
            "dataVersion".to_string(),
            serde_json::Value::String(remote.data_version.clone()),
        );
        existing.insert(
            "assetVersion".to_string(),
            serde_json::Value::String(remote.asset_version.clone()),
        );
        existing.insert(
            "assetHash".to_string(),
            serde_json::Value::String(remote.asset_hash.clone()),
        );
        existing.insert(
            "cdnVersion".to_string(),
            serde_json::Value::Number(remote.cdn_version.into()),
        );
        let json = sonic_rs::to_string_pretty(&existing)
            .map_err(|e| AppError::ParseError(e.to_string()))?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(path, &json).await?;

        *self.version_info.lock() = remote.clone();
        Ok(remote)
    }
}

pub fn compare_version(new_version: &str, current_version: &str) -> Result<bool, AppError> {
    let parse_segments = |v: &str| -> Result<Vec<u32>, AppError> {
        v.split('.')
            .map(|s| {
                s.parse::<u32>().map_err(|e| {
                    AppError::ParseError(format!("Invalid version segment '{}': {}", s, e))
                })
            })
            .collect()
    };
    let new_segments = parse_segments(new_version)?;
    let current_segments = parse_segments(current_version)?;
    let max_len = new_segments.len().max(current_segments.len());
    for i in 0..max_len {
        let new_seg = new_segments.get(i).copied().unwrap_or(0);
        let cur_seg = current_segments.get(i).copied().unwrap_or(0);

        if new_seg > cur_seg {
            return Ok(true);
        } else if new_seg < cur_seg {
            return Ok(false);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod cookie_tests {
    use super::extract_request_cookies;
    use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};

    #[test]
    fn keeps_every_pair_and_drops_attributes() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static(
                "CloudFront-Policy=abc; Path=/; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT",
            ),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static(
                "CloudFront-Signature=def==; Domain=.example.com; SameSite=None",
            ),
        );
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("CloudFront-Key-Pair-Id=K1; Max-Age=3600; a=b"),
        );
        assert_eq!(
            extract_request_cookies(&headers),
            "CloudFront-Policy=abc; CloudFront-Signature=def==; CloudFront-Key-Pair-Id=K1; a=b"
        );
    }

    #[test]
    fn empty_or_attribute_only_headers_yield_nothing() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_request_cookies(&headers), "");
        headers.append(SET_COOKIE, HeaderValue::from_static("Path=/; Secure"));
        assert_eq!(extract_request_cookies(&headers), "");
    }
}
