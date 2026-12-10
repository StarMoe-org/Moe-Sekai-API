use std::sync::Arc;

use std::collections::HashMap;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

use crate::client::account::MYSEKAI_PROXY_ROLE;
use crate::config::ServerRegion;
use crate::error::AppError;
use crate::AppState;

pub struct ApiResponse {
    status: StatusCode,
    body: JsonValue,
}

impl IntoResponse for ApiResponse {
    fn into_response(self) -> Response {
        let json = sonic_rs::to_string(&self.body).unwrap_or_else(|_| "{}".to_string());
        (self.status, [("content-type", "application/json")], json).into_response()
    }
}

fn get_client(state: &AppState, server: &str) -> Result<Arc<crate::client::SekaiClient>, AppError> {
    let region: ServerRegion = server
        .parse()
        .map_err(|_| AppError::InvalidServerRegion(server.to_string()))?;

    state
        .clients
        .get(&region)
        .cloned()
        .ok_or(AppError::NoClientAvailable)
}

/// `?cache=false` makes one request skip the cache read: it asks the game
/// (sharing an in-flight call if there is one) and the answer replaces the
/// cached entry. Absent or `true` uses the cache.
#[derive(Debug, Default, Deserialize)]
pub struct CacheQuery {
    #[serde(default)]
    pub cache: Option<String>,
}

fn parse_optional_bool(value: Option<&str>, name: &str, default: bool) -> Result<bool, AppError> {
    match value {
        None | Some("") => Ok(default),
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(AppError::BadRequest(format!(
                "{} must be true or false",
                name
            ))),
        },
    }
}

/// Lets a shared `Arc<str>` body back the response without copying it.
struct SharedBody(Arc<str>);

impl AsRef<[u8]> for SharedBody {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

fn json_string_response(status: StatusCode, json: &Arc<str>) -> Response {
    (
        status,
        [("content-type", "application/json")],
        bytes::Bytes::from_owner(SharedBody(json.clone())),
    )
        .into_response()
}

fn cache_ttls(state: &AppState, region: ServerRegion) -> crate::config::CacheTtlConfig {
    state
        .config
        .servers
        .get(&region)
        .map(|s| s.cache_ttls.clone())
        .unwrap_or_default()
}

/// How one cached read behaves.
#[derive(Clone, Copy)]
struct CachePolicy {
    /// Freshness window in seconds; 0 stores nothing (calls are still merged).
    ttl_secs: f64,
    /// How long past the window an entry may be served while it is refreshed
    /// in the background; 0 never serves stale data.
    max_stale_secs: f64,
    /// Whether this request may be answered from the cache.
    read: bool,
    /// A query parameter of the game call; part of the cache key.
    param: Option<(&'static str, &'static str)>,
    /// Account role that makes the call.
    role: &'static str,
    /// Applied to a successful body before it is serialized and cached.
    normalize: Option<fn(ServerRegion, &mut JsonValue)>,
}

impl CachePolicy {
    fn new(ttl_secs: f64, max_stale_secs: f64, query: &CacheQuery) -> Result<Self, AppError> {
        Ok(Self {
            ttl_secs,
            max_stale_secs,
            read: parse_optional_bool(query.cache.as_deref(), "cache", true)?,
            param: None,
            role: crate::client::account::DEFAULT_PROXY_ROLE,
            normalize: None,
        })
    }
}

fn restore_nuverse_ranking(region: ServerRegion, body: &mut JsonValue) {
    // Nuverse servers (TW/KR/CN) return userCard as a flat array.
    if !region.is_cp_server() {
        crate::client::nuverse::restore_ranking_user_cards(body);
    }
}

/// Leader-side fetch: call the game, serialize once and store a 200 in the
/// cache while still inside the in-flight window, so requests arriving right
/// after the slot is released hit the cache instead of the game.
async fn fetch_and_cache(
    state: &AppState,
    region: ServerRegion,
    path: &str,
    cache_key: &str,
    policy: CachePolicy,
) -> crate::cache::SharedResponse {
    let client = get_client(state, region.as_str())?;
    let params = policy
        .param
        .map(|(name, value)| HashMap::from([(name.to_string(), value.to_string())]));
    let (mut body, status) = client
        .get_game_api_with_role(path, params.as_ref(), policy.role)
        .await?;
    if let (Some(normalize), true) = (policy.normalize, (200..300).contains(&status)) {
        normalize(region, &mut body);
    }
    let json: Arc<str> = Arc::from(sonic_rs::to_string(&body).unwrap_or_else(|_| "{}".to_string()));
    if status == 200 && policy.ttl_secs > 0.0 {
        state
            .response_cache
            .set(cache_key, &json, policy.ttl_secs, policy.max_stale_secs)
            .await;
    }
    Ok((status, json))
}

/// Refresh a stale entry in the background, through the coalescer so a
/// stale key costs at most one game call at a time.
fn spawn_revalidation(
    state: &Arc<AppState>,
    region: ServerRegion,
    path: &str,
    cache_key: &str,
    policy: CachePolicy,
) {
    let state = state.clone();
    let path = path.to_string();
    let cache_key = cache_key.to_string();
    tokio::spawn(async move {
        let (outcome, is_leader) = state
            .coalescer
            .coalesce(&cache_key, || {
                fetch_and_cache(&state, region, &path, &cache_key, policy)
            })
            .await;
        if let (true, Err(e)) = (is_leader, outcome) {
            tracing::debug!("Background revalidation of {} failed: {}", cache_key, e);
        }
    });
}

/// Proxy a read whose answer does not depend on the calling account through
/// the response cache. A fresh hit skips the game call, the decrypt/decode and
/// the account lock entirely. A stale hit is returned at once and refreshed in
/// the background. A miss merges concurrent callers onto one game call; they
/// all get its outcome, errors included. Only 200 answers are cached.
async fn proxy_game_api_cached(
    state: &Arc<AppState>,
    server: &str,
    path: &str,
    policy: CachePolicy,
) -> Result<Response, AppError> {
    let region: ServerRegion = server
        .parse()
        .map_err(|_| AppError::InvalidServerRegion(server.to_string()))?;
    let cache_key = match policy.param {
        Some((name, value)) => format!(
            "moe_sekai_resp:{}:{}?{}={}",
            region.as_str(),
            path,
            name,
            value
        ),
        None => format!("moe_sekai_resp:{}:{}", region.as_str(), path),
    };

    if policy.read && policy.ttl_secs > 0.0 {
        if let Some(entry) = state.response_cache.get(&cache_key).await {
            let fresh = crate::cache::now_ms() < entry.fresh_until_ms;
            if fresh || policy.max_stale_secs > 0.0 {
                if !fresh {
                    spawn_revalidation(state, region, path, &cache_key, policy);
                }
                return Ok(json_string_response(StatusCode::OK, &entry.json));
            }
        }
    }

    let (outcome, _) = state
        .coalescer
        .coalesce(&cache_key, || {
            fetch_and_cache(state, region, path, &cache_key, policy)
        })
        .await;
    let (status, json) = outcome?;
    Ok(json_string_response(
        StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
        &json,
    ))
}

/// Percent-encode one URL path segment, so a caller-supplied value cannot
/// add segments to the game URL.
fn encode_path_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{:02X}", byte));
        }
    }
    encoded
}

/// Validate and encode a custom music score id for the game path. `.` and
/// `..` are rejected: `.` is unreserved, so they would survive encoding and
/// the URL parser would collapse them, steering the authenticated request to
/// a different endpoint.
fn score_id_segment(score_id: &str) -> Result<String, AppError> {
    let trimmed = score_id.trim();
    if trimmed.is_empty() {
        return Err(AppError::ParseError("score_id is empty".to_string()));
    }
    if matches!(trimmed, "." | "..") {
        return Err(AppError::ParseError(
            "score_id must not be a dot segment".to_string(),
        ));
    }
    Ok(encode_path_segment(trimmed))
}

#[derive(Debug, Deserialize)]
pub struct MySekaiRoomQuery {
    #[serde(rename = "mysekaiVisitType", default)]
    pub mysekai_visit_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MySekaiHousingCompetitionListQuery {
    #[serde(rename = "isLottery", default)]
    pub is_lottery: Option<String>,
    #[serde(default)]
    pub cache: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MySekaiHousingCompetitionEntryQuery {
    #[serde(rename = "isBackNumber", default)]
    pub is_back_number: Option<String>,
    #[serde(rename = "mysekaiOwnerUserSubmittedAt")]
    pub mysekai_owner_user_submitted_at: i64,
}

fn get_jp_client(
    state: &AppState,
    server: &str,
) -> Result<Arc<crate::client::SekaiClient>, AppError> {
    let region: ServerRegion = server
        .parse()
        .map_err(|_| AppError::InvalidServerRegion(server.to_string()))?;
    if region != ServerRegion::Jp {
        return Err(AppError::BadRequest(
            "custom music score endpoints are only supported for jp".to_string(),
        ));
    }

    state
        .clients
        .get(&region)
        .cloned()
        .ok_or(AppError::NoClientAvailable)
}

async fn proxy_game_api(
    state: &AppState,
    server: &str,
    path: &str,
) -> Result<ApiResponse, AppError> {
    let client = get_client(state, server)?;
    let (data, status) = client.get_game_api(path, None).await?;

    Ok(ApiResponse {
        status: StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
        body: data,
    })
}

async fn post_game_api_with_role(
    state: &AppState,
    server: &str,
    path: &str,
    params: Option<&HashMap<String, String>>,
    role: &str,
) -> Result<ApiResponse, AppError> {
    let client = get_client(state, server)?;
    let (data, status) = client.post_game_api_with_role(path, params, role).await?;

    Ok(ApiResponse {
        status: StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
        body: data,
    })
}

async fn post_game_api_body_with_role(
    state: &AppState,
    server: &str,
    path: &str,
    body: &JsonValue,
    params: Option<&HashMap<String, String>>,
    role: &str,
) -> Result<ApiResponse, AppError> {
    let client = get_client(state, server)?;
    let (data, status) = client
        .post_game_api_with_body_and_role(path, body, params, role)
        .await?;

    Ok(ApiResponse {
        status: StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
        body: data,
    })
}

fn parse_region(server: &str) -> Result<ServerRegion, AppError> {
    server
        .parse()
        .map_err(|_| AppError::InvalidServerRegion(server.to_string()))
}

pub async fn get_user_profile(
    State(state): State<Arc<AppState>>,
    axum::Extension(auth_user): axum::Extension<Option<crate::api::middleware::AuthUser>>,
    Path((server, user_id)): Path<(String, String)>,
    Query(query): Query<CacheQuery>,
) -> Result<Response, AppError> {
    if user_id.is_empty() || !user_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError("user_id must be numeric".to_string()));
    }
    if let Some(user) = auth_user {
        tracing::debug!("User {} requesting profile for {}", user.id, user_id);
    }
    let path = format!("/user/{{userId}}/{}/profile", user_id);
    let ttls = cache_ttls(&state, parse_region(&server)?);
    // Profiles are reused only briefly and never served stale.
    let policy = CachePolicy::new(ttls.profile, 0.0, &query)?;
    proxy_game_api_cached(&state, &server, &path, policy).await
}

pub async fn get_system(
    State(state): State<Arc<AppState>>,
    Path(server): Path<String>,
    Query(query): Query<CacheQuery>,
) -> Result<Response, AppError> {
    let ttls = cache_ttls(&state, parse_region(&server)?);
    let policy = CachePolicy::new(ttls.static_endpoints, ttls.max_stale, &query)?;
    proxy_game_api_cached(&state, &server, "/system", policy).await
}

pub async fn get_information(
    State(state): State<Arc<AppState>>,
    Path(server): Path<String>,
    Query(query): Query<CacheQuery>,
) -> Result<Response, AppError> {
    let ttls = cache_ttls(&state, parse_region(&server)?);
    let policy = CachePolicy::new(ttls.static_endpoints, ttls.max_stale, &query)?;
    proxy_game_api_cached(&state, &server, "/information", policy).await
}

pub async fn post_reload_accounts(
    State(state): State<Arc<AppState>>,
    Path(server): Path<String>,
) -> Result<ApiResponse, AppError> {
    let client = get_client(&state, &server)?;
    client.reload_accounts().await?;
    if client.session_count() == 0 {
        client.start_empty_pool_recovery();
    }
    let health = client.health_snapshot();
    Ok(ApiResponse {
        status: StatusCode::OK,
        body: json!({
            "result": "ok",
            "server": client.region.as_str(),
            "active_sessions": health.active_sessions,
            "health": health,
        }),
    })
}

pub async fn post_mysekai_room(
    State(state): State<Arc<AppState>>,
    Path((server, target_user_id)): Path<(String, String)>,
    Query(query): Query<MySekaiRoomQuery>,
) -> Result<ApiResponse, AppError> {
    if !target_user_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError(
            "target_user_id must be numeric".to_string(),
        ));
    }

    let visit_type = query
        .mysekai_visit_type
        .unwrap_or_else(|| "id_search".to_string());
    if visit_type != "id_search" {
        return Err(AppError::BadRequest(
            "mysekaiVisitType must be id_search".to_string(),
        ));
    }

    let path = format!("/user/{{userId}}/mysekai/{}/room/entry", target_user_id);
    let mut params = HashMap::new();
    params.insert("mysekaiVisitType".to_string(), visit_type);
    post_game_api_with_role(&state, &server, &path, Some(&params), MYSEKAI_PROXY_ROLE).await
}

pub async fn get_mysekai_housing_competition_list(
    State(state): State<Arc<AppState>>,
    Path((server, housing_id)): Path<(String, String)>,
    Query(query): Query<MySekaiHousingCompetitionListQuery>,
) -> Result<Response, AppError> {
    if housing_id.is_empty() || !housing_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError(
            "housing_id must be numeric".to_string(),
        ));
    }

    let is_lottery = parse_optional_bool(query.is_lottery.as_deref(), "isLottery", false)?;
    let path = format!(
        "/user/{{userId}}/mysekai/housing-competition/{}/list",
        housing_id
    );
    let ttls = cache_ttls(&state, parse_region(&server)?);
    let policy = CachePolicy {
        // A lottery list is a draw: every call gets its own, so only the
        // full list is reused.
        ttl_secs: if is_lottery { 0.0 } else { ttls.housing_list },
        max_stale_secs: 0.0,
        read: parse_optional_bool(query.cache.as_deref(), "cache", true)?,
        param: Some(("isLottery", if is_lottery { "True" } else { "False" })),
        role: MYSEKAI_PROXY_ROLE,
        normalize: None,
    };
    if is_lottery {
        // Never merge draws either: each caller asked for its own.
        let client = get_client(&state, &server)?;
        let params = HashMap::from([("isLottery".to_string(), "True".to_string())]);
        let (data, status) = client
            .get_game_api_with_role(&path, Some(&params), MYSEKAI_PROXY_ROLE)
            .await?;
        return Ok(ApiResponse {
            status: StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            body: data,
        }
        .into_response());
    }
    proxy_game_api_cached(&state, &server, &path, policy).await
}

pub async fn post_mysekai_housing_competition_entry(
    State(state): State<Arc<AppState>>,
    Path((server, housing_id, owner_user_id)): Path<(String, String, String)>,
    Query(query): Query<MySekaiHousingCompetitionEntryQuery>,
) -> Result<ApiResponse, AppError> {
    if !housing_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError(
            "housing_id must be numeric".to_string(),
        ));
    }
    if !owner_user_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError(
            "owner_user_id must be numeric".to_string(),
        ));
    }

    let is_back_number = match query.is_back_number.as_deref() {
        None | Some("") => false,
        Some(v) => match v.to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            _ => {
                return Err(AppError::BadRequest(
                    "isBackNumber must be true or false".to_string(),
                ));
            }
        },
    };
    let body = json!({
        "isBackNumber": is_back_number,
        "mysekaiOwnerUserSubmittedAt": query.mysekai_owner_user_submitted_at,
    });

    let path = format!(
        "/user/{{userId}}/mysekai/housing-competition/{}/mysekai-owner/{}/entry",
        housing_id, owner_user_id
    );
    post_game_api_body_with_role(&state, &server, &path, &body, None, MYSEKAI_PROXY_ROLE).await
}

pub async fn get_event_ranking_top100(
    State(state): State<Arc<AppState>>,
    Path((server, event_id)): Path<(String, String)>,
    Query(query): Query<CacheQuery>,
) -> Result<Response, AppError> {
    if event_id.is_empty() || !event_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError("event_id must be numeric".to_string()));
    }
    let path = format!(
        "/user/{{userId}}/event/{}/ranking?rankingViewType=top100",
        event_id
    );
    let ttls = cache_ttls(&state, parse_region(&server)?);
    let mut policy = CachePolicy::new(ttls.ranking_top100, ttls.max_stale, &query)?;
    policy.normalize = Some(restore_nuverse_ranking);
    proxy_game_api_cached(&state, &server, &path, policy).await
}

pub async fn get_custom_music_score_published_search_id(
    State(state): State<Arc<AppState>>,
    Path((server, score_id)): Path<(String, String)>,
) -> Result<ApiResponse, AppError> {
    get_jp_client(&state, &server)?;
    let path = format!(
        "/user/{{userId}}/custom-music-score/published/search/{}",
        score_id_segment(&score_id)?
    );
    proxy_game_api(&state, &server, &path).await
}

pub async fn get_custom_music_score_full(
    State(state): State<Arc<AppState>>,
    Path((server, score_id)): Path<(String, String)>,
) -> Result<ApiResponse, AppError> {
    get_custom_music_score_resource(&state, &server, &score_id, "full").await
}

pub async fn get_custom_music_score_preview(
    State(state): State<Arc<AppState>>,
    Path((server, score_id)): Path<(String, String)>,
) -> Result<ApiResponse, AppError> {
    get_custom_music_score_resource(&state, &server, &score_id, "preview").await
}

async fn get_custom_music_score_resource(
    state: &AppState,
    server: &str,
    score_id: &str,
    kind: &str,
) -> Result<ApiResponse, AppError> {
    let client = get_jp_client(state, server)?;
    let detail_path = format!(
        "/user/{{userId}}/custom-music-score/published/search/{}",
        score_id_segment(score_id)?
    );
    let (detail, _) = client.get_game_api(&detail_path, None).await?;

    if detail
        .get("customMusicScoreOfficialCreatorPublishedResponseJson")
        .is_some()
    {
        return Err(AppError::BadRequest(
            "official creator custom music score does not expose userCustomMusicScorePath"
                .to_string(),
        ));
    }

    let score_path = detail
        .pointer(
            "/userCustomMusicScoreInfoJson/userCustomMusicScoreInfoJson/userCustomMusicScorePath",
        )
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::ParseError("missing userCustomMusicScorePath".to_string()))?;

    let blob = client
        .get_jp_custom_music_score_blob_text(kind, score_path)
        .await?;
    let body = crate::client::SekaiClient::decode_custom_music_score_blob_text(&blob)?;

    Ok(ApiResponse {
        status: StatusCode::OK,
        body,
    })
}

fn event_ranking_border_path(region: ServerRegion, event_id: &str) -> String {
    // JP/EN serve borders on the event route; Nuverse uses the user-scoped route.
    match region {
        ServerRegion::Jp | ServerRegion::En => format!("/event/{}/ranking-border", event_id),
        ServerRegion::Cn | ServerRegion::Tw | ServerRegion::Kr => {
            format!("/user/{{userId}}/event/{}/ranking-border", event_id)
        }
    }
}

pub async fn get_event_ranking_border(
    State(state): State<Arc<AppState>>,
    Path((server, event_id)): Path<(String, String)>,
    Query(query): Query<CacheQuery>,
) -> Result<Response, AppError> {
    if event_id.is_empty() || !event_id.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::ParseError("event_id must be numeric".to_string()));
    }
    let region = parse_region(&server)?;
    let path = event_ranking_border_path(region, &event_id);
    let ttls = cache_ttls(&state, region);
    let mut policy = CachePolicy::new(ttls.ranking_border, ttls.max_stale, &query)?;
    policy.normalize = Some(restore_nuverse_ranking);
    proxy_game_api_cached(&state, &server, &path, policy).await
}

#[cfg(test)]
mod tests {
    use super::{
        encode_path_segment, event_ranking_border_path, parse_optional_bool, score_id_segment,
    };
    use crate::config::ServerRegion;

    #[test]
    fn score_id_cannot_add_path_segments() {
        assert_eq!(score_id_segment(" abc-123_X.y~ ").unwrap(), "abc-123_X.y~");
        assert_eq!(
            score_id_segment("../../system").unwrap(),
            "..%2F..%2Fsystem"
        );
        assert_eq!(encode_path_segment("a/b?c#d e"), "a%2Fb%3Fc%23d%20e");
        assert!(score_id_segment("..").is_err());
        assert!(score_id_segment(".").is_err());
        assert!(score_id_segment("  ").is_err());
    }

    #[test]
    fn optional_bool_parsing() {
        assert!(parse_optional_bool(None, "x", true).unwrap());
        assert!(!parse_optional_bool(Some("FALSE"), "x", true).unwrap());
        assert!(parse_optional_bool(Some("True"), "x", false).unwrap());
        assert!(!parse_optional_bool(Some(""), "x", false).unwrap());
        assert!(parse_optional_bool(Some("yes"), "x", false).is_err());
    }

    #[test]
    fn jp_border_uses_event_route() {
        // Verified with JP E219: event route = 200; user-scoped route = 500.
        assert_eq!(
            event_ranking_border_path(ServerRegion::Jp, "219"),
            "/event/219/ranking-border"
        );
    }

    #[test]
    fn en_border_uses_event_route() {
        // Verified with EN E181: event route = 200; user-scoped route = 404.
        assert_eq!(
            event_ranking_border_path(ServerRegion::En, "181"),
            "/event/181/ranking-border"
        );
    }

    #[test]
    fn nuverse_regions_keep_user_scoped_border_routes() {
        for region in [ServerRegion::Cn, ServerRegion::Tw, ServerRegion::Kr] {
            assert_eq!(
                event_ranking_border_path(region, "181"),
                "/user/{userId}/event/181/ranking-border",
                "unexpected route change for {}",
                region.as_str()
            );
        }
    }
}
