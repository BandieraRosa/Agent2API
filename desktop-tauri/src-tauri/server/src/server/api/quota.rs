//! `GET /v1/quota` —— 各 provider 的剩余额度概览（供 DSH 额度圆环插件读取）。
//!
//! ── 为什么需要这个端点 ───────────────────────────────────────
//! 面板侧的 `/api/accounts/usage` 要面板会话（登录 + 人机验证）才能读，
//! 浏览器插件拿不到。而额度数据本身已经在内存里：`usage_records` 的
//! 缓存快照保存着每个账号最近一次成功查询的 `remaining`。这个端点只是
//! 把它按 provider 聚合后暴露出来，**不触发任何上游请求**。
//!
//! ── 为什么挂在 `open` router 上 ────────────────────────────
//! 与 `/v1/models` 同组：免鉴权（本机自用），但**带 Key 时按 KeyScope
//! 过滤** —— 一把 `allowedProviders: ["qoder"]` 的 Key 只能看到 qoder 的额度，
//! 与模型列表口径完全一致。
//!
//! ── CORS ────────────────────────────────────────────────────
//! 无条件带 CORS 头（对照 `/health` 的做法）：DSH Web 跑在 :3080，网关在
//! :3065，是跨源请求。这个端点只回额度数字，不含凭据、不转发上游、不消耗
//! 额度，放开 CORS 不扩大攻击面；而 `/v1/*` 的转发面仍由「网关跨域访问」
//! 开关（默认关）控制，两者互不影响。

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

use crate::server::ServerState;

pub async fn quota(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    // 与 /v1/models 同口径：带了 Key 就校验并按 KeyScope 过滤，没带则不限制。
    let scope = if headers.contains_key("x-api-key")
        || headers.contains_key(axum::http::header::AUTHORIZATION)
    {
        match crate::server::api::model_access::authenticate(&headers, "") {
            Ok(access) => access.scope,
            Err(error) => return error.payload_response(),
        }
    } else {
        None
    };

    let body = build_quota(&state, scope.as_ref());
    // 无条件带 CORS：DSH Web(:3080) 与网关(:3065) 跨源，且本端点只读不转发。
    let mut response = axum::Json(body).into_response();
    crate::server::http::attach_cors(response.headers_mut());
    response
}

fn build_quota(
    state: &ServerState,
    scope: Option<&crate::server::core::key_scope::KeyScope>,
) -> Value {
    let records = crate::server::core::usage_records::cached_snapshot();
    let routing = state.store().routing_snapshot();

    // provider(小写) -> 聚合累加器
    #[derive(Default)]
    struct Agg {
        remaining: f64,
        total: f64,
        updated_at: i64,
        accounts: usize,
        with_reading: usize,
    }
    let mut agg: std::collections::HashMap<String, Agg> = std::collections::HashMap::new();

    for account in routing.public_accounts.iter() {
        let account = account.as_ref();
        let Some(id) = account.get("id").and_then(Value::as_str) else { continue };
        let provider = crate::server::core::routing::provider_of(account)
            .trim()
            .to_ascii_lowercase();
        if provider.is_empty() {
            continue;
        }
        // KeyScope 过滤：与模型列表同一判据
        if let Some(scope) = scope {
            if !scope.allows_provider(&provider) {
                continue;
            }
        }

        let entry = agg.entry(provider).or_default();
        entry.accounts += 1;

        let Some(record) = records.get(id) else { continue };
        // 只认成功读数；失败行保留上次成功值但 last_success_at 不变
        if record.last_success_at == 0 {
            continue;
        }
        // remaining 由 Agent2API 的 usage_records 投影好，直接可用
        let Some(remaining) = record.remaining else { continue };
        entry.remaining += remaining;
        entry.total += usage_total(record.usage.as_ref()).unwrap_or(0.0);
        entry.updated_at = entry.updated_at.max(record.last_success_at);
        entry.with_reading += 1;
    }

    let mut providers = serde_json::Map::new();
    for (provider, a) in agg {
        // ratio 只在「有总量且总量 > 0」时给；否则为 null，前端显示灰环
        let ratio = if a.total > 0.0 {
            Some((a.remaining / a.total).clamp(0.0, 1.0))
        } else {
            None
        };
        providers.insert(
            provider,
            json!({
                "remaining": a.remaining,
                "total": a.total,
                "ratio": ratio,
                "updatedAt": a.updated_at,
                "accounts": a.accounts,
                "accountsWithReading": a.with_reading,
                "stale": a.with_reading < a.accounts,
            }),
        );
    }

    json!({ "providers": Value::Object(providers) })
}

/// 从一次成功读数里取「发放总量」。
///
/// ── 为什么优先 `quotaSources[]` ─────────────────────────────
/// 实测四家上游的原始结构互不相同：
///
/// | provider | wallets[] | credits[] | quotaSources[] |
/// |----------|-----------|-----------|----------------|
/// | trae | 5 项，含 total | 23 项 | 1 项，有 total |
/// | qoder | 4 项，只有 balance/type | 2 项 | 2 项，有 total |
/// | workbuddy | **无此字段** | 10 项 | 1 项，**total 为 null** |
/// | workbuddy-intl | **无此字段** | 4 项 | 1 项，**total 为 null** |
///
/// `quotaSources[]` 是网关归一化后的统一结构（每项都有
/// `{remaining, total, used, unit, unlimited}`），是最可靠的口径；
/// 但 workbuddy 两家的 `total` 是 null（上游只给剩余），此时回落到
/// `credits[]` 里各项 `total` 之和。
///
/// 两者都拿不到时返回 None —— 前端据此显示灰环而不是画一个错误的圆。
fn usage_total(usage: Option<&Value>) -> Option<f64> {
    let usage = usage?;

    // ① quotaSources 里非 null 的 total 之和（trae / qoder 走这条）
    if let Some(sources) = usage.get("quotaSources").and_then(Value::as_array) {
        let mut total = 0.0;
        let mut matched = false;
        for source in sources {
            // unlimited 的来源不计入（没有上限就没有比例可言）
            if source.get("unlimited").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(value) = source.get("total").and_then(Value::as_f64) else { continue };
            if value.is_finite() && value > 0.0 {
                total += value;
                matched = true;
            }
        }
        if matched {
            return Some(total);
        }
    }

    // ② subscription.totalQuota（workbuddy 两家走这条）
    //
    // 这两家的 quotaSources[].total 恒为 null，credits[] 求和又与实际剩余
    // 口径不符（实测 workbuddy-intl：credits 合计 410，而 totalLeft/remainQuota
    // 都是 429 —— 上游把「已过期但仍有余额的包」也算进剩余了）。
    // subscription.totalQuota 是上游自己给的「本期总额」，与 remaining 同源，
    // 用它算比例才不会出现 remaining > total。
    if let Some(value) = usage
        .get("subscription")
        .and_then(|s| s.get("totalQuota"))
        .and_then(|v| v.as_str())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        return Some(value);
    }
    if let Some(value) = usage
        .get("subscription")
        .and_then(|s| s.get("totalQuota"))
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite() && *v > 0.0)
    {
        return Some(value);
    }

    // ③ 最后回落：credits[] 各项 total 之和
    let credits = usage.get("credits").and_then(Value::as_array)?;
    let mut total = 0.0;
    let mut matched = false;
    for credit in credits {
        let Some(value) = credit.get("total").and_then(Value::as_f64) else { continue };
        if value.is_finite() && value > 0.0 {
            total += value;
            matched = true;
        }
    }
    matched.then_some(total)
}
