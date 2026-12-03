//! Bot shield for HTML paths (SPEC section 12). A speed bump, not security: real blocking belongs in WAF rules.

use serde_json::Value;

pub const BYPASS_PREFIXES: [&str; 5] = ["/v1/", "/auth/", "/health", "/.well-known/", "/cdn-cgi/"];
pub const BYPASS_SUFFIXES: [&str; 1] = ["/agent-setup/prompt.md"];
const STATIC_EXTENSIONS: [&str; 20] = [
    ".ico", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".svgz", ".css", ".js", ".mjs", ".woff", ".woff2", ".ttf", ".eot",
    ".map", ".txt", ".xml", ".json", ".webmanifest",
];
const BLOCKED_CATEGORIES: [&str; 6] = ["AI Crawler", "AI Assistant", "AI Search", "Archiver", "SEO", "Academic Research"];
const SCRAPER_UA: [&str; 23] = [
    "gptbot", "chatgpt-user", "claudebot", "anthropic-ai", "ccbot", "google-extended", "bytespider", "amazonbot",
    "meta-externalagent", "petalbot", "semrush", "ahrefsbot", "curl/", "wget/", "python-requests", "scrapy", "httpx/",
    "go-http-client", "java/", "libwww-perl", "headlesschrome", "phantomjs", "selenium",
];

pub fn bypasses(path: &str, prefixes: &[&str], suffixes: &[&str]) -> bool {
    if prefixes.iter().any(|p| path.starts_with(p)) || suffixes.iter().any(|s| path.ends_with(s)) {
        return true;
    }
    path.rfind('.').is_some_and(|d| STATIC_EXTENSIONS.contains(&path[d..].to_lowercase().as_str()))
}

/// A block reason, or `None` to allow. `cf` is `request.cf` as JSON (Workers), if any.
pub fn evaluate(path: &str, method: &str, user_agent: Option<&str>, cf: Option<&Value>) -> Option<String> {
    evaluate_with(path, method, user_agent, cf, &BYPASS_PREFIXES, &BYPASS_SUFFIXES)
}

pub fn evaluate_with(
    path: &str,
    method: &str,
    user_agent: Option<&str>,
    cf: Option<&Value>,
    prefixes: &[&str],
    suffixes: &[&str],
) -> Option<String> {
    if method.eq_ignore_ascii_case("OPTIONS") || bypasses(path, prefixes, suffixes) {
        return None;
    }
    let ua = user_agent.unwrap_or("").trim();
    if ua.is_empty() {
        return Some("empty_user_agent".into());
    }
    if let Some(cf) = cf.filter(|c| !c.is_null()) {
        let bm = &cf["botManagement"];
        if bm["staticResource"].as_bool() == Some(true) || bm["corporateProxy"].as_bool() == Some(true) {
            return None;
        }
        if let Some(cat) = cf["verifiedBotCategory"].as_str().filter(|c| BLOCKED_CATEGORIES.contains(c)) {
            return Some(format!("verified_bot_category:{cat}"));
        }
        if bm["verifiedBot"].as_bool() == Some(true) {
            return Some("verified_bot".into());
        }
        if let Some(score) = bm["score"].as_i64() {
            if score == 1 {
                return Some("bot_score_definite".into());
            }
            if score <= 29 {
                return Some("bot_score_likely_automated".into());
            }
        }
    }
    let lower = ua.to_lowercase();
    SCRAPER_UA.iter().any(|n| lower.contains(n)).then(|| "scraper_user_agent".into())
}
