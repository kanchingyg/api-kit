// Bot shield for HTML paths (SPEC section 12). A speed bump, not security: real blocking belongs in WAF rules.
export const BYPASS_PREFIXES = ["/v1/", "/auth/", "/health", "/.well-known/", "/cdn-cgi/"];
export const BYPASS_SUFFIXES = ["/agent-setup/prompt.md"];
export const STATIC_EXTENSIONS = new Set(
  ".ico .jpg .jpeg .png .gif .webp .svg .svgz .css .js .mjs .woff .woff2 .ttf .eot .map .txt .xml .json .webmanifest".split(" "),
);
export const BLOCKED_CATEGORIES = new Set(["AI Crawler", "AI Assistant", "AI Search", "Archiver", "SEO", "Academic Research"]);
export const SCRAPER_UA = new RegExp(
  "(gptbot|chatgpt-user|claudebot|anthropic-ai|ccbot|google-extended|bytespider|amazonbot|" +
    "meta-externalagent|petalbot|semrush|ahrefsbot|curl/|wget/|python-requests|scrapy|httpx/|" +
    "go-http-client|java/|libwww-perl|headlesschrome|phantomjs|selenium)",
  "i",
);

export interface BotInput {
  path: string;
  method: string;
  userAgent?: string | null;
  /** `request.cf` on Workers. */
  cf?: any;
  bypassPrefixes?: readonly string[];
  bypassSuffixes?: readonly string[];
}

export function bypasses(path: string, prefixes: readonly string[] = BYPASS_PREFIXES, suffixes: readonly string[] = BYPASS_SUFFIXES): boolean {
  if (prefixes.some((p) => path.startsWith(p)) || suffixes.some((s) => path.endsWith(s))) return true;
  const dot = path.lastIndexOf(".");
  return dot !== -1 && STATIC_EXTENSIONS.has(path.slice(dot).toLowerCase());
}

/** A block reason, or null to allow. */
export function evaluate(i: BotInput): string | null {
  if (i.method.toUpperCase() === "OPTIONS" || bypasses(i.path, i.bypassPrefixes, i.bypassSuffixes)) return null;
  const ua = (i.userAgent ?? "").trim();
  if (!ua) return "empty_user_agent";
  const bm = i.cf?.botManagement;
  if (i.cf != null) {
    if (bm?.staticResource || bm?.corporateProxy) return null;
    const category = i.cf.verifiedBotCategory;
    if (category && BLOCKED_CATEGORIES.has(String(category))) return `verified_bot_category:${category}`;
    if (bm?.verifiedBot) return "verified_bot";
    if (bm?.score != null) {
      const score = Number(bm.score);
      if (score === 1) return "bot_score_definite";
      if (score <= 29) return "bot_score_likely_automated";
    }
  }
  return SCRAPER_UA.test(ua) ? "scraper_user_agent" : null;
}
