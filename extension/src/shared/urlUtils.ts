const MAX_URL_LENGTH = 2048;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "auth",
  "authorization",
  "apikey",
  "api_key",
  "key",
  "secret",
  "session",
  "sessionid",
  "sid",
  "code",
  "state",
  "nonce",
  "password",
  "passwd",
  "pwd",
  "email",
  "user",
  "sig",
  "signature",
]);

export function safeParseUrl(raw: string): URL | null {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_URL_LENGTH) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (!parsed.hostname) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function normalizeUrl(raw: string): string | null {
  const parsed = safeParseUrl(raw);
  if (!parsed) return null;
  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  const isDefaultPort =
    (protocol === "https:" && parsed.port === "443") ||
    (protocol === "http:" && parsed.port === "80");
  const portPart = parsed.port && !isDefaultPort ? `:${parsed.port}` : "";
  const pathname = parsed.pathname || "/";
  // Strip fragment (#...) unconditionally
  return `${protocol}//${hostname}${portPart}${pathname}${parsed.search}`.slice(0, MAX_URL_LENGTH);
}

export function stripSensitiveQueryValues(raw: string): string {
  const parsed = safeParseUrl(raw);
  if (!parsed || !parsed.search) return raw;
  const cleaned = new URLSearchParams();
  parsed.searchParams.forEach((value, key) => {
    const lowerKey = key.toLowerCase();
    if (SENSITIVE_QUERY_KEYS.has(lowerKey) || value.length > 64) {
      cleaned.append(key, "[REDACTED]");
    } else {
      cleaned.append(key, value);
    }
  });
  const searchStr = cleaned.toString();
  const base = `${parsed.protocol}//${parsed.hostname.toLowerCase()}${parsed.port ? `:${parsed.port}` : ""}${parsed.pathname || "/"}`;
  return searchStr ? `${base}?${searchStr}` : base;
}

export function isPunycodeHost(hostname: string): boolean {
  return hostname.toLowerCase().includes("xn--");
}

export function isPrivateOrLocalHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".lan") ||
    h.endsWith(".internal") ||
    h === "::1" ||
    h === "0.0.0.0"
  ) {
    return true;
  }
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

export function isIgnoredScheme(raw: string): boolean {
  return /^(edge|chrome|about|moz-extension|chrome-extension|extension|file|data|javascript|blob|view-source|devtools):/i.test(
    String(raw || "").trim()
  );
}

export function normalizeDomain(input: string): string {
  const cleaned = String(input || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "")
    .replace(/^\.+|\.+$/g, "");
  return /^[a-z0-9.-]+$/.test(cleaned) && cleaned.includes(".") ? cleaned : "";
}

export function isDomainAllowlisted(hostname: string, allowlist: string[]): boolean {
  const h = hostname.toLowerCase();
  for (const raw of allowlist) {
    const entry = normalizeDomain(raw);
    if (!entry) continue;
    if (h === entry || h.endsWith(`.${entry}`)) return true;
  }
  return false;
}

export function isSameOriginUrl(urlStr: string, originBase: string): boolean {
  try {
    return new URL(urlStr).origin.toLowerCase() === new URL(originBase).origin.toLowerCase();
  } catch {
    return false;
  }
}

export function defangUrl(raw: string): string {
  const safe = String(raw || "").slice(0, MAX_URL_LENGTH);
  return safe
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

export function safeDecodeParam(value: string | null): string {
  if (!value) return "";
  try {
    return decodeURIComponent(value).slice(0, MAX_URL_LENGTH);
  } catch {
    // Handle malformed / non-UTF8 percent-encoding safely
    return value.slice(0, MAX_URL_LENGTH);
  }
}
