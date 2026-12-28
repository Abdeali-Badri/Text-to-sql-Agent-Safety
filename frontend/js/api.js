/**
 * Centralized FastAPI client and shared formatting helpers for M4 Text-to-SQL.
 */

const STORAGE_BASE_URL_KEY = "m4_api_base_url";
const STORAGE_TIMEOUT_SEC_KEY = "m4_api_timeout_sec";
const SESSION_API_KEY = "m4_api_key";

export const DEFAULT_TIMEOUT_SEC = 60;
export const MIN_TIMEOUT_SEC = 5;
export const MAX_TIMEOUT_SEC = 600;
export const OLLAMA_MIN_TIMEOUT_SEC = 270;

export function normalizeTimeoutSec(rawValue, fallback = DEFAULT_TIMEOUT_SEC) {
  if (rawValue === null || rawValue === undefined || String(rawValue).trim() === "") {
    return fallback;
  }
  const parsed = Number(rawValue);
  if (!Number.isFinite(parsed) || parsed < MIN_TIMEOUT_SEC) {
    return fallback;
  }
  return Math.min(Math.round(parsed), MAX_TIMEOUT_SEC);
}

export function getDefaultBaseUrl() {
  if (typeof window !== "undefined" && window.location) {
    const { protocol, hostname, port, origin } = window.location;
    if (protocol === "http:" || protocol === "https:") {
      // When served directly by FastAPI (commonly :8000) or same host reverse proxy, use origin.
      if (!port || port === "8000") {
        return origin;
      }
      // If hosted via a separate local static server (e.g. :3000/:5500), default backend to :8000 on same host.
      return `${protocol}//${hostname}:8000`;
    }
  }
  return "http://127.0.0.1:8000";
}

export function getConfig() {
  const savedUrl = localStorage.getItem(STORAGE_BASE_URL_KEY);
  const rawTimeout = localStorage.getItem(STORAGE_TIMEOUT_SEC_KEY);
  const apiKey = sessionStorage.getItem(SESSION_API_KEY) || "";
  return {
    baseUrl: (savedUrl || getDefaultBaseUrl()).replace(/\/+$/, ""),
    timeoutSec: normalizeTimeoutSec(rawTimeout, DEFAULT_TIMEOUT_SEC),
    apiKey,
  };
}

export function getQueryTimeoutMs(provider, cfg = getConfig()) {
  const configuredSec = normalizeTimeoutSec(cfg && cfg.timeoutSec, DEFAULT_TIMEOUT_SEC);
  const normalizedProvider = String(provider || "").trim().toLowerCase();
  const effectiveSec =
    normalizedProvider === "ollama"
      ? Math.min(MAX_TIMEOUT_SEC, Math.max(configuredSec, OLLAMA_MIN_TIMEOUT_SEC))
      : configuredSec;
  return effectiveSec * 1000;
}

export function setConfig({ baseUrl, timeoutSec, apiKey }) {
  if (baseUrl && baseUrl.trim()) {
    localStorage.setItem(STORAGE_BASE_URL_KEY, baseUrl.trim().replace(/\/+$/, ""));
  }
  if (timeoutSec !== undefined) {
    const parsed = Number(timeoutSec);
    if (
      Number.isFinite(parsed) &&
      parsed >= MIN_TIMEOUT_SEC &&
      parsed <= MAX_TIMEOUT_SEC
    ) {
      localStorage.setItem(STORAGE_TIMEOUT_SEC_KEY, String(Math.round(parsed)));
    }
  }
  if (apiKey !== undefined) {
    const trimmed = String(apiKey).trim();
    if (trimmed) {
      sessionStorage.setItem(SESSION_API_KEY, trimmed);
    } else {
      sessionStorage.removeItem(SESSION_API_KEY);
    }
  }
}

export function resetConfig() {
  localStorage.removeItem(STORAGE_BASE_URL_KEY);
  localStorage.removeItem(STORAGE_TIMEOUT_SEC_KEY);
  sessionStorage.removeItem(SESSION_API_KEY);
  return getConfig();
}

export class ApiError extends Error {
  constructor(message, { status = 0, payload = null, isTimeout = false } = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
    this.isTimeout = isTimeout;
  }
}

async function requestJson(path, { method = "GET", body = null, timeoutMs = null } = {}) {
  const cfg = getConfig();
  const effectiveTimeoutMs = timeoutMs || cfg.timeoutSec * 1000;
  const controller = new AbortController();
  const timerApi = typeof window !== "undefined" ? window : globalThis;
  const timerId = timerApi.setTimeout(() => controller.abort(), effectiveTimeoutMs);

  const headers = { Accept: "application/json" };
  if (body !== null) {
    headers["Content-Type"] = "application/json";
  }
  if (cfg.apiKey) {
    headers["X-API-Key"] = cfg.apiKey;
  }

  try {
    const response = await fetch(`${cfg.baseUrl}${path}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });

    const contentType = response.headers.get("content-type") || "";
    let payload = null;
    if (contentType.includes("application/json")) {
      payload = await response.json();
    } else {
      const text = await response.text();
      payload = text ? { detail: text } : null;
    }

    if (!response.ok) {
      const detail =
        (payload && (payload.detail || payload.message)) ||
        `Request failed with HTTP ${response.status}`;
      throw new ApiError(detail, { status: response.status, payload });
    }
    return payload;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err && err.name === "AbortError") {
      throw new ApiError(
        `Request timed out after ${Math.round(effectiveTimeoutMs / 1000)}s.`,
        { status: 504, isTimeout: true }
      );
    }
    throw new ApiError(
      `Network error: ${err?.name || "Unknown"} - ${err?.message || String(err)} | URL: ${cfg.baseUrl}${path}`,
      { status: 0 }
    );
  } finally {
    timerApi.clearTimeout(timerId);
  }
}

export function fetchHealth() {
  return requestJson("/api/health", { timeoutMs: 8000 });
}

export function fetchDatabases() {
  return requestJson("/api/databases", { timeoutMs: 10000 });
}

export function testDatabaseConnection(connectionPayload) {
  return requestJson("/api/databases/test", {
    method: "POST",
    body: connectionPayload,
    timeoutMs: 15000,
  });
}

export function connectDatabase(connectionPayload) {
  return requestJson("/api/databases/connect", {
    method: "POST",
    body: connectionPayload,
    timeoutMs: 30000,
  });
}

export function fetchDatabaseSchemaById(connId) {
  return requestJson(`/api/databases/${encodeURIComponent(connId)}/schema`, {
    timeoutMs: 15000,
  });
}

export function selectDatabase(connId) {
  return requestJson(`/api/databases/${encodeURIComponent(connId)}/select`, {
    method: "POST",
    timeoutMs: 10000,
  });
}

export function deleteDatabase(connId) {
  return requestJson(`/api/databases/${encodeURIComponent(connId)}`, {
    method: "DELETE",
    timeoutMs: 10000,
  });
}

export function fetchMetrics() {
  return requestJson("/api/metrics", { timeoutMs: 10000 });
}

export function fetchSchema(databaseId) {
  const qs = databaseId ? `?database=${encodeURIComponent(databaseId)}` : "";
  return requestJson(`/api/schema${qs}`, { timeoutMs: 15000 });
}

export function fetchHistory(limit = 100) {
  return requestJson(`/api/history?limit=${encodeURIComponent(String(limit))}`, {
    timeoutMs: 10000,
  });
}

export function fetchSecurityStatus(databaseId) {
  const qs = databaseId ? `?database=${encodeURIComponent(databaseId)}` : "";
  return requestJson(`/api/security/status${qs}`, { timeoutMs: 15000 });
}

export function runNlQuery({
  question,
  database,
  provider,
  piiMode,
  evidence,
  maxRows,
}) {
  const body = {
    question,
    database: database || undefined,
    provider: provider || undefined,
    pii_mode: piiMode || undefined,
    evidence: evidence && evidence.trim() ? evidence.trim() : undefined,
    max_rows: maxRows ? Number(maxRows) : undefined,
  };
  return requestJson("/api/query", {
    method: "POST",
    body,
    timeoutMs: getQueryTimeoutMs(provider),
  });
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function formatMs(ms) {
  if (typeof ms !== "number" || Number.isNaN(ms)) return "--";
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  return `${ms.toFixed(1)} ms`;
}

export function formatTimestamp(isoString) {
  if (!isoString) return "--";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return String(isoString);
  return d.toLocaleString();
}

export function populateDatabaseSelect(selectEl, databases, selectedId) {
  if (!selectEl) return;
  selectEl.innerHTML = "";

  const groups = new Map();
  for (const db of databases || []) {
    const grp = db.group || "Other";
    if (!groups.has(grp)) groups.set(grp, []);
    groups.get(grp).push(db);
  }

  for (const [groupName, items] of groups.entries()) {
    const optgroup = document.createElement("optgroup");
    optgroup.label = groupName;
    for (const item of items) {
      const opt = document.createElement("option");
      opt.value = item.id;
      opt.textContent = item.label || item.id;
      if (selectedId && item.id === selectedId) {
        opt.selected = true;
      }
      optgroup.appendChild(opt);
    }
    selectEl.appendChild(optgroup);
  }
}
