/**
 * Overview dashboard controller rendering real backend metrics and telemetry.
 */

import { escapeHtml, fetchMetrics, formatMs } from "./api.js";

function renderDialectBreakdown(container, byDialect) {
  const entries = Object.entries(byDialect || {});
  if (!entries.length) {
    container.innerHTML = `<div class="empty-state">No audited query executions recorded yet.</div>`;
    return;
  }

  const rowsHtml = entries
    .map(
      ([dialect, counts]) => `
      <tr>
        <td><span class="badge badge-neutral">${escapeHtml(dialect)}</span></td>
        <td><span class="badge badge-success">${Number(counts.success || 0)}</span></td>
        <td><span class="badge ${Number(counts.blocked || 0) > 0 ? "badge-danger" : "badge-neutral"}">${Number(counts.blocked || 0)}</span></td>
        <td><span class="badge ${Number(counts.failed || 0) > 0 ? "badge-danger" : "badge-neutral"}">${Number(counts.failed || 0)}</span></td>
      </tr>
    `
    )
    .join("");

  container.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Dialect</th>
          <th>Success</th>
          <th>Blocked</th>
          <th>Failed</th>
        </tr>
      </thead>
      <tbody>${rowsHtml}</tbody>
    </table>
  `;
}

function renderSessionTelemetry(container, session, incident, lockdownBadge) {
  const lockdownActive = Boolean(incident && incident.lockdown_active);
  if (lockdownBadge) {
    lockdownBadge.className = `badge ${lockdownActive ? "badge-danger" : "badge-success"}`;
    lockdownBadge.textContent = lockdownActive ? "Lockdown Active" : "Operational";
  }

  const latency = (session && session.latency_ms) || {};
  const cost = (session && session.cost_controls) || {};
  const reqTotal = (session && session.counts && session.counts.requests_total) || 0;

  container.innerHTML = `
    <div class="kv-list">
      <div class="kv-row">
        <span class="kv-key">Active Prompt Version</span>
        <span class="kv-val mono">${escapeHtml((incident && incident.active_prompt_version) || "2.0.0")}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Session API Requests</span>
        <span class="kv-val">${Number(reqTotal)}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Session Latency (p50 / p95)</span>
        <span class="kv-val">${formatMs(latency.p50 || 0)} / ${formatMs(latency.p95 || 0)}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Token Budget Used</span>
        <span class="kv-val">${Number(cost.total_tokens || 0).toLocaleString()} / ${Number(cost.max_tokens_budget || 0).toLocaleString()}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Rate Limit Cap</span>
        <span class="kv-val">${Number(cost.max_requests_per_minute || 0)} req/min</span>
      </div>
    </div>
  `;
}

function renderPiiSummary(container, piiHits) {
  const entries = Object.entries(piiHits || {}).sort((a, b) => b[1] - a[1]);
  if (!entries.length) {
    container.innerHTML = `<div class="empty-state">No masked PII column hits logged in the audit trail yet.</div>`;
    return;
  }

  const pills = entries
    .map(
      ([col, count]) =>
        `<span class="badge badge-neutral">${escapeHtml(col)}: ${Number(count)} masked</span>`
    )
    .join(" ");
  container.innerHTML = `<div class="toolbar">${pills}</div>`;
}

export function initDashboard({ onOpenPlayground }) {
  const errorBox = document.getElementById("overview-error");
  const totalEl = document.getElementById("metric-total-queries");
  const successEl = document.getElementById("metric-successful-queries");
  const successRateEl = document.getElementById("metric-success-rate");
  const failedEl = document.getElementById("metric-failed-queries");
  const blockedEl = document.getElementById("metric-blocked-queries");
  const avgTimeEl = document.getElementById("metric-avg-time");
  const p95FootEl = document.getElementById("metric-session-p95");
  const dialectContainer = document.getElementById("overview-dialect-breakdown");
  const sessionContainer = document.getElementById("overview-session-telemetry");
  const lockdownBadge = document.getElementById("overview-lockdown-badge");
  const piiContainer = document.getElementById("overview-pii-summary");
  const openPgBtn = document.getElementById("overview-open-playground-btn");

  if (openPgBtn && onOpenPlayground) {
    openPgBtn.addEventListener("click", onOpenPlayground);
  }

  async function refresh() {
    errorBox.hidden = true;
    try {
      const data = await fetchMetrics();
      const total = Number(data.total_queries || 0);
      const success = Number(data.successful_queries || 0);
      const failed = Number(data.failed_queries || 0);
      const blocked = Number(data.blocked_unsafe_queries || 0);
      const avgMs = Number(data.average_execution_time_ms || 0);

      totalEl.textContent = total.toLocaleString();
      successEl.textContent = success.toLocaleString();
      failedEl.textContent = failed.toLocaleString();
      blockedEl.textContent = blocked.toLocaleString();
      avgTimeEl.textContent = formatMs(avgMs);

      const pct = total > 0 ? ((success / total) * 100).toFixed(1) : "0.0";
      successRateEl.textContent = `${pct}% of audited queries`;

      const sessionLat = (data.session && data.session.latency_ms) || {};
      p95FootEl.textContent = sessionLat.samples
        ? `Session p95: ${formatMs(sessionLat.p95)}`
        : "Across audited query events";

      renderDialectBreakdown(dialectContainer, data.by_dialect);
      renderSessionTelemetry(sessionContainer, data.session, data.incident, lockdownBadge);
      renderPiiSummary(piiContainer, data.pii_masked_column_hits);
    } catch (err) {
      errorBox.textContent = err.message || "Failed to load backend metrics.";
      errorBox.hidden = false;
    }
  }

  return { refresh };
}
