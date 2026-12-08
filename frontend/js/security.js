/**
 * Security & Audit controller showing active guardrails, DB privileges, RBAC roles, and sanitized audit logs.
 */

import { escapeHtml, fetchSecurityStatus, formatMs, formatTimestamp } from "./api.js";

function renderSafeguards(container, authBadge, data) {
  const auth = data.auth || {};
  const safeguards = data.safeguards || {};
  const incident = data.incident || {};

  if (authBadge) {
    authBadge.textContent = `${auth.current_role || "analyst"} · ${auth.auth_mode || "readonly"}`;
    authBadge.className = `badge ${incident.lockdown_active ? "badge-danger" : "badge-neutral"}`;
  }

  const items = [
    {
      name: "SQLGlot AST Allowlist",
      detail: `${Number(safeguards.allowed_functions_count || 0)} allowlisted functions · ${Number(safeguards.blocked_functions_count || 0)} explicitly blocked`,
      ok: Boolean(safeguards.sqlglot_ast_allowlist),
      label: "Active",
    },
    {
      name: "Read-Only Transaction Guard",
      detail: "PostgreSQL SET TRANSACTION READ ONLY / SQLite PRAGMA query_only",
      ok: Boolean(safeguards.readonly_session_enforcement),
      label: "Enforced",
    },
    {
      name: "PII Detection & Masking",
      detail: `Default: ${safeguards.pii_default_mode || "mask"} (${(safeguards.pii_categories || []).join(", ")})`,
      ok: true,
      label: "Active",
    },
    {
      name: "System Catalog Isolation",
      detail: `Blocked schemas: ${(safeguards.blocked_schemas || []).join(", ")}`,
      ok: true,
      label: "Blocked",
    },
    {
      name: "Emergency Lockdown Circuit Breaker",
      detail: incident.lockdown_active
        ? incident.lockdown_reason || "Lockdown enabled"
        : `Operational (Prompt v${incident.active_prompt_version || "2.0.0"})`,
      ok: !incident.lockdown_active,
      label: incident.lockdown_active ? "LOCKED" : "Operational",
    },
  ];

  container.innerHTML = `<div class="safeguard-list">${items
    .map(
      (item) => `
      <div class="safeguard-item">
        <div>
          <strong>${escapeHtml(item.name)}</strong>
          <div class="meta-caption">${escapeHtml(item.detail)}</div>
        </div>
        <span class="badge ${item.ok ? "badge-success" : "badge-danger"}">${escapeHtml(item.label)}</span>
      </div>
    `
    )
    .join("")}</div>`;
}

function renderPrivileges(container, priv) {
  if (!priv) {
    container.innerHTML = `<div class="empty-state">No privilege report available.</div>`;
    return;
  }
  if (priv.error) {
    container.innerHTML = `<div class="alert alert-danger">${escapeHtml(priv.error)}</div>`;
    return;
  }

  const writableCount = (priv.writable_tables || []).length;
  const ownedCount = (priv.owned_tables || []).length;
  const roStatus =
    priv.dialect === "sqlite"
      ? priv.query_only
        ? "PRAGMA query_only = ON"
        : "Not enforced"
      : `default_transaction_read_only = ${priv.default_transaction_read_only || "off"}`;

  container.innerHTML = `
    <div class="kv-list">
      <div class="kv-row">
        <span class="kv-key">Selected Database</span>
        <span class="kv-val">${escapeHtml(priv.label || priv.database || "--")}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Least Privilege Verified</span>
        <span class="badge ${priv.least_privilege ? "badge-success" : "badge-danger"}">${priv.least_privilege ? "YES" : "NO"}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Session Read-Only Mode</span>
        <span class="kv-val mono">${escapeHtml(roStatus)}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Writable Tables</span>
        <span class="kv-val">${writableCount}</span>
      </div>
      <div class="kv-row">
        <span class="kv-key">Owned Tables</span>
        <span class="kv-val">${ownedCount}</span>
      </div>
    </div>
  `;
}

function renderRoles(container, roles) {
  const entries = Object.entries(roles || {});
  if (!entries.length) {
    container.innerHTML = `<div class="empty-state">No roles configured.</div>`;
    return;
  }
  container.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Role</th>
          <th>Default PII Mode</th>
          <th>Max Rows</th>
          <th>Timeout</th>
          <th>Permissions</th>
        </tr>
      </thead>
      <tbody>
        ${entries
          .map(
            ([role, pol]) => `
            <tr>
              <td><strong>${escapeHtml(role)}</strong></td>
              <td><span class="badge ${pol.default_pii_mode === "deny" ? "badge-danger" : "badge-neutral"}">${escapeHtml(pol.default_pii_mode)}</span></td>
              <td>${Number(pol.max_rows)}</td>
              <td>${Number(pol.timeout_seconds)} s</td>
              <td class="mono">${escapeHtml((pol.permissions || []).join(", "))}</td>
            </tr>
          `
          )
          .join("")}
      </tbody>
    </table>
  `;
}

function renderAuditEvents(container, events) {
  if (!events || !events.length) {
    container.innerHTML = `<div class="empty-state">No audit events recorded yet.</div>`;
    return;
  }
  container.innerHTML = `
    <table class="data-table">
      <thead>
        <tr>
          <th>Timestamp</th>
          <th>Event</th>
          <th>Decision</th>
          <th>Actor / Role</th>
          <th>Dialect</th>
          <th>SQL Preview</th>
          <th>PII Masked</th>
          <th>Duration</th>
          <th>Reason</th>
        </tr>
      </thead>
      <tbody>
        ${events
          .map((ev) => {
            const decBadge =
              ev.decision === "allowed"
                ? "badge-success"
                : "badge-danger";
            return `
              <tr>
                <td class="meta-caption">${escapeHtml(formatTimestamp(ev.timestamp_utc))}</td>
                <td class="mono">${escapeHtml(ev.event_type)}</td>
                <td><span class="badge ${decBadge}">${escapeHtml(ev.decision)}</span></td>
                <td>${escapeHtml(`${ev.actor || "-"} (${ev.role || "-"})`)}</td>
                <td><span class="badge badge-neutral">${escapeHtml(ev.dialect || "-")}</span></td>
                <td class="sql-preview-cell" title="${escapeHtml(ev.sql_preview || "")}">${escapeHtml(ev.sql_preview || "--")}</td>
                <td>${(ev.masked_columns || []).length ? `<span class="badge badge-neutral">${escapeHtml(ev.masked_columns.join(", "))}</span>` : "--"}</td>
                <td>${formatMs(ev.elapsed_ms)}</td>
                <td>${escapeHtml(ev.reason || "--")}</td>
              </tr>
            `;
          })
          .join("")}
      </tbody>
    </table>
  `;
}

export function initSecurity() {
  const errorBox = document.getElementById("security-error");
  const authBadge = document.getElementById("security-auth-badge");
  const safeguardsEl = document.getElementById("security-safeguards");
  const dbSelect = document.getElementById("security-db-select");
  const dbPrivEl = document.getElementById("security-db-privileges");
  const rolesEl = document.getElementById("security-roles-container");
  const auditEl = document.getElementById("security-audit-container");
  const refreshBtn = document.getElementById("security-refresh-btn");

  async function refresh() {
    errorBox.hidden = true;
    try {
      const data = await fetchSecurityStatus(dbSelect.value || undefined);
      renderSafeguards(safeguardsEl, authBadge, data);
      renderPrivileges(dbPrivEl, data.database_privileges);
      renderRoles(rolesEl, data.roles);
      renderAuditEvents(auditEl, data.recent_audit_events);
    } catch (err) {
      errorBox.textContent = err.message || "Failed to load security status.";
      errorBox.hidden = false;
    }
  }

  dbSelect.addEventListener("change", refresh);
  refreshBtn.addEventListener("click", refresh);

  return { refresh };
}
