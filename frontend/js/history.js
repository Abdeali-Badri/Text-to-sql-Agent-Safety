/**
 * Query History controller with search, status filtering, and Playground replay.
 */

import { escapeHtml, fetchHistory, formatMs, formatTimestamp } from "./api.js";

const CHECK_ICON_SVG = `<svg class="badge-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`;

function statusBadge(status) {
  if (status === "success") return `<span class="badge badge-success">${CHECK_ICON_SVG}SUCCESS</span>`;
  if (status === "blocked") return `<span class="badge badge-danger">BLOCKED</span>`;
  return `<span class="badge badge-danger">FAILED</span>`;
}

export function initHistory({ onReplayInPlayground }) {
  const searchInput = document.getElementById("history-search");
  const filterSelect = document.getElementById("history-status-filter");
  const refreshBtn = document.getElementById("history-refresh-btn");
  const errorBox = document.getElementById("history-error");
  const container = document.getElementById("history-container");

  let cachedItems = [];

  function render() {
    const q = (searchInput.value || "").trim().toLowerCase();
    const statusFilter = filterSelect.value || "all";

    const filtered = cachedItems.filter((item) => {
      if (statusFilter !== "all" && item.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      const haystack = [
        item.question,
        item.sql,
        item.database,
        item.dialect,
        item.error,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });

    if (!filtered.length) {
      container.innerHTML = `<div class="empty-state">No matching query history records found.</div>`;
      return;
    }

    const rowsHtml = filtered
      .map((item, idx) => {
        const masked =
          Array.isArray(item.pii_masked_columns) && item.pii_masked_columns.length
            ? `<span class="badge badge-neutral">${escapeHtml(item.pii_masked_columns.join(", "))}</span>`
            : `<span class="meta-caption">None</span>`;
        const canReplay = item.question && !item.question.startsWith("(");
        return `
          <tr>
            <td class="meta-caption">${escapeHtml(formatTimestamp(item.timestamp_utc))}</td>
            <td>${statusBadge(item.status)}</td>
            <td>
              <div>${escapeHtml(item.question || "--")}</div>
              ${item.error ? `<div class="meta-caption err-inline">${escapeHtml(item.error)}</div>` : ""}
            </td>
            <td>
              <span class="badge badge-neutral">${escapeHtml(item.database || item.dialect || "--")}</span>
            </td>
            <td class="sql-preview-cell" title="${escapeHtml(item.sql || "")}">${escapeHtml(item.sql || "--")}</td>
            <td>${item.row_count !== null && item.row_count !== undefined ? Number(item.row_count) : "--"}</td>
            <td>${formatMs(item.elapsed_ms)}</td>
            <td>${Number(item.recovery_attempts || 0)}</td>
            <td>${masked}</td>
            <td>
              ${
                canReplay
                  ? `<button type="button" class="btn btn-secondary btn-sm replay-btn" data-index="${idx}">Load</button>`
                  : `<span class="meta-caption">Audit</span>`
              }
            </td>
          </tr>
        `;
      })
      .join("");

    container.innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Status</th>
            <th>Question / Detail</th>
            <th>Database</th>
            <th>SQL Preview</th>
            <th>Rows</th>
            <th>Duration</th>
            <th>Retries</th>
            <th>PII Masked</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    `;

    container.querySelectorAll(".replay-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const item = filtered[Number(btn.dataset.index)];
        if (item && onReplayInPlayground) {
          onReplayInPlayground({
            question: item.question,
            database: item.database,
          });
        }
      });
    });
  }

  async function refresh() {
    errorBox.hidden = true;
    try {
      const data = await fetchHistory(100);
      cachedItems = Array.isArray(data.history) ? data.history : [];
      render();
    } catch (err) {
      errorBox.textContent = err.message || "Failed to load query history.";
      errorBox.hidden = false;
    }
  }

  searchInput.addEventListener("input", render);
  filterSelect.addEventListener("change", render);
  refreshBtn.addEventListener("click", refresh);

  return { refresh };
}
