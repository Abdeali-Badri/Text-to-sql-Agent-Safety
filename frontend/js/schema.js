/**
 * Database Schema Explorer controller showing tables, PKs, FKs, and PII tags.
 */

import { escapeHtml, fetchSchema } from "./api.js";

export function initSchemaExplorer() {
  const dbSelect = document.getElementById("schema-database-select");
  const searchInput = document.getElementById("schema-search");
  const refreshBtn = document.getElementById("schema-refresh-btn");
  const metaBar = document.getElementById("schema-meta-bar");
  const errorBox = document.getElementById("schema-error");
  const container = document.getElementById("schema-container");

  let lastSchemaPayload = null;

  function renderSchema() {
    if (!lastSchemaPayload) return;

    const schema = lastSchemaPayload.schema || {};
    const query = (searchInput.value || "").trim().toLowerCase();
    const tables = Object.entries(schema).filter(([tableName, info]) => {
      if (!query) return true;
      if (tableName.toLowerCase().includes(query)) return true;
      return (info.columns || []).some((c) => c.name.toLowerCase().includes(query));
    });

    metaBar.innerHTML = `
      <span><strong>Database:</strong> ${escapeHtml(lastSchemaPayload.label || lastSchemaPayload.database)}</span>
      <span><strong>Dialect:</strong> ${escapeHtml(lastSchemaPayload.dialect)}</span>
      <span><strong>Tables Visible:</strong> ${tables.length} / ${Number(lastSchemaPayload.table_count || 0)}</span>
      <span><strong>Mode:</strong> ${lastSchemaPayload.readonly_configured ? "Read-Only" : "Standard"}</span>
    `;

    if (!tables.length) {
      container.innerHTML = `<div class="empty-state">No matching tables found.</div>`;
      return;
    }

    container.innerHTML = tables
      .map(([tableName, info]) => {
        const fkByCol = new Map();
        for (const fk of info.foreign_keys || []) {
          const cols = fk.constrained_columns || [];
          const refTable = fk.referred_table;
          const refCols = fk.referred_columns || [];
          cols.forEach((colName, i) => {
            fkByCol.set(colName, `${refTable}(${refCols[i] || "pk"})`);
          });
        }

        const colsHtml = (info.columns || [])
          .map((col) => {
            const tags = [];
            if (col.primary_key) {
              tags.push(`<span class="tag-mini tag-pk">PK</span>`);
            }
            if (fkByCol.has(col.name)) {
              tags.push(`<span class="tag-mini tag-fk">FK → ${escapeHtml(fkByCol.get(col.name))}</span>`);
            }
            if (col.pii_category) {
              tags.push(`<span class="tag-mini tag-pii">PII: ${escapeHtml(col.pii_category)}</span>`);
            }
            return `
              <li class="schema-col-row">
                <div>
                  <span class="mono">${escapeHtml(col.name)}</span>
                  <span class="meta-caption">${escapeHtml(col.type || "")}</span>
                </div>
                <div class="schema-col-tags">${tags.join("")}</div>
              </li>
            `;
          })
          .join("");

        return `
          <div class="schema-table-card">
            <div class="schema-table-head">
              <span class="mono">${escapeHtml(tableName)}</span>
              <span class="badge badge-neutral">${(info.columns || []).length} cols</span>
            </div>
            <ul class="schema-col-list">${colsHtml}</ul>
          </div>
        `;
      })
      .join("");
  }

  async function refresh() {
    errorBox.hidden = true;
    const dbId = dbSelect.value;
    if (!dbId) return;
    container.innerHTML = `<div class="empty-state">Inspecting schema read-only...</div>`;
    try {
      lastSchemaPayload = await fetchSchema(dbId);
      renderSchema();
    } catch (err) {
      errorBox.textContent = err.message || "Failed to inspect schema.";
      errorBox.hidden = false;
      container.innerHTML = `<div class="empty-state">Schema unavailable.</div>`;
    }
  }

  dbSelect.addEventListener("change", refresh);
  searchInput.addEventListener("input", renderSchema);
  refreshBtn.addEventListener("click", refresh);

  return { refresh };
}
