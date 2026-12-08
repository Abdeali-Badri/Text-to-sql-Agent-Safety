/**
 * Database Management controller for dynamic PostgreSQL and MySQL connections.
 */

import {
  connectDatabase,
  deleteDatabase,
  escapeHtml,
  fetchDatabases,
  formatMs,
  selectDatabase,
  testDatabaseConnection,
} from "./api.js";

const CHECK_ICON_SVG = `<svg class="badge-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`;

export function initDatabaseManagement({ onDatabasesChanged, onInspectSchema, onOpenPlayground }) {
  const form = document.getElementById("db-connect-form");
  const nameInput = document.getElementById("db-conn-name");
  const typeSelect = document.getElementById("db-conn-type");
  const hostInput = document.getElementById("db-conn-host");
  const portInput = document.getElementById("db-conn-port");
  const dbNameInput = document.getElementById("db-conn-database");
  const userInput = document.getElementById("db-conn-username");
  const passInput = document.getElementById("db-conn-password");

  const testBtn = document.getElementById("db-test-btn");
  const connectBtn = document.getElementById("db-connect-btn");
  const loadingBox = document.getElementById("db-loading-indicator");
  const loadingText = document.getElementById("db-loading-text");
  const formStatus = document.getElementById("db-form-status");

  const refreshBtn = document.getElementById("db-refresh-btn");
  const listError = document.getElementById("db-list-error");
  const listContainer = document.getElementById("db-connected-container");

  let portManuallyEdited = false;

  portInput.addEventListener("input", () => {
    portManuallyEdited = true;
  });

  typeSelect.addEventListener("change", () => {
    const defaultPort = typeSelect.value === "mysql" ? "3306" : "5432";
    if (!portManuallyEdited || portInput.value === "5432" || portInput.value === "3306" || !portInput.value) {
      portInput.value = defaultPort;
      portManuallyEdited = false;
    }
  });

  function readFormPayload() {
    return {
      connection_name: nameInput.value.trim(),
      db_type: typeSelect.value,
      host: hostInput.value.trim(),
      port: portInput.value ? Number(portInput.value) : undefined,
      database_name: dbNameInput.value.trim(),
      username: userInput.value.trim(),
      password: passInput.value,
    };
  }

  function showFormStatus(message, isError = false) {
    formStatus.hidden = false;
    formStatus.className = `alert ${isError ? "alert-danger" : "alert-success"}`;
    formStatus.textContent = message;
  }

  function setBusy(busy, message = "Working...") {
    testBtn.disabled = busy;
    connectBtn.disabled = busy;
    loadingBox.hidden = !busy;
    if (busy) loadingText.textContent = message;
  }

  function renderConnectedList(data) {
    const all = data.databases || [];
    const activeId = data.active_database || data.default_database;
    const dynamicDbs = all.filter((item) => item.is_dynamic);

    if (!dynamicDbs.length) {
      listContainer.innerHTML = `
        <div class="empty-state">
          No external PostgreSQL or MySQL databases connected yet. Use the form above to add one; built-in databases remain available in the SQL Playground.
        </div>
      `;
      return;
    }

    const rowsHtml = dynamicDbs
      .map((item) => {
        const isActive = item.id === activeId || item.is_active;
        const privNote = item.least_privilege
          ? "Read-only role verified"
          : "Session read-only enforced";
        return `
          <tr>
            <td>
              <strong>${escapeHtml(item.connection_name || item.label)}</strong>
              ${isActive ? `<span class="badge badge-danger" style="margin-left: 6px;">Active</span>` : ""}
              <div class="meta-caption">${escapeHtml(item.host || "")}:${Number(item.port || 0)} · ${escapeHtml(privNote)}</div>
            </td>
            <td><span class="badge badge-neutral">${escapeHtml(item.db_type)}</span></td>
            <td class="mono">${escapeHtml(item.database_name)}</td>
            <td>
              <span class="badge badge-success">${CHECK_ICON_SVG}${escapeHtml(item.status || "connected")}</span>
            </td>
            <td>${Number(item.table_count ?? 0)}</td>
            <td>
              <div class="toolbar">
                <button type="button" class="btn btn-secondary btn-sm db-select-btn" data-id="${escapeHtml(item.id)}" ${isActive ? "disabled" : ""}>
                  ${isActive ? "Selected" : "Select"}
                </button>
                <button type="button" class="btn btn-secondary btn-sm db-query-btn" data-id="${escapeHtml(item.id)}">
                  Playground
                </button>
                <button type="button" class="btn btn-secondary btn-sm db-schema-btn" data-id="${escapeHtml(item.id)}">
                  Schema
                </button>
                <button type="button" class="btn btn-secondary btn-sm db-remove-btn" data-id="${escapeHtml(item.id)}" data-name="${escapeHtml(item.connection_name)}" style="color: var(--accent); border-color: var(--accent-border);">
                  Remove
                </button>
              </div>
            </td>
          </tr>
        `;
      })
      .join("");

    listContainer.innerHTML = `
      <table class="data-table">
        <thead>
          <tr>
            <th>Connection Name</th>
            <th>Database Type</th>
            <th>Database Name</th>
            <th>Status</th>
            <th>Tables</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    `;

    listContainer.querySelectorAll(".db-select-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        listError.hidden = true;
        try {
          const res = await selectDatabase(id);
          showFormStatus(`Active database switched to '${res.database.connection_name || id}'.`);
          if (onDatabasesChanged) await onDatabasesChanged({ selectedId: id });
          await refresh();
        } catch (err) {
          listError.textContent = err.message || "Failed to select database.";
          listError.hidden = false;
        }
      });
    });

    listContainer.querySelectorAll(".db-query-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        listError.hidden = true;
        try {
          await selectDatabase(id);
          if (onDatabasesChanged) await onDatabasesChanged({ selectedId: id });
          if (onOpenPlayground) onOpenPlayground(id);
        } catch (err) {
          listError.textContent = err.message || "Failed to open in Playground.";
          listError.hidden = false;
        }
      });
    });

    listContainer.querySelectorAll(".db-schema-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (onInspectSchema) onInspectSchema(btn.dataset.id);
      });
    });

    listContainer.querySelectorAll(".db-remove-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        listError.hidden = true;
        btn.disabled = true;
        try {
          const res = await deleteDatabase(id);
          showFormStatus(`Removed database connection '${btn.dataset.name || id}'.`);
          if (onDatabasesChanged) await onDatabasesChanged({ selectedId: res.active_database });
          await refresh();
        } catch (err) {
          listError.textContent = err.message || "Failed to remove database.";
          listError.hidden = false;
          btn.disabled = false;
        }
      });
    });
  }

  async function refresh() {
    listError.hidden = true;
    try {
      const data = await fetchDatabases();
      renderConnectedList(data);
    } catch (err) {
      listError.textContent = err.message || "Failed to load databases.";
      listError.hidden = false;
    }
  }

  testBtn.addEventListener("click", async () => {
    formStatus.hidden = true;
    if (!form.reportValidity()) return;
    const payload = readFormPayload();
    setBusy(true, "Testing read-only database connectivity...");
    try {
      const res = await testDatabaseConnection({
        ...payload,
        connection_name: payload.connection_name || "test",
      });
      const roNote = res.least_privilege
        ? "Read-only DB role verified"
        : "Session read-only enforced";
      showFormStatus(
        `${res.db_type} connection succeeded in ${formatMs(res.latency_ms)} · ${Number(res.table_count)} tables · ${roNote}.`
      );
    } catch (err) {
      showFormStatus(err.message || "Connection test failed.", true);
    } finally {
      setBusy(false);
    }
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    formStatus.hidden = true;
    const payload = readFormPayload();
    setBusy(true, "Connecting, extracting schema, and profiling PII...");
    try {
      const res = await connectDatabase(payload);
      const db = res.database;
      passInput.value = "";
      portManuallyEdited = false;
      showFormStatus(
        `Connected '${db.connection_name}' (${db.db_type}) · ${Number(db.table_count)} tables indexed · ${Number(db.pii_columns_detected || 0)} PII columns classified.`
      );
      if (onDatabasesChanged) await onDatabasesChanged({ selectedId: db.id });
      await refresh();
    } catch (err) {
      showFormStatus(err.message || "Failed to connect database.", true);
    } finally {
      setBusy(false);
    }
  });

  refreshBtn.addEventListener("click", refresh);

  return { refresh };
}
