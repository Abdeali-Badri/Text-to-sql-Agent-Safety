/**
 * Application bootstrap, navigation, global health check, and Settings manager.
 */

import {
  MAX_TIMEOUT_SEC,
  MIN_TIMEOUT_SEC,
  fetchDatabases,
  fetchHealth,
  getConfig,
  populateDatabaseSelect,
  resetConfig,
  setConfig,
} from "./api.js";
import { initDashboard } from "./dashboard.js";
import { initDatabaseManagement } from "./databases.js";
import { initHistory } from "./history.js";
import { initPlayground } from "./playground.js";
import { initSchemaExplorer } from "./schema.js";
import { initSecurity } from "./security.js";

const VIEW_META = {
  overview: {
    title: "Overview",
    subtitle: "Real-time operational metrics and security posture",
  },
  playground: {
    title: "SQL Playground",
    subtitle: "Natural-language to policy-hardened SQL execution",
  },
  history: {
    title: "Query History",
    subtitle: "Audited execution history, recovery traces, and PII masking log",
  },
  schema: {
    title: "Database Schema",
    subtitle: "Read-only schema reflection with primary keys, FKs, and PII classification",
  },
  databases: {
    title: "Database Management",
    subtitle: "Connect and manage PostgreSQL and MySQL databases in memory",
  },
  security: {
    title: "Security & Audit",
    subtitle: "Least-privilege DB audits, SQLGlot guardrails, RBAC policies, and audit trail",
  },
  settings: {
    title: "Settings",
    subtitle: "Configure FastAPI endpoint URL, request timeout, and optional API key",
  },
};

document.addEventListener("DOMContentLoaded", () => {
  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  const menuToggle = document.getElementById("menu-toggle");
  const pageTitle = document.getElementById("page-title");
  const pageSubtitle = document.getElementById("page-subtitle");
  const healthPill = document.getElementById("backend-health-pill");
  const healthText = document.getElementById("backend-health-text");
  const promptVersionEl = document.getElementById("sidebar-prompt-version");
  const globalRefreshBtn = document.getElementById("global-refresh-btn");

  const pgDbSelect = document.getElementById("pg-database");
  const schemaDbSelect = document.getElementById("schema-database-select");
  const securityDbSelect = document.getElementById("security-db-select");

  const settingsForm = document.getElementById("settings-form");
  const settingUrl = document.getElementById("setting-api-url");
  const settingTimeout = document.getElementById("setting-timeout");
  const settingApiKey = document.getElementById("setting-api-key");
  const settingsResetBtn = document.getElementById("settings-reset-btn");
  const settingsStatus = document.getElementById("settings-status");

  if (settingTimeout) {
    settingTimeout.min = String(MIN_TIMEOUT_SEC);
    settingTimeout.max = String(MAX_TIMEOUT_SEC);
  }

  let activeView = "overview";
  let databasesLoaded = false;

  const dashboard = initDashboard({
    onOpenPlayground: () => switchView("playground"),
  });

  const playground = initPlayground({
    onQueryCompleted: () => {
      dashboard.refresh();
    },
  });

  const history = initHistory({
    onReplayInPlayground: ({ question, database }) => {
      playground.loadPrompt({ question, database });
      switchView("playground");
    },
  });

  const schemaExplorer = initSchemaExplorer();
  const security = initSecurity();
  const databaseMgmt = initDatabaseManagement({
    onDatabasesChanged: async ({ selectedId } = {}) => {
      await loadDatabases(selectedId);
    },
    onInspectSchema: (dbId) => {
      if (dbId && schemaDbSelect) {
        schemaDbSelect.value = dbId;
      }
      switchView("schema");
    },
    onOpenPlayground: (dbId) => {
      if (dbId && pgDbSelect) {
        pgDbSelect.value = dbId;
      }
      switchView("playground");
    },
  });

  function closeMobileDrawer() {
    sidebar.classList.remove("open");
    backdrop.hidden = true;
  }

  menuToggle.addEventListener("click", () => {
    const isOpen = sidebar.classList.toggle("open");
    backdrop.hidden = !isOpen;
  });

  backdrop.addEventListener("click", closeMobileDrawer);

  async function refreshHealth() {
    try {
      const h = await fetchHealth();
      if (h.lockdown_active) {
        healthPill.className = "status-pill status-error";
        healthText.textContent = "Lockdown Active";
      } else {
        healthPill.className = "status-pill status-ok";
        healthText.textContent = "API Connected";
      }
      if (h.prompt_version && promptVersionEl) {
        promptVersionEl.textContent = `Prompt Contract v${h.prompt_version}`;
      }
      return true;
    } catch {
      healthPill.className = "status-pill status-error";
      healthText.textContent = "API Disconnected";
      return false;
    }
  }

  async function loadDatabases(preferredId = null) {
    try {
      const data = await fetchDatabases();
      const dbs = data.databases || [];
      const activeOrDefault = data.active_database || data.default_database || (dbs[0] && dbs[0].id) || "";
      const targetId = preferredId || pgDbSelect.value || activeOrDefault;
      populateDatabaseSelect(pgDbSelect, dbs, targetId);
      populateDatabaseSelect(schemaDbSelect, dbs, preferredId || schemaDbSelect.value || activeOrDefault);
      populateDatabaseSelect(securityDbSelect, dbs, preferredId || securityDbSelect.value || activeOrDefault);
      databasesLoaded = true;
    } catch {
      databasesLoaded = false;
    }
  }

  function syncSettingsInputs() {
    const cfg = getConfig();
    settingUrl.value = cfg.baseUrl;
    settingTimeout.value = String(cfg.timeoutSec);
    settingApiKey.value = cfg.apiKey;
  }

  async function refreshActiveView() {
    await refreshHealth();
    if (!databasesLoaded) {
      await loadDatabases();
    }
    if (activeView === "overview") return dashboard.refresh();
    if (activeView === "history") return history.refresh();
    if (activeView === "schema") return schemaExplorer.refresh();
    if (activeView === "databases") return databaseMgmt.refresh();
    if (activeView === "security") return security.refresh();
    if (activeView === "settings") syncSettingsInputs();
  }

  function switchView(viewName) {
    activeView = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((sec) => {
      const match = sec.id === `view-${viewName}`;
      sec.hidden = !match;
      sec.classList.toggle("active", match);
    });
    const meta = VIEW_META[viewName] || VIEW_META.overview;
    pageTitle.textContent = meta.title;
    pageSubtitle.textContent = meta.subtitle;
    closeMobileDrawer();
    refreshActiveView();
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });

  globalRefreshBtn.addEventListener("click", () => {
    databasesLoaded = false;
    refreshActiveView();
  });

  settingsForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    settingsStatus.hidden = true;
    const parsedTimeout = Number(settingTimeout.value);
    if (
      !Number.isFinite(parsedTimeout) ||
      parsedTimeout < MIN_TIMEOUT_SEC ||
      parsedTimeout > MAX_TIMEOUT_SEC
    ) {
      settingsStatus.className = "alert alert-danger";
      settingsStatus.textContent = `Request timeout must be between ${MIN_TIMEOUT_SEC} and ${MAX_TIMEOUT_SEC} seconds.`;
      settingsStatus.hidden = false;
      return;
    }
    setConfig({
      baseUrl: settingUrl.value,
      timeoutSec: parsedTimeout,
      apiKey: settingApiKey.value,
    });
    syncSettingsInputs();
    databasesLoaded = false;
    const ok = await refreshHealth();
    if (ok) {
      await loadDatabases();
      settingsStatus.className = "alert alert-success";
      settingsStatus.textContent = `Connected to FastAPI backend at ${getConfig().baseUrl}.`;
    } else {
      settingsStatus.className = "alert alert-danger";
      settingsStatus.textContent = `Settings saved, but could not connect to ${getConfig().baseUrl}/api/health.`;
    }
    settingsStatus.hidden = false;
  });

  settingsResetBtn.addEventListener("click", async () => {
    const cfg = resetConfig();
    syncSettingsInputs();
    databasesLoaded = false;
    await refreshHealth();
    settingsStatus.className = "alert alert-success";
    settingsStatus.textContent = `Reset to default backend URL (${cfg.baseUrl}).`;
    settingsStatus.hidden = false;
  });

  // Initial load
  syncSettingsInputs();
  (async () => {
    await refreshHealth();
    await loadDatabases();
    await dashboard.refresh();
  })();
});
