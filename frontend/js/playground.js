/**
 * Interactive SQL Playground controller with pipeline status, validation, PII highlights, and recovery trace.
 */

import { ApiError, escapeHtml, formatMs, runNlQuery } from "./api.js";

function isMaskedToken(value) {
  return typeof value === "string" && /^\[MASKED_[A-Z_]+:[0-9a-f]+\]$/.test(value);
}

const CHECK_ICON_SVG = `<svg class="badge-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`;

function setBadge(el, text, variant, withCheck = false) {
  el.className = `badge badge-${variant}`;
  if (withCheck) {
    el.innerHTML = `${CHECK_ICON_SVG}<span>${escapeHtml(text)}</span>`;
  } else {
    el.textContent = text;
  }
}

function renderResultsTable(container, result) {
  const columns = (result && result.columns) || [];
  const rows = (result && result.rows) || [];

  if (!columns.length) {
    container.innerHTML = `<div class="empty-state">Query returned no columns.</div>`;
    return;
  }

  if (!rows.length) {
    const heads = columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
    container.innerHTML = `
      <table class="data-table">
        <thead><tr>${heads}</tr></thead>
        <tbody><tr><td colspan="${columns.length}" class="empty-state">0 matching rows returned.</td></tr></tbody>
      </table>
    `;
    return;
  }

  const headersHtml = columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
  const rowsHtml = rows
    .map((row) => {
      const cells = columns
        .map((_, idx) => {
          const val = idx < row.length ? row[idx] : null;
          if (val === null || val === undefined) {
            return `<td><span class="null-cell">NULL</span></td>`;
          }
          if (isMaskedToken(val)) {
            return `<td><span class="masked-cell" title="PII masked by M4 backend">${escapeHtml(val)}</span></td>`;
          }
          return `<td>${escapeHtml(val)}</td>`;
        })
        .join("");
      return `<tr>${cells}</tr>`;
    })
    .join("");

  container.innerHTML = `
    <table class="data-table">
      <thead><tr>${headersHtml}</tr></thead>
      <tbody>${rowsHtml}</tbody>
    </table>
  `;
}

function renderAttemptHistory(container, attempts) {
  if (!attempts || !attempts.length) {
    container.innerHTML = `<div class="empty-state">No execution attempts recorded.</div>`;
    return;
  }

  container.innerHTML = `<div class="attempt-list">${attempts
    .map((item) => {
      const badgeVariant = item.status === "success" ? "success" : "danger";
      const retryLabel =
        item.retryable === false
          ? "Non-retryable security/policy stop"
          : item.retryable === true
          ? "Retryable error — fed back to LLM"
          : "Completed";
      return `
        <div class="attempt-item">
          <div class="toolbar">
            <strong>Attempt #${Number(item.attempt)}</strong>
            <span class="badge badge-${badgeVariant}">${item.status === "success" ? CHECK_ICON_SVG : ""}${escapeHtml(String(item.status).toUpperCase())}</span>
            <span class="meta-caption">${escapeHtml(retryLabel)}</span>
          </div>
          ${item.sql ? `<pre class="sql-code"><code>${escapeHtml(item.sql)}</code></pre>` : ""}
          ${item.error ? `<div class="alert alert-danger">${escapeHtml(item.error)}</div>` : ""}
        </div>
      `;
    })
    .join("")}</div>`;
}

export function initPlayground({ onQueryCompleted }) {
  const form = document.getElementById("playground-form");
  const dbSelect = document.getElementById("pg-database");
  const providerSelect = document.getElementById("pg-provider");
  const piiModeSelect = document.getElementById("pg-pii-mode");
  const maxRowsInput = document.getElementById("pg-max-rows");
  const questionInput = document.getElementById("pg-question");
  const evidenceInput = document.getElementById("pg-evidence");
  const runBtn = document.getElementById("pg-run-btn");
  const clearBtn = document.getElementById("pg-clear-btn");
  const loadingBox = document.getElementById("pg-loading-indicator");
  const loadingStage = document.getElementById("pg-loading-stage");

  const pipelineBar = document.getElementById("pg-pipeline-bar");
  const errorBanner = document.getElementById("pg-error-banner");
  const statusGrid = document.getElementById("pg-status-grid");

  const sqlValBadge = document.getElementById("pg-sql-validation-badge");
  const sqlValNote = document.getElementById("pg-sql-validation-note");
  const secBadge = document.getElementById("pg-security-badge");
  const secNote = document.getElementById("pg-security-note");
  const execBadge = document.getElementById("pg-exec-badge");
  const execNote = document.getElementById("pg-exec-note");
  const execTimeEl = document.getElementById("pg-exec-time");
  const modelNoteEl = document.getElementById("pg-model-note");
  const recoveryCountEl = document.getElementById("pg-recovery-count");
  const attemptsNoteEl = document.getElementById("pg-attempts-note");

  const sqlCard = document.getElementById("pg-sql-card");
  const sqlOutput = document.getElementById("pg-sql-output");
  const dialectTag = document.getElementById("pg-dialect-tag");
  const warningsList = document.getElementById("pg-warnings-list");
  const copySqlBtn = document.getElementById("pg-copy-sql-btn");

  const recoveryCard = document.getElementById("pg-recovery-card");
  const tokenUsageEl = document.getElementById("pg-token-usage");
  const attemptHistoryEl = document.getElementById("pg-attempt-history");

  const resultsCard = document.getElementById("pg-results-card");
  const rowCountBadge = document.getElementById("pg-row-count-badge");
  const piiMaskedBadge = document.getElementById("pg-pii-masked-badge");
  const resultsContainer = document.getElementById("pg-results-container");

  function setPipelineState(states) {
    pipelineBar.hidden = false;
    pipelineBar.querySelectorAll(".pipe-step").forEach((el) => {
      const key = el.dataset.step;
      el.className = `pipe-step ${states[key] || ""}`.trim();
    });
  }

  function clearOutputs() {
    errorBanner.hidden = true;
    statusGrid.hidden = true;
    sqlCard.hidden = true;
    recoveryCard.hidden = true;
    resultsCard.hidden = true;
    pipelineBar.hidden = true;
    warningsList.hidden = true;
    warningsList.innerHTML = "";
  }

  function renderOutcome(payload, isSuccess) {
    statusGrid.hidden = false;

    const sqlVal = payload.sql_validation || {};
    const secVal = payload.security_validation || {};

    if (sqlVal.valid) {
      setBadge(sqlValBadge, "VALID", "success", true);
      sqlValNote.textContent = "SQLGlot read-only AST passed";
    } else if (sqlVal.status === "blocked") {
      setBadge(sqlValBadge, "BLOCKED", "danger");
      sqlValNote.textContent = (sqlVal.issues && sqlVal.issues[0]) || "Rejected by SQLGlot allowlist";
    } else if (sqlVal.status === "skipped") {
      setBadge(sqlValBadge, "SKIPPED", "neutral");
      sqlValNote.textContent = "Aborted before SQL validation";
    } else {
      setBadge(sqlValBadge, "INVALID", "danger");
      sqlValNote.textContent = (sqlVal.issues && sqlVal.issues[0]) || "SQL validation failed";
    }

    if (secVal.passed) {
      setBadge(secBadge, "PASSED", "success", true);
      secNote.textContent = secVal.reason || `PII mode: ${secVal.pii_mode || "mask"}`;
    } else {
      setBadge(secBadge, String(secVal.status || "BLOCKED").toUpperCase(), "danger");
      secNote.textContent = secVal.reason || "Security policy blocked execution";
    }

    const execStatus = payload.execution_status || (isSuccess ? "executed" : "failed");
    if (isSuccess) {
      setBadge(execBadge, "EXECUTED", "success", true);
      const res = payload.result || {};
      execNote.textContent = `DB query in ${formatMs(res.elapsed_ms)}`;
    } else {
      setBadge(execBadge, execStatus.toUpperCase(), "danger");
      execNote.textContent = payload.detail || "Execution did not complete";
    }

    execTimeEl.textContent = formatMs(payload.elapsed_ms);
    modelNoteEl.textContent = payload.model_name
      ? `${payload.provider || "llm"} · ${payload.model_name}`
      : payload.provider || "";

    const recCount = Number(payload.recovery_attempts || 0);
    const totalAttempts = Number(payload.attempts || 0);
    recoveryCountEl.textContent = String(recCount);
    attemptsNoteEl.textContent = `${totalAttempts} total attempt${totalAttempts === 1 ? "" : "s"}`;

    if (payload.sql) {
      sqlCard.hidden = false;
      sqlOutput.textContent = payload.sql;
      dialectTag.textContent = `${payload.dialect || "sql"} · ${payload.database || ""}`;

      const warns = (sqlVal && sqlVal.warnings) || [];
      if (warns.length) {
        warningsList.hidden = false;
        warningsList.innerHTML = warns
          .map((w) => `<span class="badge badge-warning">${escapeHtml(w)}</span>`)
          .join("");
      } else {
        warningsList.hidden = true;
      }
    }

    if (Array.isArray(payload.attempt_history) && payload.attempt_history.length) {
      recoveryCard.hidden = false;
      const usage = payload.usage || {};
      tokenUsageEl.textContent = usage.total_tokens
        ? `Tokens: ${Number(usage.total_tokens).toLocaleString()}`
        : "";
      renderAttemptHistory(attemptHistoryEl, payload.attempt_history);
    }

    if (isSuccess && payload.result) {
      resultsCard.hidden = false;
      const res = payload.result;
      const rowSuffix = res.truncated ? " (truncated)" : "";
      rowCountBadge.textContent = `${Number(res.row_count || 0)} rows${rowSuffix}`;
      const maskedCols = res.pii_masked_columns || [];
      if (maskedCols.length) {
        piiMaskedBadge.hidden = false;
        piiMaskedBadge.textContent = `PII Masked: ${maskedCols.join(", ")}`;
      } else {
        piiMaskedBadge.hidden = true;
      }
      renderResultsTable(resultsContainer, res);
    } else if (payload.detail) {
      errorBanner.hidden = false;
      errorBanner.textContent = payload.detail;
    }

    if (isSuccess) {
      setPipelineState({ agent: "done", sqlglot: "done", security: "done", execute: "done" });
    } else if (payload.status === "blocked") {
      setPipelineState({
        agent: payload.sql ? "done" : "blocked",
        sqlglot: sqlVal.valid ? "done" : "blocked",
        security: "blocked",
        execute: "blocked",
      });
    } else {
      setPipelineState({
        agent: payload.sql ? "done" : "blocked",
        sqlglot: sqlVal.valid ? "done" : "blocked",
        security: secVal.passed ? "done" : "blocked",
        execute: "blocked",
      });
    }
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const question = questionInput.value.trim();
    if (!question) return;

    clearOutputs();
    runBtn.disabled = true;
    loadingBox.hidden = false;
    loadingStage.textContent = "Calling M4 agent & generating SQL...";
    setPipelineState({ agent: "running" });

    const stages = [
      { delay: 900, text: "Validating AST with SQLGlot...", pipe: { agent: "done", sqlglot: "running" } },
      { delay: 1800, text: "Enforcing read-only & PII policies...", pipe: { agent: "done", sqlglot: "done", security: "running" } },
    ];
    let stageTimers = stages.map((st) =>
      window.setTimeout(() => {
        loadingStage.textContent = st.text;
        setPipelineState(st.pipe);
      }, st.delay)
    );

    try {
      const data = await runNlQuery({
        question,
        database: dbSelect.value,
        provider: providerSelect.value,
        piiMode: piiModeSelect.value,
        evidence: evidenceInput.value,
        maxRows: maxRowsInput.value,
      });
      renderOutcome(data, true);
      if (onQueryCompleted) onQueryCompleted();
    } catch (err) {
      if (err instanceof ApiError && err.payload && typeof err.payload === "object" && err.payload.status) {
        renderOutcome(err.payload, false);
        if (onQueryCompleted) onQueryCompleted();
      } else {
        errorBanner.hidden = false;
        errorBanner.textContent = err.message || "Query execution failed.";
        setPipelineState({ agent: "blocked" });
      }
    } finally {
      stageTimers.forEach((id) => window.clearTimeout(id));
      runBtn.disabled = false;
      loadingBox.hidden = true;
    }
  });

  clearBtn.addEventListener("click", () => {
    questionInput.value = "";
    evidenceInput.value = "";
    clearOutputs();
  });

  copySqlBtn.addEventListener("click", async () => {
    const sqlText = sqlOutput.textContent || "";
    if (!sqlText) return;
    try {
      await navigator.clipboard.writeText(sqlText);
      copySqlBtn.textContent = "Copied";
      window.setTimeout(() => {
        copySqlBtn.textContent = "Copy SQL";
      }, 1500);
    } catch {
      copySqlBtn.textContent = "Copy failed";
    }
  });

  document.querySelectorAll(".chip-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const q = btn.dataset.question || "";
      const db = btn.dataset.db;
      questionInput.value = q;
      if (db && Array.from(dbSelect.options).some((opt) => opt.value === db)) {
        dbSelect.value = db;
      }
      questionInput.focus();
    });
  });

  function loadPrompt({ question, database }) {
    if (question) questionInput.value = question;
    if (database && Array.from(dbSelect.options).some((opt) => opt.value === database)) {
      dbSelect.value = database;
    }
  }

  return { loadPrompt };
}
