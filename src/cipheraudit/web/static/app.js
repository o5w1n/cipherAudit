"use strict";

(function () {
  const state = {
    presets: [],
    activePresetId: null,
    rules: [],
    standards: [],
    rulesFilterSev: "all",
    rulesSearch: "",
    lastConfigAudit: null,
    baselineConfigAudit: null,
    originalConfigText: null,
  };

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined) continue;
        if (k === "className") {
          node.className = v;
        } else if (k === "textContent") {
          node.textContent = String(v);
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else if (k === "dataset") {
          for (const [dk, dv] of Object.entries(v)) {
            node.dataset[dk] = String(dv);
          }
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === null || child === undefined) continue;
        node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
      }
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showError(id, msg) {
    const box = document.getElementById(id);
    box.textContent = msg;
    box.classList.remove("hidden");
  }

  function hideError(id) {
    const box = document.getElementById(id);
    box.textContent = "";
    box.classList.add("hidden");
  }

  async function apiJson(url, options) {
    const res = await fetch(url, options);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  function copyWithFeedback(text, btn) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () {
      const orig = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(function () {
        btn.textContent = orig;
      }, 1400);
    });
  }

  /* Theme & Projector Mode */
  function initControls() {
    const themeBtn = document.getElementById("theme-toggle");
    const savedTheme = localStorage.getItem("cipheraudit-theme");
    if (savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", "dark");
      themeBtn.setAttribute("aria-pressed", "true");
      themeBtn.textContent = "Light Theme";
    }
    themeBtn.addEventListener("click", function () {
      const isDark = document.documentElement.getAttribute("data-theme") === "dark";
      if (isDark) {
        document.documentElement.removeAttribute("data-theme");
        localStorage.setItem("cipheraudit-theme", "light");
        themeBtn.setAttribute("aria-pressed", "false");
        themeBtn.textContent = "Dark Theme";
      } else {
        document.documentElement.setAttribute("data-theme", "dark");
        localStorage.setItem("cipheraudit-theme", "dark");
        themeBtn.setAttribute("aria-pressed", "true");
        themeBtn.textContent = "Light Theme";
      }
    });

    const projBtn = document.getElementById("projector-toggle");
    projBtn.addEventListener("click", function () {
      const active = document.body.classList.toggle("presentation-mode");
      projBtn.setAttribute("aria-pressed", active ? "true" : "false");
      projBtn.textContent = active ? "Standard Size" : "Projector Mode";
    });
  }

  /* Tab Switching */
  function switchTab(tabName) {
    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach(function (panel) {
      panel.classList.toggle("active", panel.id === "tab-" + tabName);
    });
  }

  function initTabs() {
    document.querySelectorAll(".tab-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        switchTab(btn.dataset.tab);
      });
    });
  }

  /* Config Editor & Presets */
  function updateLineCount() {
    const text = document.getElementById("cfg-editor").value;
    const lines = text ? text.split("\n").length : 0;
    document.getElementById("cfg-line-count").textContent = `${lines} lines`;
  }

  function loadPreset(preset) {
    state.activePresetId = preset.id;
    state.baselineConfigAudit = null;
    state.originalConfigText = null;
    document.getElementById("cfg-comparison-banner").classList.add("hidden");
    document.getElementById("cfg-editor").value = preset.content;
    document.getElementById("cfg-server").value = preset.server_type;
    document.getElementById("cfg-filename-badge").textContent = preset.filename;
    document.getElementById("preset-summary").textContent = preset.summary;
    updateLineCount();

    document.querySelectorAll(".preset-pill").forEach(function (p) {
      p.classList.toggle("active", p.dataset.presetId === preset.id);
    });
  }

  async function initPresets() {
    try {
      const presets = await apiJson("/api/presets");
      state.presets = presets;
      const strip = document.getElementById("preset-strip");
      clearNode(strip);
      presets.forEach(function (preset) {
        const pill = el(
          "button",
          {
            type: "button",
            className: "preset-pill",
            dataset: { presetId: preset.id },
            onClick: function () {
              loadPreset(preset);
              runConfigAudit(false);
            },
          },
          [
            el("span", { textContent: preset.label }),
            el("span", { className: "preset-badge", textContent: preset.badge }),
          ]
        );
        strip.appendChild(pill);
      });
      if (presets.length > 0) {
        loadPreset(presets[0]);
      }
    } catch (err) {
      showError("cfg-error", err.message);
    }
  }

  function initConfigControls() {
    const editor = document.getElementById("cfg-editor");
    editor.addEventListener("input", updateLineCount);

    document.getElementById("cfg-file-input").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        state.activePresetId = null;
        state.baselineConfigAudit = null;
        state.originalConfigText = null;
        document.getElementById("cfg-comparison-banner").classList.add("hidden");
        editor.value = String(reader.result || "");
        document.getElementById("cfg-filename-badge").textContent = file.name;
        document.getElementById("cfg-server").value = "auto";
        document.getElementById("preset-summary").textContent = `Loaded local file: ${file.name}`;
        document.querySelectorAll(".preset-pill").forEach(function (p) {
          p.classList.remove("active");
        });
        updateLineCount();
      };
      reader.readAsText(file);
    });

    document.getElementById("cfg-run-btn").addEventListener("click", function () {
      state.baselineConfigAudit = null;
      state.originalConfigText = null;
      document.getElementById("cfg-comparison-banner").classList.add("hidden");
      runConfigAudit(false);
    });
  }

  async function runConfigAudit(isRemediationStep) {
    hideError("cfg-error");
    const content = document.getElementById("cfg-editor").value;
    const server = document.getElementById("cfg-server").value;
    const filename = document.getElementById("cfg-filename-badge").textContent || "config.conf";
    const redact = document.getElementById("cfg-redact").checked;
    const btn = document.getElementById("cfg-run-btn");
    btn.disabled = true;
    btn.textContent = "Auditing...";

    try {
      const data = await apiJson("/api/scan/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename, server, content, redact }),
      });

      if (isRemediationStep && state.baselineConfigAudit) {
        renderComparisonBanner(state.baselineConfigAudit.report, data.report);
      } else {
        document.getElementById("cfg-comparison-banner").classList.add("hidden");
      }

      state.lastConfigAudit = data;
      renderReport(document.getElementById("cfg-results"), data, {
        isConfigMode: true,
        onApplyFix: function () {
          if (!state.baselineConfigAudit) {
            state.baselineConfigAudit = data;
            state.originalConfigText = content;
          }
          document.getElementById("cfg-editor").value = data.remediated_config;
          updateLineCount();
          runConfigAudit(true);
        },
      });
    } catch (err) {
      showError("cfg-error", err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Config Audit";
    }
  }

  function renderComparisonBanner(beforeReport, afterReport) {
    const banner = document.getElementById("cfg-comparison-banner");
    clearNode(banner);
    const beforeScore = beforeReport.score !== null ? `${beforeReport.score}/100` : "Incomplete";
    const afterScore = afterReport.score !== null ? `${afterReport.score}/100` : "Incomplete";
    const metrics = el("div", { className: "comparison-metrics" }, [
      el("span", {
        textContent: `Before: Grade ${beforeReport.grade} (${beforeScore}) · ${beforeReport.findings.length} finding(s)`,
      }),
      el("span", { className: "comp-arrow", textContent: "→" }),
      el("span", {
        textContent: `After Fix: Grade ${afterReport.grade} (${afterScore}) · ${afterReport.findings.length} finding(s)`,
      }),
    ]);

    const revertBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      textContent: "Revert to Original Config",
      onClick: function () {
        if (state.originalConfigText !== null) {
          document.getElementById("cfg-editor").value = state.originalConfigText;
          updateLineCount();
        }
        state.baselineConfigAudit = null;
        state.originalConfigText = null;
        banner.classList.add("hidden");
        runConfigAudit(false);
      },
    });

    banner.appendChild(metrics);
    banner.appendChild(revertBtn);
    banner.classList.remove("hidden");
  }

  /* Live Server Scan */
  function initLiveScan() {
    const authBox = document.getElementById("live-authorized");
    const runBtn = document.getElementById("live-run-btn");
    authBox.addEventListener("change", function () {
      runBtn.disabled = !authBox.checked;
    });

    document.getElementById("live-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      hideError("live-error");
      const loading = document.getElementById("live-loading");
      const mount = document.getElementById("live-results");
      clearNode(mount);
      loading.classList.remove("hidden");
      runBtn.disabled = true;

      try {
        const data = await apiJson("/api/scan/live", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            target: document.getElementById("live-target").value.trim(),
            authorized: authBox.checked,
            allow_private: document.getElementById("live-allow-private").checked,
            sni: document.getElementById("live-sni").value.trim() || null,
            timeout: parseFloat(document.getElementById("live-timeout").value || "5"),
            rate: parseFloat(document.getElementById("live-rate").value || "4"),
            redact: document.getElementById("live-redact").checked,
          }),
        });
        renderReport(mount, data, { isConfigMode: false });
      } catch (err) {
        showError("live-error", err.message);
      } finally {
        loading.classList.add("hidden");
        runBtn.disabled = !authBox.checked;
      }
    });
  }

  /* Verify Remediation */
  function initVerify() {
    const authBox = document.getElementById("verify-authorized");
    const runBtn = document.getElementById("verify-run-btn");
    authBox.addEventListener("change", function () {
      runBtn.disabled = !authBox.checked;
    });

    document.getElementById("verify-form").addEventListener("submit", async function (ev) {
      ev.preventDefault();
      hideError("verify-error");
      const loading = document.getElementById("verify-loading");
      const mount = document.getElementById("verify-results");
      clearNode(mount);
      loading.classList.remove("hidden");
      runBtn.disabled = true;

      try {
        const data = await apiJson("/api/verify", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            rule_id: document.getElementById("verify-rule").value,
            target: document.getElementById("verify-target").value.trim(),
            authorized: authBox.checked,
            allow_private: document.getElementById("verify-allow-private").checked,
          }),
        });
        renderVerifyResult(mount, data);
      } catch (err) {
        showError("verify-error", err.message);
      } finally {
        loading.classList.add("hidden");
        runBtn.disabled = !authBox.checked;
      }
    });
  }

  function renderVerifyResult(mount, data) {
    clearNode(mount);
    const labelMap = {
      RESOLVED: `RESOLVED — ${data.rule_id} is no longer triggered`,
      STILL_PRESENT: `STILL PRESENT — ${data.rule_id} remains active`,
      INCONCLUSIVE: `INCONCLUSIVE — ${data.rule_id} could not be verified`,
    };
    const card = el("div", { className: `verdict-card ${data.status}` }, [
      el("div", { className: "verdict-label", textContent: labelMap[data.status] || data.status }),
      data.reason
        ? el("p", { className: "mono small-text", style: "margin:8px 0 0;", textContent: data.reason })
        : el("p", {
            style: "margin:8px 0 0;",
            textContent:
              data.other_findings.length === 0
                ? "No other active findings or regressions detected."
                : `${data.other_findings.length} other active finding(s) remain on this host.`,
          }),
    ]);
    mount.appendChild(card);

    if (data.other_findings.length > 0) {
      const list = el("ul", { style: "margin:8px 0 0; padding-left:20px;" });
      data.other_findings.forEach(function (f) {
        list.appendChild(
          el("li", {
            textContent: `#${f.priority_rank} [${f.severity.toUpperCase()}] ${f.id}: ${f.title}`,
          })
        );
      });
      mount.appendChild(
        el("div", { className: "panel-card" }, [
          el("h3", { textContent: "Other Active Findings" }),
          list,
        ])
      );
    }

    renderReport(mount, data, { isConfigMode: false, append: true });
  }

  /* Rules & Standards Explorer */
  async function initRules() {
    try {
      const data = await apiJson("/api/rules");
      state.rules = data.rules;
      state.standards = data.standards;

      const select = document.getElementById("verify-rule");
      clearNode(select);
      data.rules.forEach(function (rule) {
        select.appendChild(
          el("option", { value: rule.id, textContent: `${rule.id} — ${rule.title}` })
        );
      });

      document.getElementById("rules-search").addEventListener("input", function (ev) {
        state.rulesSearch = ev.target.value.trim().toLowerCase();
        renderRulesList();
      });

      document.querySelectorAll("#rules-sev-filters .filter-pill").forEach(function (pill) {
        pill.addEventListener("click", function () {
          state.rulesFilterSev = pill.dataset.sev;
          document.querySelectorAll("#rules-sev-filters .filter-pill").forEach(function (p) {
            p.classList.toggle("active", p === pill);
          });
          renderRulesList();
        });
      });

      renderRulesList();
      renderStandardsTable();
    } catch (err) {
      const mount = document.getElementById("rules-list");
      mount.textContent = "Failed to load rules: " + err.message;
    }
  }

  function renderRulesList() {
    const mount = document.getElementById("rules-list");
    clearNode(mount);
    const filtered = state.rules.filter(function (r) {
      if (state.rulesFilterSev !== "all" && r.severity !== state.rulesFilterSev) {
        return false;
      }
      if (!state.rulesSearch) return true;
      const haystack = [
        r.id,
        r.title,
        r.plain,
        r.refs.map((x) => `${x.std} ${x.title} ${x.section}`).join(" "),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(state.rulesSearch);
    });

    if (filtered.length === 0) {
      mount.appendChild(el("p", { className: "muted", textContent: "No rules match the current filter." }));
      return;
    }

    filtered.forEach(function (rule) {
      const refsRow = el(
        "div",
        { className: "std-chips" },
        rule.refs.map(function (ref) {
          return el("span", {
            className: "std-chip",
            textContent: `${ref.std} (${ref.version}, s. ${ref.section})`,
          });
        })
      );
      const f = rule.factors;
      const card = el("article", { className: `rule-ref-card ${rule.severity}` }, [
        el("div", { className: "finding-badges" }, [
          el("span", { className: `badge ${rule.severity}`, textContent: rule.severity }),
          el("code", { textContent: rule.id }),
          el("span", {
            className: "factor-chip",
            textContent: `S=${f.S} E=${f.E} I=${f.I} X=${f.X} · effort ${rule.effort}`,
          }),
        ]),
        el("h3", { className: "finding-title", textContent: rule.title }),
        el("p", { className: "finding-plain", textContent: rule.plain }),
        refsRow,
      ]);
      mount.appendChild(card);
    });
  }

  function renderStandardsTable() {
    const wrap = document.getElementById("standards-table-wrap");
    clearNode(wrap);
    const tbody = el("tbody");
    state.standards.forEach(function (s) {
      tbody.appendChild(
        el("tr", null, [
          el("td", { className: "mono", textContent: s.id }),
          el("td", { textContent: s.title }),
          el("td", { textContent: s.version }),
          el("td", { textContent: s.date }),
          el("td", { textContent: s.status }),
          el("td", { textContent: s.role }),
        ])
      );
    });
    const table = el("table", null, [
      el("thead", null, [
        el("tr", null, [
          el("th", { textContent: "ID" }),
          el("th", { textContent: "Publication" }),
          el("th", { textContent: "Version" }),
          el("th", { textContent: "Date" }),
          el("th", { textContent: "Status" }),
          el("th", { textContent: "Role" }),
        ]),
      ]),
      tbody,
    ]);
    wrap.appendChild(table);
  }

  /* Shared Report Renderer (Thesis §3.4.6 order) */
  function scoreColor(score) {
    if (score === null) return "var(--medium)";
    if (score >= 80) return "var(--good)";
    if (score >= 60) return "var(--medium)";
    return "var(--critical)";
  }

  function renderReport(mount, payload, opts) {
    if (!opts || !opts.append) {
      clearNode(mount);
    }
    const report = payload.report;
    const scan = report.scan;
    const reportId = payload.report_id;

    // 1. Hero Score & Metadata Card
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    report.findings.forEach(function (f) {
      counts[f.severity] = (counts[f.severity] || 0) + 1;
    });

    const sevPills = [];
    ["critical", "high", "medium", "low", "info"].forEach(function (sev) {
      if (counts[sev] > 0) {
        sevPills.push(
          el("span", {
            className: `sev-pill ${sev}`,
            textContent: `${counts[sev]} ${sev.toUpperCase()}`,
          })
        );
      }
    });
    if (sevPills.length === 0) {
      sevPills.push(el("span", { className: "sev-pill good", textContent: "0 ISSUES FOUND" }));
    }

    const exportBtns = el("div", { className: "hero-actions" }, [
      el("a", {
        className: "btn btn-secondary btn-sm",
        href: `/api/export/${reportId}.html`,
        target: "_blank",
        rel: "noopener",
        textContent: "Open HTML Report",
      }),
      el("a", {
        className: "btn btn-secondary btn-sm",
        href: `/api/export/${reportId}.json`,
        textContent: "Download JSON",
      }),
    ]);

    const scoreBarFill = el("div", {
      className: "score-bar-fill",
      style: `width:${report.score !== null ? report.score : 0}%; background:${scoreColor(report.score)};`,
    });

    const gradeBox = el("div", { className: "grade-box" }, [
      el("div", { className: `grade-letter grade-${report.grade}`, textContent: report.grade }),
      el("div", {
        className: "score-sub",
        textContent: report.score !== null ? `${report.score} / 100` : "Evidence incomplete",
      }),
      el("div", { className: "score-bar" }, [scoreBarFill]),
    ]);

    const targetLabel =
      scan.target.ip ? `${scan.target.host}:${scan.target.port} (${scan.target.ip})` : `${scan.target.host} (offline config)`;

    const heroDetails = el("div", null, [
      el("div", { className: "hero-top" }, [
        el("div", null, [
          el("div", { className: "hero-target", textContent: targetLabel }),
          el("div", {
            className: "muted small-text",
            textContent: `Source: ${scan.source} · Engine: ${scan.engine.name} ${scan.engine.version} · Rule Pack ${report.rule_pack_version}`,
          }),
        ]),
        exportBtns,
      ]),
      el("div", { className: "sev-summary-row" }, sevPills),
      el("div", { className: "disclaimer-box" }, [
        el("strong", { textContent: "Configuration Severity Score: " }),
        report.disclaimer,
      ]),
      report.scoring.cap_reason
        ? el("div", {
            className: "cap-banner",
            textContent: `Score capped at ${report.scoring.cap} (Grade F max): ${report.scoring.cap_reason}.`,
          })
        : null,
      el("div", {
        className: "checksum-strip mono",
        textContent: `content_sha256: ${report.content_sha256}${report.redacted ? " · [REDACTED]" : ""}`,
      }),
    ]);

    mount.appendChild(el("section", { className: "hero-card" }, [gradeBox, heroDetails]));

    // 2. Suggested Config Diff & One-Click Apply (Config mode)
    if (opts && opts.isConfigMode && report.suggested_diff) {
      mount.appendChild(renderDiffCard(report.suggested_diff, opts.onApplyFix));
    }

    // 3. Prioritised Findings
    const findingsSection = el("section", { className: "findings-section" }, [
      el("h3", { textContent: `Prioritised Findings (${report.findings.length})` }),
    ]);

    if (report.findings.length === 0) {
      findingsSection.appendChild(
        el("div", { className: "panel-card" }, [
          el("strong", { textContent: "No issues triggered against rule pack " + report.rule_pack_version + "." }),
          el("p", {
            className: "muted",
            style: "margin:6px 0 0;",
            textContent: "All checked protocol, cipher, key-exchange, and header rules passed.",
          }),
        ])
      );
    } else {
      const preferredStack = payload.server_type === "apache" ? "apache" : "nginx";
      report.findings.forEach(function (f) {
        findingsSection.appendChild(renderFindingCard(f, preferredStack, scan.target.host, scan.source));
      });
    }
    mount.appendChild(findingsSection);

    // 4. Post-Quantum Readiness (Unscored)
    mount.appendChild(renderPqSection(report.pq_readiness));

    // 5. Raw Evidence (Facts separated from judgments)
    mount.appendChild(renderRawEvidence(scan));
  }

  function renderDiffCard(diffText, onApplyFix) {
    const diffContainer = el("div", { className: "diff-view" });
    diffText.split("\n").forEach(function (line) {
      let cls = "diff-line";
      if (line.startsWith("+") && !line.startsWith("+++")) cls += " diff-add";
      else if (line.startsWith("-") && !line.startsWith("---")) cls += " diff-del";
      else if (line.startsWith("@@")) cls += " diff-hunk";
      diffContainer.appendChild(el("div", { className: cls, textContent: line }));
    });

    const copyBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      textContent: "Copy Diff",
      onClick: function () {
        copyWithFeedback(diffText, copyBtn);
      },
    });

    const applyBtn = el("button", {
      type: "button",
      className: "btn btn-good",
      textContent: "Apply Suggested Fix & Re-Audit",
      onClick: onApplyFix,
    });

    return el("section", { className: "diff-card" }, [
      el("div", { className: "diff-header" }, [
        el("div", null, [
          el("h3", { style: "margin:0;", textContent: "Suggested Configuration Remediation (Unified Diff)" }),
          el("div", {
            className: "muted small-text",
            textContent: "Preview exact changes in memory and re-run the rules engine to verify zero regressions.",
          }),
        ]),
        el("div", { className: "diff-actions" }, [copyBtn, applyBtn]),
      ]),
      diffContainer,
    ]);
  }

  function renderFindingCard(f, defaultStack, targetHost, scanSource) {
    let activeStack = defaultStack;
    const codeEl = el("code", { textContent: f.remediation[activeStack] });
    const nginxBtn = el("button", {
      type: "button",
      className: "stack-tab" + (activeStack === "nginx" ? " active" : ""),
      textContent: "nginx",
    });
    const apacheBtn = el("button", {
      type: "button",
      className: "stack-tab" + (activeStack === "apache" ? " active" : ""),
      textContent: "Apache",
    });
    nginxBtn.addEventListener("click", function () {
      activeStack = "nginx";
      codeEl.textContent = f.remediation.nginx;
      nginxBtn.classList.add("active");
      apacheBtn.classList.remove("active");
    });
    apacheBtn.addEventListener("click", function () {
      activeStack = "apache";
      codeEl.textContent = f.remediation.apache;
      apacheBtn.classList.add("active");
      nginxBtn.classList.remove("active");
    });

    const copyBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      textContent: "Copy Snippet",
      onClick: function () {
        copyWithFeedback(f.remediation[activeStack], copyBtn);
      },
    });

    const verifyJumpBtn =
      scanSource === "live"
        ? el("button", {
            type: "button",
            className: "btn btn-secondary btn-sm",
            textContent: "Verify this rule →",
            onClick: function () {
              document.getElementById("verify-rule").value = f.id;
              if (targetHost && !targetHost.includes("[REDACTED")) {
                document.getElementById("verify-target").value = targetHost;
              }
              switchTab("verify");
            },
          })
        : null;

    const refsRow = el(
      "div",
      { className: "std-chips" },
      f.refs.map(function (r) {
        return el("span", {
          className: "std-chip",
          textContent: `${r.std} (${r.version}, s. ${r.section})`,
        });
      })
    );

    const details = el("details", { className: "finding-details" }, [
      el("summary", { textContent: "Technical evidence & scoring justification" }),
      el("p", { className: "mono", textContent: f.technical }),
      el("p", { className: "muted", textContent: f.justification }),
    ]);

    return el("article", { className: `finding-card ${f.severity}` }, [
      el("div", { className: "finding-head" }, [
        el("div", { className: "finding-badges" }, [
          el("span", { className: `badge ${f.severity}`, textContent: `#${f.priority_rank} ${f.severity}` }),
          el("code", { textContent: f.id }),
          el("span", {
            className: "factor-chip",
            textContent: `B=${f.base_points} (S=${f.factors.S}, E=${f.factors.E}, I=${f.factors.I}, X=${f.factors.X}) · effort ${f.effort} · -${f.deduct} pts`,
          }),
        ]),
        verifyJumpBtn,
      ]),
      el("h4", { className: "finding-title", textContent: f.title }),
      el("p", { className: "finding-plain", textContent: f.plain }),
      refsRow,
      el("div", { className: "remed-box" }, [
        el("div", { className: "remed-bar" }, [
          el("div", { className: "stack-tabs" }, [nginxBtn, apacheBtn]),
          copyBtn,
        ]),
        el("pre", { className: "remed-code" }, [codeEl]),
      ]),
      el("p", { className: "finding-meta-line" }, [
        el("strong", { textContent: "Side effects: " }),
        f.side_effects,
      ]),
      el("p", { className: "finding-meta-line" }, [
        el("strong", { textContent: "Verify: " }),
        el("code", { textContent: f.verify }),
      ]),
      details,
    ]);
  }

  function renderPqSection(pq) {
    let pillClass = "unknown";
    let pillText = "Not Assessed";
    if (pq.ready === true) {
      pillClass = "ready";
      pillText = "Hybrid PQ Ready";
    } else if (pq.ready === false) {
      pillClass = "not-ready";
      pillText = "Not PQ Ready";
    }

    const children = [
      el("div", { className: "pq-header" }, [
        el("h3", { style: "margin:0;", textContent: "Post-Quantum Key Exchange Readiness (Unscored)" }),
        el("span", { className: `pq-pill ${pillClass}`, textContent: pillText }),
      ]),
      el("p", { style: "margin:6px 0 10px;", textContent: pq.summary }),
    ];

    if (pq.groups && pq.groups.length > 0) {
      const tbody = el("tbody");
      pq.groups.forEach(function (g) {
        tbody.appendChild(
          el("tr", null, [
            el("td", { className: "mono", textContent: g.name }),
            el("td", { textContent: g.status.replace(/_/g, " ") }),
            el("td", { className: "mono", textContent: g.evidence }),
          ])
        );
      });
      children.push(
        el("div", { className: "table-wrap" }, [
          el("table", null, [
            el("thead", null, [
              el("tr", null, [
                el("th", { textContent: "RFC 10024 Group" }),
                el("th", { textContent: "Status" }),
                el("th", { textContent: "Evidence" }),
              ]),
            ]),
            tbody,
          ]),
        ])
      );
    }

    children.push(
      el("div", { className: "std-chips" }, [
        ...pq.citations.map((r) =>
          el("span", { className: "std-chip", textContent: `${r.std} (${r.version}, s. ${r.section})` })
        ),
      ])
    );
    children.push(
      el("p", { className: "muted small-text", style: "margin:6px 0 0;" }, [
        el("strong", { textContent: "Scope & Limits: " }),
        pq.limitations,
      ])
    );

    return el("section", { className: "pq-card" }, children);
  }

  function renderRawEvidence(scan) {
    const body = el("div", { style: "margin-top:12px;" });

    // Protocols
    if (scan.protocols && scan.protocols.supported) {
      const tbody = el("tbody");
      Object.entries(scan.protocols.supported).forEach(function ([ver, ok]) {
        const label = ok === true ? "supported" : ok === false ? "disabled" : "inconclusive";
        tbody.appendChild(el("tr", null, [el("td", { textContent: ver }), el("td", { textContent: label })]));
      });
      body.appendChild(el("h4", { textContent: "Protocols" }));
      body.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", null, [
            el("thead", null, [el("tr", null, [el("th", { textContent: "Protocol" }), el("th", { textContent: "Status" })])]),
            tbody,
          ]),
        ])
      );
    }

    // Ciphers
    if (scan.ciphers && scan.ciphers.per_protocol) {
      body.appendChild(el("h4", { textContent: "Accepted Cipher Suites" }));
      scan.ciphers.per_protocol.forEach(function (pc) {
        const orderLabel =
          pc.server_order === true ? "server order" : pc.server_order === false ? "client order" : "order unknown";
        body.appendChild(
          el("p", { style: "margin:10px 0 4px;" }, [
            el("strong", { textContent: `${pc.protocol} ` }),
            el("span", { className: "muted", textContent: `(${orderLabel}, ${pc.ciphers.length} suites)` }),
          ])
        );
        if (pc.ciphers.length > 0) {
          const tbody = el("tbody");
          pc.ciphers.forEach(function (c) {
            tbody.appendChild(
              el("tr", null, [
                el("td", { className: "mono", textContent: c.iana }),
                el("td", { className: "mono", textContent: c.openssl || "-" }),
                el("td", { textContent: c.category }),
                el("td", { textContent: c.fs ? "yes" : "no" }),
                el("td", { textContent: String(c.bits) }),
              ])
            );
          });
          body.appendChild(
            el("div", { className: "table-wrap" }, [
              el("table", null, [
                el("thead", null, [
                  el("tr", null, [
                    el("th", { textContent: "IANA Name" }),
                    el("th", { textContent: "OpenSSL Name" }),
                    el("th", { textContent: "Category" }),
                    el("th", { textContent: "FS" }),
                    el("th", { textContent: "Bits" }),
                  ]),
                ]),
                tbody,
              ]),
            ])
          );
        }
      });
    }

    // Certificates (live scans)
    if (scan.certificate && scan.certificate.chains && scan.certificate.chains.length > 0) {
      const chain = scan.certificate.chains[0];
      const leaf = chain.leaf;
      body.appendChild(el("h4", { textContent: "X.509 Certificate" }));
      body.appendChild(
        el("p", {
          className: "small-text",
          textContent: `Subject: ${leaf.subject} · Issuer: ${leaf.issuer} · Key: ${leaf.key_type} ${leaf.key_bits}b · Sig: ${leaf.sig_hash} · Trusted: ${chain.trusted} · Hostname match: ${chain.hostname_match}`,
        })
      );
    }

    // Vulnerabilities & HSTS
    if (scan.vulns && scan.vulns.length > 0) {
      const tbody = el("tbody");
      scan.vulns.forEach(function (v) {
        tbody.appendChild(
          el("tr", null, [
            el("td", { className: "mono", textContent: v.id }),
            el("td", { textContent: v.status }),
            el("td", { className: "mono", textContent: v.evidence }),
          ])
        );
      });
      body.appendChild(el("h4", { textContent: "Vulnerability Checks" }));
      body.appendChild(
        el("div", { className: "table-wrap" }, [
          el("table", null, [
            el("thead", null, [
              el("tr", null, [
                el("th", { textContent: "Check" }),
                el("th", { textContent: "Status" }),
                el("th", { textContent: "Evidence" }),
              ]),
            ]),
            tbody,
          ]),
        ])
      );
    }

    return el("section", { className: "panel-card report-section" }, [
      el("details", null, [
        el("summary", {
          style: "cursor:pointer; font-weight:700; font-size:1.05em;",
          textContent: "Raw Evidence (Separated ScanResult Facts — click to expand)",
        }),
        body,
      ]),
    ]);
  }

  document.addEventListener("DOMContentLoaded", function () {
    initControls();
    initTabs();
    initConfigControls();
    initLiveScan();
    initVerify();
    initRules();
    initPresets();
  });
})();
