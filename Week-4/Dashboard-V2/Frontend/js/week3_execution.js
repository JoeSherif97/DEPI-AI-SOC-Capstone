// Week 3 SOAR Execution - read-only view of the Scenario Orchestrator runs.
// Loaded after app.js and uses its helpers (esc, badge, panel, table, row, metric,
// api, $). Data comes from GET /api/week3/executions; this page never writes.
// To remove the integration: delete this file, its <script> tag and its nav button.

(function () {
    "use strict";

    const W3 = { data: null, loading: false, error: null };

    const RECEIPT_HELP = {
        "VERIFIED": "SHA256 of the receipt file matches the hash bound to the incident, and the content re-checks.",
        "INVALID": "The receipt file exists but its hash or content does not check out.",
        "MISSING": "A completed response is recorded, but the receipt file is not there.",
        "NOT APPLICABLE": "No response was approved and executed for this incident."
    };

    async function load(force) {
        if (W3.loading || (W3.data && !force)) {
            return W3.data;
        }
        W3.loading = true;
        try {
            W3.data = await api("week3/executions");
            W3.error = null;
        } catch (error) {
            W3.error = error.message;
        } finally {
            W3.loading = false;
        }
        return W3.data;
    }

    function shortHash(h) {
        return h ? `<code title="${esc(h)}">${esc(String(h).slice(0, 12))}...</code>` : "N/A";
    }

    function linkCell(c) {
        if (!c || !c.case_id) {
            return `<span class="badge warn" title="${esc((c && c.reasons || []).join(" "))}">
                    UNLINKED / REQUIRES CORRELATION</span>`;
        }
        return `${esc(c.case_id)}<div class="muted small-note">${esc(c.status)}</div>`;
    }

    function receiptBadge(status) {
        const cls = status === "VERIFIED" ? "good"
            : (status === "INVALID" || status === "MISSING") ? "bad" : "";
        return `<span class="badge ${cls}" title="${esc(RECEIPT_HELP[status] || "")}">${esc(status)}</span>`;
    }

    function incidentRows(list) {
        return list.map(({ i, index }) => row([
            esc(i.incident_id),
            linkCell(i.correlation),
            esc(i.alert_type),
            `<span class="w3-file">${esc(i.evidence_filename)}</span>`,
            shortHash(i.evidence_sha256),
            `<span class="w3-file">${esc(i.run_id)}</span>`,
            esc(i.playbook_id || "N/A"),
            badge(i.human_decision),
            badge(i.response_status),
            badge(i.incident_status),
            receiptBadge(i.receipt_status),
            `<button data-w3-open="${index}">Open</button>`
        ]));
    }

    const HEADERS = ["Week 3 Incident", "Week 4 SIEM Case", "Alert Type", "Evidence File",
        "Evidence SHA256", "Orchestration Run", "Playbook", "Human Decision",
        "Response", "Status", "Receipt", "Details"];

    function filtered() {
        const q = String(($("w3-search") || {}).value || "").toLowerCase().trim();
        const all = W3.data ? W3.data.incidents : [];
        return all.map((i, index) => ({ i, index })).filter(({ i }) => !q ||
            [i.incident_id, i.correlation && i.correlation.case_id, i.alert_type,
             i.evidence_filename, i.evidence_sha256, i.run_id, i.playbook_id,
             i.human_decision, i.response_status, i.incident_status, i.receipt_status]
                .some(v => String(v || "").toLowerCase().includes(q)));
    }

    function renderTable() {
        const host = $("w3-table");
        if (!host) return;
        const list = filtered();
        host.innerHTML = table(HEADERS, incidentRows(list));
    }

    function page() {
        if (!W3.data && !W3.error) {
            load().then(() => { if (state.page === "week3") render(); });
            return panel("Week 3 SOAR Execution", `<p class="muted">Loading Week 3 execution records...</p>`);
        }
        if (W3.error) {
            return panel("Week 3 SOAR Execution",
                `<p class="muted">Could not load Week 3 execution records: ${esc(W3.error)}</p>`);
        }
        const o = W3.data.overview;
        const problems = [].concat(W3.data.problems || [],
            ...W3.data.runs.map(r => (r.problems || []).map(p => r.run_id + ": " + p)));

        return `
            <div class="w3-note muted">
                Read-only view of <code>${esc(W3.data.source)}</code>. Week 3 remains the source of
                truth for these executions; Week 4 analyst decisions are separate and unchanged.
                Human decisions shown here were recorded through the Scenario Orchestrator CLI
                and are <strong>not</strong> authenticated Week 4 dashboard decisions.
            </div>
            <div class="metrics">
                ${metric("Orchestration Runs", o.orchestration_runs)}
                ${metric("Incidents", o.incidents)}
                ${metric("Playbook Plans", o.playbook_plans)}
                ${metric("Pending Approval", o.pending_approvals)}
                ${metric("Approved", o.approved)}
                ${metric("Rejected", o.rejected)}
            </div>
            <div class="metrics">
                ${metric("Completed Simulations", o.completed_simulations)}
                ${metric("Closed Incidents", o.closed)}
                ${metric("Receipts Verified", o.receipts_verified)}
                ${metric("Receipts Failed / Invalid", o.receipts_failed_or_invalid)}
                ${metric("Linked to Week 4", o.linked_to_week4)}
                ${metric("External Actions", o.external_actions_executed ?? "unknown")}
            </div>
            ${panel("Week 3 Orchestrated Incidents", `
                <div class="toolbar">
                    <input id="w3-search" placeholder="Search incident, case, evidence file, hash, run, status...">
                    <button id="w3-reload">Reload from disk</button>
                </div>
                <div id="w3-table" class="w3-table"></div>
                <p class="muted">Correlation uses evidence only: same Week 2 evidence file, identical
                SHA256 recorded by Week 3 and Week 4, and the Week 2 event ID matching the Week 4
                case's SOAR ticket. Alert names are never used to link records.</p>`)}
            ${panel("Orchestration Runs", table(
                ["Run", "Status", "Mode", "Started (UTC)", "Finished (UTC)", "Evidence Records",
                 "Incidents", "Playbook Plans", "Not Turned Into Incidents"],
                W3.data.runs.map(r => row([
                    esc(r.run_id), badge(r.status), esc(r.mode), esc(r.started_at_utc),
                    esc(r.finished_at_utc), esc(r.evidence_records), esc(r.incidents_recorded),
                    esc(r.playbook_plans),
                    r.manual_review_records.length
                        ? r.manual_review_records.map(m =>
                            `${esc(m.source_filename)}: ${esc(m.status)}${m.reason ? " (" + esc(m.reason) + ")" : ""}`).join("<br>")
                        : "none"
                ]))
            ))}
            ${problems.length ? panel("Read Problems (source files not modified)",
                `<ul>${problems.map(p => `<li>${esc(p)}</li>`).join("")}</ul>`) : ""}
        `;
    }

    async function openIncident(index) {
        const i = W3.data && W3.data.incidents[index];
        if (!i) return;
        const d = await api("week3/executions/" + encodeURIComponent(i.run_id) + "/" +
                            encodeURIComponent(i.incident_id));
        const c = d.correlation || {};
        $("dialog-title").textContent = "Week 3 Execution | " + d.incident_id;
        $("dialog-content").innerHTML = `
            <div class="investigation-hero">
                <span class="eyebrow">WEEK 3 SCENARIO ORCHESTRATOR (READ-ONLY)</span>
                <h2>${esc(d.incident_id)} - ${esc(d.alert_type)}</h2>
                ${badge(d.human_decision)} ${badge(d.response_status)} ${badge(d.incident_status)}
                ${receiptBadge(d.receipt.status)}
            </div>
            ${investigationSection("Identifiers (kept separate)", investigationFields({
                week3_incident: d.incident_id,
                week3_run: d.run_id,
                original_siem_case: c.case_id || "UNLINKED / REQUIRES CORRELATION",
                correlation: c.status,
                correlation_basis: c.basis || (c.reasons || []).join(" "),
                week2_event_id: d.event_id,
                evidence_file: d.evidence_filename,
                evidence_sha256: d.evidence_sha256,
                playbook: (d.playbook_id || "N/A") + (d.playbook_name ? " - " + d.playbook_name : ""),
                plan_sha256: d.plan_sha256
            }))}
            ${investigationSection("Execution History (from recorded artifacts only)", table(
                ["#", "Step", "Result", "Time (UTC)", "Detail"],
                d.lifecycle.map(s => row([
                    esc(s.step), esc(s.name),
                    s.name === "Receipt integrity verification" ? receiptBadge(s.status) : badge(s.status),
                    esc(s.at || ""),
                    `<span class="small-note">${esc(Object.entries(s.info || {})
                        .filter(([, v]) => v !== null && v !== undefined)
                        .map(([k, v]) => k + ": " + (typeof v === "object" ? JSON.stringify(v) : v))
                        .join(" | "))}</span>`
                ]))
            ))}
            ${investigationSection("Execution Receipt Verification", investigationFields({
                status: d.receipt.status,
                file: d.receipt.path,
                sha256_bound_to_incident: d.receipt.expected_sha256,
                sha256_of_file_now: d.receipt.actual_sha256,
                result: (d.receipt.reasons || []).join(" | ")
            }))}
            ${d.human_decision_provenance ? investigationSection("Human Decision Provenance",
                investigationFields(d.human_decision_provenance)) : ""}
            ${(d.problems || []).length ? investigationSection("Read Problems",
                `<ul>${d.problems.map(p => `<li>${esc(p)}</li>`).join("")}</ul>`) : ""}
        `;
        if (!$("detail-dialog").open) {
            $("detail-dialog").showModal();
        }
    }

    // ---- registration ------------------------------------------------------------------
    pages.week3 = page;

    document.addEventListener("input", event => {
        if (event.target && event.target.id === "w3-search") renderTable();
    });

    document.addEventListener("click", async event => {
        const open = event.target.closest("[data-w3-open]");
        if (open) {
            try {
                await openIncident(Number(open.dataset.w3Open));
            } catch (error) {
                detail("Request Error", error.message);
            }
            return;
        }
        if (event.target.closest("#w3-reload")) {
            await load(true);
            if (state.page === "week3") render();
        }
    });

    // Fill the table after each render of this page.
    new MutationObserver(() => {
        if (state.page === "week3" && $("w3-table") && !$("w3-table").dataset.filled) {
            $("w3-table").dataset.filled = "1";
            renderTable();
        }
    }).observe($("page-content"), { childList: true });

    // Case investigation: show linked Week 3 incidents next to the Week 4 case, without
    // merging them. Wraps the existing function; the original runs unchanged first.
    const originalOpenInvestigation = openInvestigation;
    openInvestigation = function (c) {
        originalOpenInvestigation(c);
        if (!c) return;
        load().then(data => {
            if (!data || $("dialog-title").textContent.indexOf(c.case_id) === -1) return;
            const linked = data.incidents.filter(i => i.correlation && i.correlation.case_id === c.case_id);
            const box = document.createElement("div");
            box.innerHTML = investigationSection("Week 3 Orchestrated Incidents (read-only)",
                linked.length
                    ? table(["Week 3 Incident", "Run", "Human Decision", "Response", "Status", "Receipt"],
                        linked.map(i => row([esc(i.incident_id), esc(i.run_id), badge(i.human_decision),
                            badge(i.response_status), badge(i.incident_status), receiptBadge(i.receipt_status)])))
                      + `<p class="muted">Linked by evidence SHA256. These are separate Week 3 records;
                         the Week 4 case and its analyst decisions are unchanged.</p>`
                    : `<p class="muted">No Week 3 orchestrated incident is linked to this case.</p>`);
            $("dialog-content").appendChild(box.firstElementChild);
        });
    };
})();
