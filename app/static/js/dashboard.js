"use strict";

(() => {
  const pageSize = 8;
  const refreshIntervalMs = 15000;
  const state = {
    eventPage: 1,
    eventPages: 0,
    filePage: 1,
    filePages: 0,
    eventRequest: 0,
    fileRequest: 0,
    refreshing: false,
    fileSearchTimer: null,
  };

  const byId = (id) => document.getElementById(id);
  const numberFormat = new Intl.NumberFormat();

  function countText(value) {
    return typeof value === "number" && Number.isFinite(value) && value >= 0
      ? numberFormat.format(value)
      : "—";
  }

  async function requestJson(url, options = {}) {
    const response = await fetch(url, {
      ...options,
      headers: { Accept: "application/json", ...(options.headers || {}) },
    });
    let payload;
    try {
      payload = await response.json();
    } catch (_error) {
      throw new Error("The server returned an unreadable response.");
    }
    if (!response.ok || payload.success !== true) {
      throw new Error(payload?.error?.message || `Request failed (${response.status}).`);
    }
    return payload.data;
  }

  function setNotice(message = "", kind = "error") {
    const notice = byId("api-notice");
    notice.textContent = message;
    notice.className = message ? `notice is-${kind}` : "notice";
    notice.hidden = !message;
  }

  function setConnection(connected) {
    const connection = byId("api-connection");
    const label = byId("api-connection-label");
    label.textContent = connected ? "API connected" : "API unavailable";
    connection.classList.toggle("is-offline", !connected);
  }

  function formatTimestamp(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;
    return new Intl.DateTimeFormat(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(date);
  }

  function makeCell(text, className = "") {
    const cell = document.createElement("td");
    if (className) cell.className = className;
    cell.textContent = text == null || text === "" ? "—" : String(text);
    return cell;
  }

  function showTableMessage(body, columns, message, isError = false) {
    body.replaceChildren();
    const row = document.createElement("tr");
    const cell = makeCell(message, "table-message");
    cell.colSpan = columns;
    if (isError) cell.classList.add("table-error");
    row.append(cell);
    body.append(row);
  }

  function showChartMessage(container, message, isError = false) {
    container.replaceChildren();
    const empty = document.createElement("div");
    empty.className = `chart-empty${isError ? " chart-error" : ""}`;
    empty.textContent = message;
    container.append(empty);
  }

  function severityBadge(severity) {
    const normalized = typeof severity === "string" ? severity.toUpperCase() : "";
    const allowed = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
    const badge = document.createElement("span");
    const label = allowed.includes(normalized) ? normalized : "Unclassified";
    badge.className = `severity-badge severity-${allowed.includes(normalized) ? normalized.toLowerCase() : "unclassified"}`;
    badge.textContent = label;
    return badge;
  }

  function eventCell(event) {
    const cell = document.createElement("td");
    const wrapper = document.createElement("div");
    wrapper.className = "event-name-wrap";
    const type = String(event.event_type || "event").toLowerCase();
    const glyph = document.createElement("span");
    glyph.className = `event-glyph event-${["created", "modified", "deleted", "renamed"].includes(type) ? type : "modified"}`;
    glyph.setAttribute("aria-hidden", "true");
    glyph.textContent = ({ created: "+", modified: "↻", deleted: "−", renamed: "↗" })[type] || "•";
    const labels = document.createElement("span");
    const eventLabel = document.createElement("span");
    eventLabel.className = "event-name";
    eventLabel.textContent = type.replaceAll("_", " ");
    const classification = document.createElement("small");
    classification.className = "event-classification";
    classification.textContent = event.classification ? String(event.classification).replaceAll("_", " ") : "Unclassified";
    labels.append(eventLabel, classification);
    wrapper.append(glyph, labels);
    cell.append(wrapper);
    if (event.description) cell.title = String(event.description);
    return cell;
  }

  function renderEvents(result) {
    const body = byId("events-body");
    const items = Array.isArray(result.items) ? result.items : [];
    const pagination = result.pagination || {};
    state.eventPages = Number(pagination.total_pages) || 0;
    byId("events-count").textContent = `${numberFormat.format(Number(pagination.total_items) || 0)} events`;
    byId("events-page-label").textContent = items.length
      ? `Showing ${items.length} of ${numberFormat.format(Number(pagination.total_items) || 0)} events`
      : "No events match these filters";
    byId("events-page-number").textContent = `${state.eventPage} / ${state.eventPages || 1}`;
    byId("events-prev").disabled = state.eventPage <= 1;
    byId("events-next").disabled = state.eventPages === 0 || state.eventPage >= state.eventPages;

    if (!items.length) {
      showTableMessage(body, 5, "No security activity to display.");
      return;
    }
    body.replaceChildren();
    for (const event of items) {
      const row = document.createElement("tr");
      row.append(eventCell(event));
      const pathCell = makeCell(event.path, "path-cell");
      if (event.path) pathCell.title = String(event.path);
      row.append(pathCell);
      const severityCell = document.createElement("td");
      severityCell.append(severityBadge(event.severity));
      row.append(severityCell);
      const timeCell = makeCell(formatTimestamp(event.created_at), "time-cell");
      if (event.created_at) timeCell.title = String(event.created_at);
      row.append(timeCell);
      const reviewCell = document.createElement("td");
      const review = document.createElement("span");
      review.className = `review-badge ${event.suspicious ? "is-flagged" : "is-clear"}`;
      review.textContent = event.suspicious ? "Flagged" : "Clear";
      reviewCell.append(review);
      row.append(reviewCell);
      body.append(row);
    }
  }

  function renderFiles(result) {
    const body = byId("files-body");
    const items = Array.isArray(result.items) ? result.items : [];
    const pagination = result.pagination || {};
    state.filePages = Number(pagination.total_pages) || 0;
    byId("files-page-label").textContent = items.length
      ? `Showing ${items.length} of ${numberFormat.format(Number(pagination.total_items) || 0)} tracked files`
      : "No tracked files match this search";
    byId("files-page-number").textContent = `${state.filePage} / ${state.filePages || 1}`;
    byId("files-prev").disabled = state.filePage <= 1;
    byId("files-next").disabled = state.filePages === 0 || state.filePage >= state.filePages;

    if (!items.length) {
      showTableMessage(body, 5, "No file inventory records to display.");
      return;
    }
    body.replaceChildren();
    for (const file of items) {
      const row = document.createElement("tr");
      const pathCell = makeCell(file.path, "path-cell");
      if (file.path) pathCell.title = String(file.path);
      row.append(pathCell);

      const hashCell = document.createElement("td");
      hashCell.className = "hash-cell";
      const hash = typeof file.sha256 === "string" ? file.sha256 : "";
      hashCell.textContent = hash ? `${hash.slice(0, 13)}…${hash.slice(-8)}` : "Not available";
      if (hash) hashCell.title = hash;
      row.append(hashCell);
      row.append(makeCell(formatTimestamp(file.modified_at), "time-cell"));
      row.append(makeCell(formatTimestamp(file.last_scanned_at), "time-cell"));

      const statusCell = document.createElement("td");
      const present = file.status === "present" && file.is_present === true;
      const status = document.createElement("span");
      status.className = `file-status ${present ? "is-present" : "is-deleted"}`;
      status.textContent = present ? "Present" : "Deleted";
      statusCell.append(status);
      row.append(statusCell);
      body.append(row);
    }
  }

  function renderDistribution(containerId, entries, palette, emptyMessage) {
    const container = byId(containerId);
    const total = entries.reduce((sum, item) => sum + (Number(item.count) || 0), 0);
    if (!total) {
      showChartMessage(container, emptyMessage);
      return;
    }
    container.replaceChildren();
    const maximum = Math.max(...entries.map((item) => Number(item.count) || 0), 1);
    entries.forEach((item, index) => {
      const count = Number(item.count) || 0;
      const color = palette[item.label] || "#71839a";
      const row = document.createElement("div");
      row.className = "distribution-row";
      row.style.setProperty("--bar-color", color);
      const meta = document.createElement("div");
      meta.className = "distribution-meta";
      const label = document.createElement("span");
      label.className = "distribution-label";
      const dot = document.createElement("span");
      dot.className = "distribution-dot";
      dot.setAttribute("aria-hidden", "true");
      const text = document.createElement("span");
      text.textContent = String(item.label || "Unclassified").replaceAll("_", " ");
      label.append(dot, text);
      const value = document.createElement("span");
      value.className = "distribution-count";
      value.textContent = numberFormat.format(count);
      meta.append(label, value);
      const track = document.createElement("div");
      track.className = "distribution-track";
      track.setAttribute("role", "img");
      track.setAttribute("aria-label", `${item.label}: ${count} events`);
      const fill = document.createElement("div");
      fill.className = "distribution-fill";
      fill.style.width = `${(count / maximum) * 100}%`;
      track.append(fill);
      row.append(meta, track);
      container.append(row);
    });
  }

  function svgElement(name, attributes = {}) {
    const element = document.createElementNS("http://www.w3.org/2000/svg", name);
    for (const [key, value] of Object.entries(attributes)) element.setAttribute(key, String(value));
    return element;
  }

  function renderActivityTrend(entries) {
    const svg = byId("activity-trend-chart");
    const empty = byId("trend-empty");
    const total = entries.reduce((sum, item) => sum + (Number(item.count) || 0), 0);
    if (!total || !entries.length) {
      svg.hidden = true;
      empty.hidden = false;
      return;
    }
    svg.hidden = false;
    empty.hidden = true;
    svg.replaceChildren();
    const plot = { left: 31, right: 548, top: 14, bottom: 139 };
    const maximum = Math.max(...entries.map((item) => Number(item.count) || 0), 1);
    const points = entries.map((item, index) => ({
      x: plot.left + (entries.length === 1 ? 0 : (index * (plot.right - plot.left)) / (entries.length - 1)),
      y: plot.bottom - ((Number(item.count) || 0) / maximum) * (plot.bottom - plot.top),
      count: Number(item.count) || 0,
      date: item.date,
    }));

    const defs = svgElement("defs");
    const gradient = svgElement("linearGradient", { id: "trend-gradient", x1: "0", x2: "0", y1: "0", y2: "1" });
    gradient.append(
      svgElement("stop", { offset: "0%", "stop-color": "#35d9d0", "stop-opacity": ".22" }),
      svgElement("stop", { offset: "100%", "stop-color": "#35d9d0", "stop-opacity": "0" }),
    );
    defs.append(gradient);
    svg.append(defs);

    for (let tick = 0; tick <= 3; tick += 1) {
      const y = plot.bottom - (tick * (plot.bottom - plot.top)) / 3;
      const tickValue = Math.round((tick * maximum) / 3);
      svg.append(svgElement("line", { x1: plot.left, x2: plot.right, y1: y, y2: y, class: "trend-grid-line" }));
      const tickLabel = svgElement("text", { x: 22, y: y + 3, class: "trend-axis-label" });
      tickLabel.textContent = String(tickValue);
      svg.append(tickLabel);
    }

    const linePath = points.map((point, index) => `${index ? "L" : "M"}${point.x},${point.y}`).join(" ");
    const areaPath = `${linePath} L${plot.right},${plot.bottom} L${plot.left},${plot.bottom} Z`;
    svg.append(svgElement("path", { d: areaPath, class: "trend-area" }));
    svg.append(svgElement("path", { d: linePath, class: "trend-line" }));
    points.forEach((point) => {
      const circle = svgElement("circle", { cx: point.x, cy: point.y, r: 3.4, class: "trend-point" });
      const title = svgElement("title");
      title.textContent = `${point.date}: ${point.count} event${point.count === 1 ? "" : "s"}`;
      circle.append(title);
      svg.append(circle);
      const label = svgElement("text", { x: point.x, y: 166, class: "trend-label" });
      const parsed = new Date(`${point.date}T12:00:00Z`);
      label.textContent = Number.isNaN(parsed.getTime())
        ? point.date
        : new Intl.DateTimeFormat(undefined, { weekday: "short", timeZone: "UTC" }).format(parsed);
      svg.append(label);
    });
  }

  function renderSuspiciousActivity(activity) {
    const list = byId("suspicious-list");
    const events = Array.isArray(activity.recent_events) ? activity.recent_events : [];
    const count = activity.total;
    byId("suspicious-total").textContent = countText(count);
    if (!events.length) {
      list.replaceChildren();
      const empty = document.createElement("div");
      empty.className = "chart-empty suspicious-empty";
      empty.textContent = "No suspicious activity is flagged in the recorded events.";
      list.append(empty);
      return;
    }
    list.replaceChildren();
    for (const event of events) {
      const row = document.createElement("div");
      row.className = "suspicious-item";
      const main = document.createElement("div");
      main.className = "suspicious-item-main";
      const marker = document.createElement("span");
      marker.className = "suspicious-marker";
      marker.setAttribute("aria-hidden", "true");
      const path = document.createElement("span");
      path.className = "suspicious-path";
      path.textContent = event.path || "Path unavailable";
      if (event.path) path.title = String(event.path);
      main.append(marker, path);
      const meta = document.createElement("span");
      meta.className = "suspicious-meta";
      const severity = document.createElement("strong");
      severity.textContent = event.severity || "Unclassified";
      const time = document.createElement("span");
      time.textContent = formatTimestamp(event.created_at);
      meta.append(severity, time);
      row.append(main, meta);
      if (event.description) row.title = String(event.description);
      list.append(row);
    }
  }

  function renderAnalytics(data) {
    const summary = data.security_summary || {};
    const allowedStates = ["no_data", "critical", "review", "integrity", "clear"];
    const status = allowedStates.includes(summary.status) ? summary.status : "no_data";
    byId("security-summary-card").dataset.state = status;
    byId("summary-overline").textContent = status === "no_data" ? "AWAITING RECORDED ACTIVITY" : "BASED ON RECORDED EVENTS";
    byId("summary-headline").textContent = summary.headline || "Security summary unavailable";
    byId("summary-description").textContent = summary.description || "The analytics service returned no summary description.";
    byId("summary-symbol").textContent = ({ critical: "!", review: "⚑", integrity: "⌁", clear: "✓", no_data: "◌" })[status];

    const suspicious = data.suspicious_activity;
    const integrity = data.integrity_changes;
    byId("summary-suspicious-count").textContent = countText(suspicious.total);
    byId("summary-integrity-count").textContent = countText(integrity.total);
    byId("integrity-total").textContent = countText(integrity.total);
    byId("integrity-recent").textContent = countText(integrity.last_24_hours);
    byId("integrity-empty").hidden = !(typeof integrity.total === "number" && integrity.total === 0);
    renderDistribution("severity-chart", data.severity_distribution || [], {
      LOW: "#35d9d0", MEDIUM: "#f5b94c", HIGH: "#fb923c", CRITICAL: "#fb7185", Unclassified: "#71839a",
    }, "No severity analytics are available yet.");
    renderDistribution("event-type-chart", data.event_type_distribution || [], {
      created: "#35d9d0", modified: "#a78bfa", deleted: "#fb7185", renamed: "#f5b94c",
    }, "No event type analytics are available yet.");
    renderActivityTrend(data.activity_trend || []);
    renderSuspiciousActivity(suspicious);
  }

  function showAnalyticsError() {
    byId("security-summary-card").dataset.state = "no_data";
    byId("summary-headline").textContent = "Analytics are unavailable";
    byId("summary-description").textContent = "Could not load analytics from the event database.";
    byId("summary-suspicious-count").textContent = "—";
    byId("summary-integrity-count").textContent = "—";
    byId("integrity-total").textContent = "—";
    byId("integrity-recent").textContent = "—";
    byId("integrity-empty").hidden = true;
    showChartMessage(byId("severity-chart"), "Severity analytics could not be loaded.", true);
    showChartMessage(byId("event-type-chart"), "Event type analytics could not be loaded.", true);
    byId("activity-trend-chart").hidden = true;
    byId("trend-empty").hidden = false;
    byId("trend-empty").textContent = "Activity trend could not be loaded.";
    showChartMessage(byId("suspicious-list"), "Suspicious activity could not be loaded.", true);
  }

  async function loadStats() {
    const data = await requestJson("/api/dashboard/stats");
    if (typeof data.total_monitored_files !== "number" || typeof data.total_security_events !== "number") {
      throw new Error("Statistics response is incomplete.");
    }
    byId("stat-files").textContent = countText(data.total_monitored_files);
    byId("stat-events").textContent = countText(data.total_security_events);
    const severityCounts = data.counts_by_severity || {};
    byId("stat-high").textContent = countText(severityCounts.HIGH);
    byId("stat-critical").textContent = countText(severityCounts.CRITICAL);
  }

  async function loadAnalytics() {
    const data = await requestJson("/api/dashboard/analytics");
    if (!Array.isArray(data.severity_distribution)
      || !Array.isArray(data.event_type_distribution)
      || !Array.isArray(data.activity_trend)
      || !data.suspicious_activity
      || !Array.isArray(data.suspicious_activity.recent_events)
      || !Number.isInteger(data.suspicious_activity.total)
      || !data.integrity_changes
      || !Number.isInteger(data.integrity_changes.total)
      || !Number.isInteger(data.integrity_changes.last_24_hours)
      || !data.security_summary
      || typeof data.security_summary.headline !== "string"
      || typeof data.security_summary.description !== "string"
      || data.severity_distribution.some((item) => !Number.isInteger(item.count))
      || data.event_type_distribution.some((item) => !Number.isInteger(item.count))
      || data.activity_trend.some((item) => typeof item.date !== "string" || !Number.isInteger(item.count))) {
      throw new Error("Analytics response is incomplete.");
    }
    renderAnalytics(data);
  }

  async function loadStatus() {
    const data = await requestJson("/api/monitoring/status");
    const running = data.is_running === true && data.status === "running";
    const pill = byId("monitor-status");
    pill.className = `status-pill ${running ? "status-running" : "status-stopped"}`;
    pill.replaceChildren();
    const indicator = document.createElement("span");
    indicator.className = "status-indicator";
    const label = document.createElement("span");
    label.textContent = running ? "Monitoring active" : "Monitoring stopped";
    pill.append(indicator, label);
    byId("current-directory").textContent = running && data.directory ? data.directory : "No directory is being monitored";
    byId("current-directory").title = running && data.directory ? data.directory : "";
    byId("monitor-substatus").textContent = running ? "Observer is watching for file activity" : "Observer is stopped";
    byId("monitor-substatus").previousElementSibling.classList.toggle("is-live", running);
    byId("stop-button").disabled = !running;
    byId("start-button").disabled = running;
    if (running && data.directory && !byId("directory-input").value) {
      byId("directory-input").value = data.directory;
    }
  }

  function eventQuery() {
    const params = new URLSearchParams({ page: String(state.eventPage), per_page: String(pageSize) });
    for (const [id, key] of [["event-type-filter", "event_type"], ["severity-filter", "severity"], ["suspicious-filter", "suspicious"]]) {
      const value = byId(id).value;
      if (value) params.set(key, value);
    }
    return params;
  }

  function syncExportLink() {
    const params = eventQuery();
    params.delete("page");
    params.delete("per_page");
    const query = params.toString();
    byId("export-events").href = `/api/events/export.csv${query ? `?${query}` : ""}`;
  }

  async function loadEvents() {
    const requestId = ++state.eventRequest;
    const data = await requestJson(`/api/events?${eventQuery().toString()}`);
    if (requestId === state.eventRequest) renderEvents(data);
  }

  async function loadFiles() {
    const requestId = ++state.fileRequest;
    const params = new URLSearchParams({
      page: String(state.filePage),
      per_page: String(pageSize),
      status: "all",
    });
    const search = byId("file-search").value.trim();
    if (search) params.set("search", search);
    const data = await requestJson(`/api/files?${params.toString()}`);
    if (requestId === state.fileRequest) renderFiles(data);
  }

  async function refreshAll() {
    if (state.refreshing) return;
    state.refreshing = true;
    byId("refresh-button").disabled = true;
    const results = await Promise.allSettled([loadStats(), loadStatus(), loadEvents(), loadFiles(), loadAnalytics()]);
    const failed = results.filter((result) => result.status === "rejected");
    setConnection(failed.length === 0);
    if (failed.length) {
      const message = failed[0].reason?.message || "Some dashboard data could not be loaded.";
      setNotice(message);
      results.forEach((result, index) => {
        if (result.status === "rejected") {
          if (index === 2) showTableMessage(byId("events-body"), 5, "Events could not be loaded.", true);
          if (index === 3) showTableMessage(byId("files-body"), 5, "File inventory could not be loaded.", true);
          if (index === 4) showAnalyticsError();
        }
      });
    } else {
      setNotice();
      byId("last-updated").textContent = `Updated ${new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }).format(new Date())}`;
    }
    state.refreshing = false;
    byId("refresh-button").disabled = false;
  }

  async function runMonitorAction(action) {
    const startButton = byId("start-button");
    const stopButton = byId("stop-button");
    startButton.disabled = true;
    stopButton.disabled = true;
    setNotice();
    try {
      if (action === "start") {
        const directory = byId("directory-input").value.trim();
        if (!directory) {
          byId("directory-input").focus();
          throw new Error("Enter an existing directory path to start monitoring.");
        }
        await requestJson("/api/monitoring/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ directory }),
        });
        setNotice("Directory monitoring started.", "success");
      } else {
        await requestJson("/api/monitoring/stop", { method: "POST" });
        setNotice("Directory monitoring stopped.", "success");
      }
      await refreshAll();
    } catch (error) {
      setNotice(error.message || "The monitoring request failed.", "error");
      await loadStatus().catch(() => {});
    } finally {
      startButton.disabled = false;
      await loadStatus().catch(() => {});
    }
  }

  byId("refresh-button").addEventListener("click", refreshAll);
  byId("start-button").addEventListener("click", () => runMonitorAction("start"));
  byId("stop-button").addEventListener("click", () => runMonitorAction("stop"));
  byId("directory-input").addEventListener("keydown", (event) => {
    if (event.key === "Enter") runMonitorAction("start");
  });
  for (const id of ["event-type-filter", "severity-filter", "suspicious-filter"]) {
    byId(id).addEventListener("change", () => {
      state.eventPage = 1;
      syncExportLink();
      loadEvents().catch((error) => setNotice(error.message));
    });
  }
  byId("clear-event-filters").addEventListener("click", () => {
    byId("event-type-filter").value = "";
    byId("severity-filter").value = "";
    byId("suspicious-filter").value = "";
    state.eventPage = 1;
    syncExportLink();
    loadEvents().catch((error) => setNotice(error.message));
  });
  byId("events-prev").addEventListener("click", () => {
    if (state.eventPage > 1) {
      state.eventPage -= 1;
      loadEvents().catch((error) => setNotice(error.message));
    }
  });
  byId("events-next").addEventListener("click", () => {
    if (state.eventPage < state.eventPages) {
      state.eventPage += 1;
      loadEvents().catch((error) => setNotice(error.message));
    }
  });
  byId("files-prev").addEventListener("click", () => {
    if (state.filePage > 1) {
      state.filePage -= 1;
      loadFiles().catch((error) => setNotice(error.message));
    }
  });
  byId("files-next").addEventListener("click", () => {
    if (state.filePage < state.filePages) {
      state.filePage += 1;
      loadFiles().catch((error) => setNotice(error.message));
    }
  });
  byId("file-search").addEventListener("input", () => {
    window.clearTimeout(state.fileSearchTimer);
    state.fileSearchTimer = window.setTimeout(() => {
      state.filePage = 1;
      loadFiles().catch((error) => setNotice(error.message));
    }, 300);
  });
  byId("file-search").addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      window.clearTimeout(state.fileSearchTimer);
      state.filePage = 1;
      loadFiles().catch((error) => setNotice(error.message));
    }
  });

  refreshAll();
  window.setInterval(refreshAll, refreshIntervalMs);
})();
