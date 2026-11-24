import { escapeHtml } from "../../markdown.js";
import { apiFetch } from "../api.js";
import { els, state } from "../state.js";
import { formatDate } from "../ui.js";

function statusPillHtml(status) {
  const map = {
    online: { cls: "fleet-online", label: "Online" },
    silent: { cls: "fleet-silent", label: "Silent" },
    never_seen: { cls: "fleet-never", label: "Never Seen" },
    revoked: { cls: "fleet-revoked", label: "Revoked" },
  };
  const info = map[status] || map.never_seen;
  return `<span class="fleet-pill ${info.cls}"><span class="fleet-dot"></span>${info.label}</span>`;
}

function relativeTimeLabel(isoStr) {
  if (!isoStr) return "Chưa từng kết nối";
  const ts = new Date(isoStr).getTime();
  if (Number.isNaN(ts)) return "--";
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return `${diffSec}s trước`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} phút trước`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} giờ trước`;
  return formatDate(isoStr);
}

export async function loadAgents(onJumpAgentLogs) {
  if (!state.token) return;
  const agents = await apiFetch("/api/v1/agents");
  state.agents = agents;

  const online = agents.filter((a) => a.status === "online").length;
  const silent = agents.filter((a) => a.status === "silent").length;
  const never = agents.filter((a) => a.status === "never_seen").length;
  const revoked = agents.filter((a) => a.status === "revoked").length;
  const totalEvents = agents.reduce((acc, a) => acc + (a.total_events || 0), 0);
  const events1h = agents.reduce((acc, a) => acc + (a.events_last_hour || 0), 0);

  els.navBadgeAgents.textContent = String(online);
  els.fleetKpiTotal.textContent = String(agents.length);
  els.fleetKpiNever.textContent = `${never} chưa gửi dữ liệu`;
  els.fleetKpiOnline.textContent = String(online);
  els.fleetKpiSilent.textContent = String(silent);
  els.fleetKpiRevoked.textContent = `${revoked} đã thu hồi khóa`;
  els.fleetKpiEvents.textContent = totalEvents.toLocaleString();
  els.fleetKpiEvents1h.textContent = `${events1h.toLocaleString()} events trong 1 giờ qua`;

  if (!agents.length) {
    els.agentsTableBody.innerHTML = '<tr><td colspan="10" class="empty-cell">Chưa có Agent nào được đăng ký.</td></tr>';
    return;
  }

  els.agentsTableBody.innerHTML = agents
    .map(
      (ag) => `
      <tr>
        <td>${statusPillHtml(ag.status)}</td>
        <td class="mono"><strong>${escapeHtml(ag.id)}</strong></td>
        <td>${escapeHtml(ag.hostname || "--")}</td>
        <td class="mono">${escapeHtml((ag.ip_addresses || []).join(", ") || "--")}</td>
        <td class="mono">${escapeHtml(ag.agent_version || "--")}</td>
        <td>
          ${
            (ag.datasets || []).length
              ? ag.datasets.map((d) => `<span class="tag-pill">${escapeHtml(d)}</span>`).join(" ")
              : '<span class="panel-hint">--</span>'
          }
        </td>
        <td class="mono"><strong>${(ag.total_events || 0).toLocaleString()}</strong></td>
        <td class="mono">${(ag.events_last_hour || 0).toLocaleString()}</td>
        <td title="${escapeHtml(formatDate(ag.last_seen))}">${escapeHtml(relativeTimeLabel(ag.last_seen))}</td>
        <td>
          <button type="button" class="link-btn jump-agent-logs-btn" data-agent-id="${escapeHtml(ag.id)}">Xem Log →</button>
        </td>
      </tr>
    `
    )
    .join("");

  els.agentsTableBody.querySelectorAll(".jump-agent-logs-btn").forEach((btn) => {
    btn.addEventListener("click", () => onJumpAgentLogs(btn.dataset.agentId));
  });
}
