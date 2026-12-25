(() => {
  const configNode = document.getElementById('live-config');
  if (!configNode) return;
  const config = JSON.parse(configNode.textContent || '{}');
  const eventBody = document.getElementById('event-table-body');
  const alertList = document.getElementById('alert-list');
  const canvas = document.getElementById('failed-chart');
  const ctx = canvas?.getContext('2d');

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (char) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
  }
  function drawChart(rows) {
    if (!ctx || !canvas) return;
    const width = canvas.width, height = canvas.height;
    ctx.clearRect(0, 0, width, height);
    const pad = {left: 42, right: 18, top: 18, bottom: 34};
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;
    const max = Math.max(4, ...rows.map((r) => r.count));
    ctx.strokeStyle = '#e9edf3'; ctx.lineWidth = 1; ctx.fillStyle = '#8792a3';
    ctx.font = '11px DM Sans, Arial';
    for (let i = 0; i <= 4; i++) {
      const y = pad.top + plotH * i / 4;
      ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(width - pad.right, y); ctx.stroke();
      ctx.fillText(String(Math.round(max * (4 - i) / 4)), 10, y + 4);
    }
    const step = plotW / Math.max(1, rows.length);
    rows.forEach((row, i) => {
      const barW = Math.min(42, step * .48);
      const barH = plotH * row.count / max;
      const x = pad.left + i * step + (step - barW) / 2;
      const y = pad.top + plotH - barH;
      ctx.fillStyle = '#3979e8';
      ctx.beginPath();
      ctx.roundRect(x, y, barW, Math.max(2, barH), 5);
      ctx.fill();
      ctx.fillStyle = '#8792a3';
      ctx.textAlign = 'center';
      ctx.fillText(row.date, x + barW / 2, height - 11);
    });
    ctx.textAlign = 'start';
  }
  function renderEvents(events) {
    if (!eventBody) return;
    eventBody.innerHTML = events.map((event) => {
      const result = event.blocked ? '<span class="result-pill result-blocked">Blocked</span>' : (event.successful ? '<span class="result-pill result-ok">Success</span>' : (event.reason === 'Awaiting OTP verification' ? '<span class="result-pill result-failed">Pending OTP</span>' : '<span class="result-pill result-failed">Failed</span>'));
      return `<tr><td>${escapeHtml(event.time)}</td><td>${escapeHtml(event.username)}</td><td class="mono">${escapeHtml(event.ip)}</td><td>${escapeHtml(event.location)}</td><td>${result}</td><td><span class="risk-pill risk-${escapeHtml(event.risk)}">${escapeHtml(event.risk)} </span></td><td>${event.ip !== 'Unavailable' ? `<form method="post" action="/security-admin/block-ip/" class="inline-form"><input type="hidden" name="csrfmiddlewaretoken" value="${escapeHtml(document.querySelector('[name=csrfmiddlewaretoken]')?.value || '')}"><input type="hidden" name="ip_address" value="${escapeHtml(event.ip)}"><input type="hidden" name="reason" value="Blocked from security dashboard"><button class="mini-button" type="submit">Block IP</button></form>` : '-'}</td></tr>`;
    }).join('');
  }
  function renderAlerts(alerts) {
    if (!alertList) return;
    alertList.innerHTML = alerts.map((alert) => `<article class="event-item severity-${escapeHtml(alert.severity)}"><div class="event-top"><b>${escapeHtml(alert.kind)}</b><time>${escapeHtml(alert.time)}</time></div><p>${escapeHtml(alert.message)}</p><small>Email: ${escapeHtml(alert.email_status)}</small></article>`).join('') || '<div class="empty-cell">No security alerts recorded.</div>';
  }
  async function refresh() {
    try {
      const response = await fetch(config.url, {credentials: 'same-origin', headers: {'X-Requested-With': 'XMLHttpRequest'}});
      if (response.status === 401 || response.redirected) { if (response.redirected) window.location.assign(response.url); return; }
      if (!response.ok) return;
      const data = await response.json();
      renderEvents(data.events || []);
      renderAlerts(data.alerts || []);
      drawChart(data.failed_counts || []);
    } catch (_) { /* keep the last rendered dashboard state */ }
  }
  try {
    const initial = JSON.parse(document.getElementById('failed-counts-data')?.textContent || '[]');
    drawChart(initial);
  } catch (_) {}
  window.setInterval(refresh, 8000);
})();
