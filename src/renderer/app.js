'use strict';

const ALL_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

const state = {
  config: null,
  flows: [],
  selectedId: null,
  detail: null,
  filter: { q: '', method: '', status: '' },
};

const $ = (id) => document.getElementById(id);

/* ---------------- 工具 ---------------- */

let toastTimer = null;
function toast(msg, kind = '') {
  const el = $('toast');
  el.textContent = msg;
  el.className = `toast ${kind}`;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, kind === 'err' ? 8000 : 3500);
}

function fmtBytes(n) {
  if (!n) return '0 B';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function fmtTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString('zh-CN', { hour12: false });
}

function statusClass(status, error) {
  if (error || !status) return 's-0';
  return `s-${String(status)[0]}`;
}

function splitUrl(url) {
  try {
    const u = new URL(url);
    return { host: u.host, path: u.pathname + u.search };
  } catch {
    return { host: '', path: url };
  }
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

/* ---------------- 启动 ---------------- */

async function boot() {
  const { config } = await window.ec.getConfig();
  state.config = config;
  fillForm(config);
  renderStatus(await window.ec.proxyStatus());
  await loadFlows();

  window.ec.on('flow:new', () => {
    scheduleReload();
  });
  window.ec.on('flows:cleared', () => {
    state.flows = [];
    renderTable([]);
    renderStats({ total: 0, bytes: 0 });
  });
  window.ec.on('proxy:status', (s) => renderStatus(s));
}

let reloadTimer = null;
function scheduleReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(loadFlows, 250);
}

/* ---------------- 规则表单 ---------------- */

function fillForm(config) {
  const r = config.rules || {};
  $('portInput').value = config.port;
  $('hostsInput').value = (r.hosts || []).join('\n');
  $('includeInput').value = (r.urlInclude || []).join('\n');
  $('excludeInput').value = (r.urlExclude || []).join('\n');
  $('saveBodyInput').checked = r.saveBody !== false;
  $('redactInput').checked = r.redact !== false;
  $('maxBodyInput').value = r.maxBodyBytes || 262144;
  $('redactKeysInput').value = (config.redactKeys || []).join('\n');

  const chips = $('methodChips');
  chips.innerHTML = '';
  for (const m of ALL_METHODS) {
    const chip = document.createElement('span');
    chip.className = 'chip' + ((r.methods || []).includes(m) ? ' on' : '');
    chip.textContent = m;
    chip.onclick = () => chip.classList.toggle('on');
    chips.appendChild(chip);
  }
}

function readForm() {
  const methods = [...document.querySelectorAll('#methodChips .chip.on')].map((c) => c.textContent);
  return {
    port: Number($('portInput').value) || 8899,
    rules: {
      enabled: true,
      hosts: splitLines($('hostsInput').value),
      urlInclude: splitLines($('includeInput').value),
      urlExclude: splitLines($('excludeInput').value),
      methods,
      saveBody: $('saveBodyInput').checked,
      redact: $('redactInput').checked,
      maxBodyBytes: Number($('maxBodyInput').value) || 262144,
    },
    redactKeys: splitLines($('redactKeysInput').value),
  };
}

function splitLines(v) {
  return String(v || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
}

async function saveRules() {
  try {
    const res = await window.ec.setConfig(readForm());
    state.config = res.config;
    toast('规则已保存，立即生效。', 'ok');
    await window.ec.proxyStatus();
  } catch (err) {
    toast(`保存失败：${err.message}`, 'err');
  }
}

/* ---------------- 代理状态 ---------------- */

function renderStatus(s) {
  if (!s) return;
  const pill = $('statusPill');
  const btn = $('toggleBtn');
  if (s.running) {
    pill.className = 'status-pill running';
    $('statusText').textContent = '代理运行中';
    $('statusMeta').textContent = `127.0.0.1:${s.port}`;
    btn.textContent = '停止代理';
    btn.classList.remove('primary');
  } else {
    pill.className = s.error ? 'status-pill error' : 'status-pill';
    $('statusText').textContent = s.error ? '启动失败' : '未启动';
    $('statusMeta').textContent = s.error || '';
    btn.textContent = '启动代理';
    btn.classList.add('primary');
  }
  $('installCaBtn').disabled = !s.caReady;
}

/* ---------------- 列表 ---------------- */

async function loadFlows() {
  const q = state.filter;
  const res = await window.ec.listFlows({ ...q, limit: 500 });
  state.flows = res.items;
  renderTable(res.items);
  renderStats(await window.ec.stats());
}

function renderStats(stats) {
  $('statsText').textContent = `${stats.total} 条 · ${fmtBytes(stats.bytes)}`;
}

function renderTable(items) {
  const body = $('flowBody');
  if (!items.length) {
    body.innerHTML = '<tr class="empty"><td colspan="7">还没有抓到的请求。启动代理后让目标客户端走代理即可。</td></tr>';
    return;
  }
  const rows = items.slice().reverse().map((f) => {
    const { host, path } = splitUrl(f.url);
    return `<tr data-id="${f.id}" class="${f.id === state.selectedId ? 'selected' : ''}">
      <td class="cell-mono cell-dim">${escapeHtml(fmtTime(f.ts))}</td>
      <td class="cell-mono m ${escapeHtml(f.method)}">${escapeHtml(f.method)}</td>
      <td class="cell-mono s ${statusClass(f.status, f.error)}">${escapeHtml(f.error ? 'ERR' : (f.status || '-'))}</td>
      <td class="cell-mono cell-dim">${escapeHtml(host)}</td>
      <td class="cell-mono cell-path" title="${escapeHtml(f.url)}">${escapeHtml(path)}</td>
      <td class="cell-mono cell-dim">${escapeHtml(fmtBytes(f.respSize))}</td>
      <td class="cell-mono cell-dim">${f.durationMs != null ? escapeHtml(f.durationMs + 'ms') : ''}</td>
    </tr>`;
  });
  body.innerHTML = rows.join('');
  body.querySelectorAll('tr[data-id]').forEach((tr) => {
    tr.onclick = () => selectFlow(Number(tr.dataset.id));
  });
}

/* ---------------- 详情 ---------------- */

async function selectFlow(id) {
  state.selectedId = id;
  const flow = await window.ec.getFlow(id);
  state.detail = flow;
  if (!flow) return;
  renderDetail(flow);
  document.querySelectorAll('#flowBody tr').forEach((tr) => {
    tr.classList.toggle('selected', Number(tr.dataset.id) === id);
  });
}

function renderDetail(f) {
  $('detailEmpty').hidden = true;
  $('detailBody').hidden = false;

  $('dMethod').textContent = f.method;
  $('dMethod').className = `method-badge m ${f.method}`;
  $('dStatus').textContent = f.error ? 'ERR' : (f.status || '-');
  $('dStatus').className = `status-badge ${statusClass(f.status, f.error)}`;
  $('dUrl').textContent = f.url;

  const bits = [
    f.httpVersion,
    f.statusText,
    f.durationMs != null ? `耗时 ${f.durationMs}ms` : null,
    `请求 ${fmtBytes(f.reqSize)}`,
    `响应 ${fmtBytes(f.respSize)}`,
    f.redacted ? '已脱敏' : null,
    f.error ? `错误 ${f.error}` : null,
  ].filter(Boolean);
  $('dMeta').textContent = bits.join('  ·  ');

  $('vOverview').innerHTML = `<dl class="kv">
    <dt>主机</dt><dd>${escapeHtml(f.host || '')}</dd>
    <dt>路径</dt><dd>${escapeHtml(f.path || '')}</dd>
    <dt>请求类型</dt><dd>${escapeHtml(f.reqContentType || '-')}</dd>
    <dt>响应类型</dt><dd>${escapeHtml(f.respContentType || '-')}</dd>
    <dt>时间</dt><dd>${escapeHtml(new Date(f.ts).toLocaleString('zh-CN', { hour12: false }))}</dd>
  </dl>`;

  $('vReqHeaders').innerHTML = headersHtml(f.reqHeaders);
  $('vRespHeaders').innerHTML = headersHtml(f.respHeaders);
  $('vReqBody').innerHTML = f.reqBody ? `<pre class="body">${escapeHtml(f.reqBody)}</pre>` : '<div class="hint">（无请求体）</div>';
  $('vRespBody').innerHTML = f.respBody ? `<pre class="body">${escapeHtml(f.respBody)}</pre>` : '<div class="hint">（无响应体）</div>';
}

function headersHtml(h) {
  const entries = Object.entries(h || {});
  if (!entries.length) return '<div class="hint">（无）</div>';
  return `<dl class="kv">${entries.map(([k, v]) =>
    `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join('')}</dl>`;
}

function buildCurl(f) {
  const parts = [`curl -X ${f.method} '${f.url}'`];
  for (const [k, v] of Object.entries(f.reqHeaders || {})) {
    if (/^(host|content-length|connection|:)/i.test(k)) continue;
    parts.push(`  -H '${k}: ${v}'`);
  }
  if (f.reqBody) {
    parts.push(`  --data-raw '${f.reqBody.replace(/'/g, "'\\''")}'`);
  }
  return parts.join(' \\\n');
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${label}已复制到剪贴板`, 'ok');
  } catch {
    toast('复制失败，请手动选择。', 'err');
  }
}

/* ---------------- 事件绑定 ---------------- */

function bind() {
  $('toggleBtn').onclick = async () => {
    const running = (await window.ec.proxyStatus()).running;
    try {
      const s = running ? await window.ec.stopProxy() : await window.ec.startProxy();
      renderStatus(s);
      toast(running ? '代理已停止。' : `代理已启动：127.0.0.1:${s.port}`, 'ok');
    } catch (err) {
      toast(`操作失败：${err.message}`, 'err');
    }
  };

  $('installCaBtn').onclick = async () => {
    toast('正在请求管理员权限，请在 UAC 弹窗中允许…');
    const r = await window.ec.installCa();
    toast(r.ok ? (r.message || 'CA 已导入系统受信任根证书库。') : r.message, r.ok ? 'ok' : 'err');
    renderStatus(await window.ec.proxyStatus());
  };

  $('revealCaBtn').onclick = async () => {
    const r = await window.ec.revealCa();
    if (!r.ok) toast('CA 尚未生成，请先启动代理并访问一次 HTTPS 站点。', 'err');
  };

  $('saveRulesBtn').onclick = saveRules;

  $('exportSettingsBtn').onclick = async () => {
    try {
      const r = await window.ec.exportSettings();
      if (r.ok) toast(`设置已导出：${r.path}`, 'ok');
      else if (!r.canceled) toast(`导出失败：${r.message || '未知错误'}`, 'err');
    } catch (err) {
      toast(`导出失败：${err.message}`, 'err');
    }
  };

  $('importSettingsBtn').onclick = async () => {
    if (!window.confirm('导入将用 YAML 文件中的内容替换当前全部设置，确定继续？')) return;
    try {
      const r = await window.ec.importSettings();
      if (r.ok) {
        state.config = r.config;
        fillForm(r.config);
        toast(`设置已导入：${r.path}\n端口等改动将在重启代理后生效。`, 'ok');
      } else if (!r.canceled) {
        toast(`导入失败：${r.message || '未知错误'}`, 'err');
      }
    } catch (err) {
      toast(`导入失败：${err.message}`, 'err');
    }
  };

  $('exportJsonlBtn').onclick = async () => {
    const r = await window.ec.exportFlows('jsonl');
    if (r.ok) toast(`已导出：${r.path}`, 'ok');
  };
  $('openOutBtn').onclick = async () => {
    if (state.config && state.config.outputDir) await window.ec.openPath(state.config.outputDir);
  };
  $('exportHarBtn').onclick = async () => {
    const r = await window.ec.exportFlows('har');
    if (r.ok) toast(`已导出：${r.path}`, 'ok');
  };
  $('clearBtn').onclick = async () => {
    await window.ec.clearFlows();
    state.flows = [];
    renderTable([]);
    renderStats({ total: 0, bytes: 0 });
  };

  let searchTimer = null;
  $('searchInput').oninput = (e) => {
    clearTimeout(searchTimer);
    state.filter.q = e.target.value.trim();
    searchTimer = setTimeout(loadFlows, 200);
  };
  $('methodFilter').onchange = (e) => { state.filter.method = e.target.value; loadFlows(); };
  $('statusFilter').onchange = (e) => { state.filter.status = e.target.value; loadFlows(); };

  document.querySelectorAll('.tab').forEach((tab) => {
    tab.onclick = () => {
      document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
      document.querySelectorAll('.panel-view').forEach((v) => v.classList.remove('active'));
      tab.classList.add('active');
      const view = document.querySelector(`.panel-view[data-view="${tab.dataset.tab}"]`);
      if (view) view.classList.add('active');
    };
  });

  $('detailCloseBtn').onclick = () => {
    $('detailBody').hidden = true;
    $('detailEmpty').hidden = false;
    state.selectedId = null;
  };
  $('copyCurlBtn').onclick = () => state.detail && copy(buildCurl(state.detail), 'cURL');
  $('copyUrlBtn').onclick = () => state.detail && copy(state.detail.url, 'URL');
}

bind();
boot().catch((err) => toast(`初始化失败：${err.message}`, 'err'));
