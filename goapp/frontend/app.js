'use strict';

const ALL_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
const KNOWN_METHODS = ALL_METHODS.concat(['WS']);
const PAGE_SIZE = 200;
const UPLOAD_RECORDS_PAGE_SIZE = 50;

const state = {
  config: null,
  logDir: '',
  flows: [],
  selectedId: null,
  detail: null,
  filter: { q: '', methods: [], other: false, status: '' },
  page: 0,
  listTotal: 0,
  status: null,
  upload: null,
  uploadRecords: [],
  uploadRecordsPage: 1,
  uploadRecordsTotal: 0,
  uploadRecordsTotalPages: 1,
  webhook: null,
};

const $ = (id) => document.getElementById(id);

function isWindows() {
  if (state.status && /windows/i.test(state.status.platform || '')) return true;
  return /Win/i.test(navigator.platform || navigator.userAgent || '');
}

// 后端报告的是真实路径，已经使用平台分隔符。
// 仅在 status 尚未到达时构建回退路径。
function caPemPath() {
  if (state.status && state.status.caPath) return state.status.caPath;
  const dir = state.config && state.config.sslCaDir;
  if (!dir) return '';
  const sep = isWindows() ? '\\' : '/';
  return `${dir.replace(/[\\/]+$/, '')}${sep}certs${sep}ca.pem`;
}

function caCerPath() {
  if (state.status && state.status.caCerPath) return state.status.caCerPath;
  const pem = caPemPath();
  return pem ? pem.replace(/\.pem$/i, '.cer') : '';
}

/* ---------------- Go 桥接 ---------------- */

function bindBridge() {
  const call = (name, ...args) => {
    if (!window.mygo || typeof window.mygo.call !== 'function') {
      return Promise.reject(new Error('MyGo 运行时尚未就绪'));
    }
    return window.mygo.call(`Recorder.${name}`, ...args);
  };
  return {
    getConfig: () => call('GetConfig'),
    setConfig: (patch) => call('SetConfig', patch),
    exportSettings: () => call('ExportSettings'),
    importSettings: () => call('ImportSettings'),
    chooseCADir: () => call('ChooseCADir'),
    startProxy: () => call('StartProxy'),
    stopProxy: () => call('StopProxy'),
    proxyStatus: () => call('ProxyStatus'),
    setSystemProxy: (on) => call('SetSystemProxy', on),
    installCa: () => call('InstallCA'),
    revealCa: () => call('RevealCA'),
    openLogs: () => call('OpenLogs'),
    openOutputDir: () => call('OpenOutputDir'),
    seedMockFlows: (n) => call('SeedMockFlows', n),
    listFlows: (q) => call('ListFlows', q),
    getFlow: (id) => call('GetFlow', id),
    stats: () => call('Stats'),
    clearFlows: () => call('ClearFlows'),
    exportFlows: (format) => call('ExportFlows', format),
    openPath: (p) => call('OpenPath', p),
    openExternal: (u) => call('OpenExternal', u),
    networkInfo: () => call('NetworkInfo'),
    uploadStatus: () => call('UploadStatus'),
    uploadRecords: (page, pageSize) => call('UploadRecords', page, pageSize),
    clearUploadRecord: (id) => call('ClearUploadRecord', id),
    clearUploadRecords: () => call('ClearUploadRecords'),
    uploadNow: () => call('UploadNow'),
    webhookStatus: () => call('WebhookStatus'),
    on: (event, handler) => (window.mygo ? window.mygo.on(event, handler) : () => {}),
  };
}

const ec = bindBridge();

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

function fmtDateTime(ts) {
  const d = new Date(ts);
  return d.toLocaleString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  });
}

function fmtDuration(ms) {
  if (ms === null || ms === undefined || ms === '' || !Number.isFinite(Number(ms))) return '—';
  const n = Math.max(0, Number(ms));
  if (n < 1000) return `${Math.round(n)} ms`;
  return `${Math.max(1, Math.round(n / 1000))} s`;
}

function fmtCountdown(ms) {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const mm = String(m).padStart(2, '0');
  const ss = String(s).padStart(2, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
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

function splitLines(v) {
  return String(v || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
}

// 路径可能包含逗号，按用户约定一行一个路径。
function splitPathLines(v) {
  return String(v || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

/* ---------------- 启动 ---------------- */

function waitForBridge(timeoutMs = 5000) {
  if (window.mygo && typeof window.mygo.call === 'function') return Promise.resolve(true);
  return new Promise((resolve) => {
    const started = Date.now();
    const timer = setInterval(() => {
      if (window.mygo && typeof window.mygo.call === 'function') {
        clearInterval(timer);
        resolve(true);
      } else if (Date.now() - started > timeoutMs) {
        clearInterval(timer);
        resolve(false);
      }
    }, 50);
  });
}

async function boot() {
  if (!(await waitForBridge())) {
    toast('MyGo 运行时未就绪，请重启应用。', 'err');
    return;
  }
  const { config, logDir } = await ec.getConfig();
  state.config = config;
  state.logDir = logDir || '';
  fillForm(config);
  await refreshStatus();
  await refreshUploadStatus();
  await refreshWebhookStatus();
  await loadFlows();

  ec.on('flow:new', onFlow);
  ec.on('flows:cleared', () => {
    state.flows = [];
    state.listTotal = 0;
    state.page = 0;
    renderTable([]);
    renderPager(0);
    closeDetail();
    refreshStats();
  });
  ec.on('proxy:status', (s) => renderStatus(s));
  ec.on('upload:status', (st) => {
    renderUploadStatus(st);
    if (!$('uploadLogsModal').hidden) refreshUploadLogs();
  });
  ec.on('webhook:status', (st) => renderWebhookStatus(st));

  // 倒计时在本地每秒刷新，不额外调用后端。
  setInterval(() => {
    if (!$('settingsPage').hidden) renderUploadMetrics();
  }, 1000);
}

async function refreshUploadStatus() {
  try {
    renderUploadStatus(await ec.uploadStatus());
  } catch {
    // status 只是提示信息；刷新失败不能让页面崩溃。
  }
}

async function refreshWebhookStatus() {
  try {
    renderWebhookStatus(await ec.webhookStatus());
  } catch {
    // status 只是提示信息；刷新失败不能让页面崩溃。
  }
}

async function refreshStatus() {
  renderStatus(await ec.proxyStatus());
  return state.status;
}

function onFlow(f) {
  if (isFiltering()) {
    scheduleReload();
    return;
  }
  // 旧页面中可见窗口保持不动；只有第一页是流式的。
  if (state.page === 0) {
    const known = state.flows.some((x) => x.id === f.id);
    upsertFlow(f);
    if (!known) {
      state.listTotal += 1;
      renderPager(state.listTotal);
    }
  }
  scheduleStats();
  if (f.id === state.selectedId) {
    scheduleDetailRefresh();
  }
}

let reloadTimer = null;
function scheduleReload() {
  clearTimeout(reloadTimer);
  reloadTimer = setTimeout(loadFlows, 250);
}

let statsTimer = null;
function scheduleStats() {
  clearTimeout(statsTimer);
  statsTimer = setTimeout(refreshStats, 300);
}

let detailTimer = null;
function scheduleDetailRefresh() {
  clearTimeout(detailTimer);
  detailTimer = setTimeout(() => {
    if (state.selectedId != null) selectFlow(state.selectedId, true);
  }, 250);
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
  $('lanInput').checked = config.listenHost === '0.0.0.0';
  $('socksInput').checked = !!config.socksEnabled;
  $('sysProxyAutoInput').checked = !!config.systemProxyOnStart;
  $('caServerInput').checked = config.caServerEnabled !== false;
  $('quitKeepInput').checked = config.quitKeepsRunning !== false;
  $('caPathText').textContent = caPemPath() || '—';
  $('caCerPathText').textContent = caCerPath() || '—';
  $('logDirText').textContent = state.logDir || '—';

  const up = config.upload || {};
  $('uploadEnabledInput').checked = !!up.enabled;
  $('uploadUrlInput').value = up.url || '';
  $('uploadTokenInput').value = up.token || '';
  $('uploadIntervalInput').value = up.intervalMinutes || 5;
  $('uploadSizeInput').value = up.sizeMB || 10;
  $('uploadTimeoutInput').value = up.timeoutSeconds || 300;
  $('uploadIncludePathsInput').value = (up.includePaths || []).join('\n');

  const uploadMethods = Array.isArray(up.methods) ? up.methods : KNOWN_METHODS;
  const uploadChips = $('uploadMethodChips');
  uploadChips.innerHTML = '';
  for (const m of KNOWN_METHODS) {
    const chip = document.createElement('span');
    chip.className = 'chip' + (uploadMethods.includes(m) ? ' on' : '');
    chip.textContent = m;
    chip.onclick = () => chip.classList.toggle('on');
    uploadChips.appendChild(chip);
  }

  const hook = config.webhook || {};
  $('webhookEnabledInput').checked = !!hook.enabled;
  $('webhookUrlInput').value = hook.url || '';
  $('webhookTokenInput').value = hook.token || '';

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

async function saveConfig(patch, okMessage) {
  try {
    const res = await ec.setConfig(patch);
    state.config = res.config;
    $('portInput').value = res.config.port;
    if (okMessage) toast(okMessage, 'ok');
    await refreshStatus();
    return res.config;
  } catch (err) {
    toast(`保存失败：${err.message}`, 'err');
    throw err;
  }
}

async function saveRules() {
  await saveConfig(readForm(), '规则已保存，立即生效。');
  fillForm(state.config);
}

/* ---------------- 日志上报 ---------------- */

function readUpload() {
  return {
    enabled: $('uploadEnabledInput').checked,
    url: $('uploadUrlInput').value.trim(),
    token: $('uploadTokenInput').value.trim(),
    intervalMinutes: Math.max(1, Number($('uploadIntervalInput').value) || 5),
    sizeMB: Math.max(1, Number($('uploadSizeInput').value) || 10),
    methods: [...document.querySelectorAll('#uploadMethodChips .chip.on')].map((c) => c.textContent),
    includePaths: splitPathLines($('uploadIncludePathsInput').value),
    timeoutSeconds: Math.max(1, Number($('uploadTimeoutInput').value) || 300),
  };
}

async function saveUpload() {
  const upload = readUpload();
  if (upload.enabled && !upload.url) {
    toast('启用上报前需要填写上报地址。', 'err');
    return;
  }
  if (upload.enabled && upload.methods.length === 0) {
    toast('启用上报前至少选择一种请求方法。', 'err');
    return;
  }
  await saveConfig({ upload }, '上报设置已保存。');
  fillForm(state.config);
  renderUploadMetrics();
  refreshUploadStatus();
}

function currentUploadConfig() {
  return (state.config && state.config.upload) || {};
}

function renderUploadStatus(st) {
  const el = $('uploadStatusText');
  state.upload = st || null;
  if (!st || !st.enabled) {
    el.className = 'status-line';
    el.textContent = '未启用日志上报。';
    renderUploadMetrics();
    return;
  }
  const bits = [];
  bits.push(st.pendingFiles
    ? `待上报 ${st.pendingFiles} 个文件 · ${fmtBytes(st.pendingBytes)}`
    : '暂无待上报日志');
  if (st.uploading || st.uploadingFiles > 0) {
    bits.push(st.uploadingFiles
      ? `正在上报 ${st.uploadingFiles} 个文件`
      : '正在上报…');
  }
  if (st.lastAt) {
    bits.push(`最近 ${fmtTime(st.lastAt)} ${st.lastOk ? '成功' : '失败'}`);
  }
  let text = bits.join(' · ');
  if (st.message) text += `（${st.message}）`;
  el.className = 'status-line' + (st.lastAt && !st.lastOk ? ' err' : '');
  el.textContent = text;
  renderUploadMetrics();
}

function renderUploadMetrics() {
  const st = state.upload;
  const cfg = currentUploadConfig();
  const pendingFiles = st ? (st.pendingFiles || 0) : 0;
  const pendingBytes = st ? (st.pendingBytes || 0) : 0;
  const sizeMB = Math.max(1, Number(cfg.sizeMB) || 10);
  const interval = Math.max(1, Number(cfg.intervalMinutes) || 5);
  const enabled = !!(st && st.enabled);
  const url = (st && st.url) || cfg.url || '';

  const recordCount = st ? (st.recordCount || 0) : 0;
  const countEl = $('uploadLogsCount');
  if (countEl) {
    countEl.textContent = recordCount > 99 ? '99+' : String(recordCount);
    countEl.hidden = recordCount === 0;
  }

  $('uploadSizeNow').textContent = fmtBytes(pendingBytes);
  $('uploadSizeSub').textContent = `${pendingFiles} 个待上报文件 · 阈值 ${sizeMB} MB`;

  const cd = $('uploadCountdown');
  const sub = $('uploadCountdownSub');
  const metric = cd.closest('.upload-metric');
  if (metric) metric.classList.remove('hot');

  if (!enabled) {
    cd.textContent = '--:--';
    sub.textContent = '未启用自动上报';
    return;
  }
  if (!url) {
    cd.textContent = '--:--';
    sub.textContent = '未填写上报地址';
    return;
  }
  if (pendingFiles > 0 && pendingBytes >= sizeMB * 1024 * 1024) {
    cd.textContent = '≤15 秒';
    sub.textContent = `已达到 ${sizeMB} MB 大小阈值，等待后台检查`;
    if (metric) metric.classList.add('hot');
    return;
  }
  if (!st || !st.nextAt) {
    cd.textContent = '--:--';
    sub.textContent = `每 ${interval} 分钟触发 · 等待上传器状态`;
    return;
  }
  const remain = st.nextAt - Date.now();
  if (remain <= 0) {
    if (pendingFiles === 0) {
      cd.textContent = '等待日志';
      sub.textContent = `每 ${interval} 分钟检查 · 当前没有待上报日志`;
    } else {
      cd.textContent = '即将上报';
      sub.textContent = `每 ${interval} 分钟触发 · 后台将在 15 秒内检查`;
      if (metric) metric.classList.add('hot');
    }
  } else {
    cd.textContent = fmtCountdown(remain);
    sub.textContent = `每 ${interval} 分钟触发 · 预计 ${fmtTime(st.nextAt)}`;
  }
}

let uploadLogsSeq = 0;

function openUploadLogs() {
  state.uploadRecordsPage = 1;
  $('uploadLogsModal').hidden = false;
  $('uploadLogsSummary').textContent = '正在读取上报记录…';
  $('uploadLogsBody').innerHTML = '<div class="modal-loading">加载中…</div>';
  $('uploadLogsClearAllBtn').disabled = true;
  $('uploadLogsPrevBtn').disabled = true;
  $('uploadLogsNextBtn').disabled = true;
  $('uploadLogsPageInfo').textContent = `第 1 / 1 页 · 每页 ${UPLOAD_RECORDS_PAGE_SIZE} 条`;
  refreshUploadStatus();
  refreshUploadLogs();
  $('uploadLogsCloseBtn').focus();
}

function closeUploadLogs() {
  $('uploadLogsModal').hidden = true;
  uploadLogsSeq++;
}

async function refreshUploadLogs(page) {
  if ($('uploadLogsModal').hidden) return;
  if (page) state.uploadRecordsPage = page;
  const seq = ++uploadLogsSeq;
  try {
    const r = await ec.uploadRecords(state.uploadRecordsPage || 1, UPLOAD_RECORDS_PAGE_SIZE);
    if (seq !== uploadLogsSeq) return;
    renderUploadLogs(r);
  } catch (err) {
    if (seq !== uploadLogsSeq) return;
    state.uploadRecords = [];
    state.uploadRecordsTotal = 0;
    $('uploadLogsClearAllBtn').disabled = true;
    $('uploadLogsPrevBtn').disabled = true;
    $('uploadLogsNextBtn').disabled = true;
    $('uploadLogsSummary').textContent = '读取失败';
    $('uploadLogsBody').innerHTML = `<div class="modal-empty">${escapeHtml(err.message || '无法读取上报日志记录')}</div>`;
  }
}

function changeUploadLogsPage(delta) {
  const current = state.uploadRecordsPage || 1;
  const totalPages = state.uploadRecordsTotalPages || 1;
  const target = Math.min(totalPages, Math.max(1, current + delta));
  if (target === current) return;
  refreshUploadLogs(target);
}

function uploadTriggerText(rec) {
  const trigger = rec && rec.trigger;
  const interval = Number(rec && rec.intervalMinutes) || 0;
  const sizeMB = Number(rec && rec.sizeMB) || 0;
  if (trigger === 'manual') {
    return { label: '手动上报', detail: '忽略触发条件，立即上报' };
  }
  if (trigger === 'size') {
    return { label: '大小触发', detail: sizeMB ? `达到 ${sizeMB} MB 阈值` : '达到文件大小阈值' };
  }
  if (trigger === 'retry') {
    return { label: '失败重试', detail: '上次上报失败后间隔 10 秒重试' };
  }
  if (trigger === 'interval+size') {
    const bits = [];
    if (interval) bits.push(`每 ${interval} 分钟`);
    if (sizeMB) bits.push(`${sizeMB} MB`);
    return { label: '时间 + 大小', detail: bits.length ? `${bits.join(' 且 ')} 条件达到` : '时间与大小条件达到' };
  }
  if (trigger === 'interval') {
    return { label: '时间触发', detail: interval ? `达到每 ${interval} 分钟` : '达到时间间隔' };
  }
  return { label: '自动上报', detail: '达到上报条件' };
}

function renderUploadRecordFiles(rec) {
  const files = Array.isArray(rec.files) ? rec.files : [];
  if (!files.length) return '<span class="cell-dim">—</span>';
  const items = files.map((f) => {
    let meta = fmtBytes(Number(f.size) || 0);
    if (f.status === 'filtered') {
      meta += ' · 已过滤未发送';
    } else if (f.status === 'failed') {
      meta += ' · 未发送';
    } else if (f.status === 'sent') {
      const sent = Number(f.sentBytes) || 0;
      meta += Number(f.size) && sent !== Number(f.size)
        ? ` · 已发送 ${fmtBytes(sent)}`
        : ' · 已发送';
    } else if (f.status === 'uploading') {
      meta += ' · 上报中';
    } else {
      meta += ' · 未上报';
    }
    return `<div class="upload-record-file">
      <span class="file-name">${escapeHtml(f.name || '')}</span>
      <span class="file-meta">${escapeHtml(meta)}</span>
    </div>`;
  }).join('');
  return `<div class="upload-record-files">${items}</div>`;
}

function uploadRecordResult(rec) {
  if (rec && rec.status === 'uploading') {
    return { label: '上报中', cls: 'pending' };
  }
  return rec && rec.ok
    ? { label: '成功', cls: 'ok' }
    : { label: '失败', cls: 'err' };
}

function renderUploadLogs(r) {
  const records = (r && Array.isArray(r.records)) ? r.records : [];
  const total = Number(r && r.total) || 0;
  const pageSize = Number(r && r.pageSize) || UPLOAD_RECORDS_PAGE_SIZE;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const page = Math.min(totalPages, Math.max(1, Number(r && r.page) || 1));
  const okCount = Number(r && r.successCount) || 0;
  const failCount = Number(r && r.failedCount) || 0;
  const uploadingCount = Number(r && r.uploadingCount) || 0;
  state.uploadRecords = records;
  state.uploadRecordsPage = page;
  state.uploadRecordsTotal = total;
  state.uploadRecordsTotalPages = totalPages;
  let summary = total
    ? `共 ${total} 条上报记录 · 成功 ${okCount} · 失败 ${failCount}`
    : '暂无上报记录';
  if (total && uploadingCount) summary += ` · 上报中 ${uploadingCount}`;
  $('uploadLogsSummary').textContent = summary;
  $('uploadLogsClearAllBtn').disabled = total === 0;
  $('uploadLogsPageInfo').textContent = `第 ${page} / ${totalPages} 页 · 每页 ${pageSize} 条`;
  $('uploadLogsPrevBtn').disabled = total === 0 || page <= 1;
  $('uploadLogsNextBtn').disabled = total === 0 || page >= totalPages;

  const body = $('uploadLogsBody');
  if (!total || !records.length) {
    body.innerHTML = `<div class="modal-empty">${total
      ? '当前页没有记录，请刷新或翻到其他页。'
      : '暂无上报记录。达到「每 N 分钟」或「N MB」条件触发上报，或点击「立即上报」后，这里会记录每次上报的时间、文件大小、文件名与结果。'}</div>`;
    return;
  }
  const rows = records.map((rec) => {
    const trg = uploadTriggerText(rec);
    const files = Array.isArray(rec.files) ? rec.files : [];
    const archiveBytes = Number(rec.archiveBytes)
      || files.reduce((sum, f) => sum + (Number(f.size) || 0), 0);
    const sentBytes = Number(rec.sentBytes) || 0;
    const archiveFiles = Number(rec.archiveFiles) || files.length;
    const sentFiles = Number(rec.sentFiles) || 0;
    const result = uploadRecordResult(rec);
    const duration = result.cls === 'pending' ? '—' : fmtDuration(rec.durationMs);
    const resultMsg = rec.message ? ` title="${escapeHtml(rec.message)}"` : '';
    const id = Number(rec.id) || 0;
    return `<tr>
      <td class="record-time"><div class="cell-mono">${escapeHtml(fmtDateTime(rec.at))}</div></td>
      <td class="record-trigger">
        <span class="trigger-label">${escapeHtml(trg.label)}</span>
        <div class="trigger-detail">${escapeHtml(trg.detail)}</div>
      </td>
      <td class="record-files">${renderUploadRecordFiles(rec)}</td>
      <td class="record-size">
        <div class="cell-mono">${escapeHtml(fmtBytes(archiveBytes))}</div>
        <div class="cell-sub">发送 ${escapeHtml(fmtBytes(sentBytes))} · ${sentFiles}/${archiveFiles} 个文件</div>
      </td>
      <td class="record-result">
        <span class="record-result-badge ${result.cls}"${resultMsg}>${result.label}</span>
      </td>
      <td class="record-duration"><span class="cell-mono">${escapeHtml(duration)}</span></td>
      <td class="col-action"><button type="button" class="btn small danger upload-log-clear" data-id="${id}">清除</button></td>
    </tr>`;
  }).join('');
  body.innerHTML = `<table class="upload-record-table">
    <thead><tr>
      <th>上报时间</th>
      <th>触发条件</th>
      <th>文件（文件名 / 大小）</th>
      <th>文件大小</th>
      <th>上报结果</th>
      <th>上报耗时</th>
      <th class="col-action">操作</th>
    </tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <p class="hint upload-log-hint">这里记录每次达到触发条件或手动上报的过程；清除记录不会删除本地待上报日志。</p>`;
}

let uploadClearing = false;

async function clearUploadRecord(id) {
  if (uploadClearing || !id) return;
  const rec = (state.uploadRecords || []).find((r) => Number(r.id) === Number(id));
  const desc = rec ? `${fmtDateTime(rec.at)} 的${uploadRecordResult(rec).label}上报记录` : `ID ${id} 的上报记录`;
  const ok = window.confirm(`确定清除 ${desc}？\n仅清除上报记录，不会删除本地待上报日志。`);
  if (!ok) return;
  uploadClearing = true;
  try {
    const r = await ec.clearUploadRecord(Number(id));
    if (!r.ok) {
      toast(r.message || '清除失败', 'err');
    } else {
      toast(r.removed ? '已清除上报记录' : '记录已不存在。', r.removed ? 'ok' : '');
    }
  } catch (err) {
    toast(`清除失败：${err.message}`, 'err');
  } finally {
    uploadClearing = false;
  }
  await refreshUploadStatus();
  await refreshUploadLogs();
}

async function clearAllUploadFiles() {
  if (uploadClearing) return;
  const total = state.uploadRecordsTotal || 0;
  if (!total) {
    toast('没有可清除的上报记录。');
    return;
  }
  const ok = window.confirm(`确定清除全部 ${total} 条上报记录？\n仅清除记录，不会删除本地待上报日志，清除后不可恢复。`);
  if (!ok) return;
  uploadClearing = true;
  try {
    const r = await ec.clearUploadRecords();
    if (!r.ok) {
      toast(r.removed
        ? `已清除 ${r.removed} 条记录，但后续失败：${r.message || '未知错误'}`
        : (r.message || '清除失败'), 'err');
    } else {
      toast(r.removed ? `已清除全部 ${r.removed} 条上报记录` : '没有可清除的上报记录。', r.removed ? 'ok' : '');
    }
  } catch (err) {
    toast(`清除失败：${err.message}`, 'err');
  } finally {
    uploadClearing = false;
  }
  await refreshUploadStatus();
  await refreshUploadLogs();
}

async function runUploadNow(btn) {
  if (!btn || btn.classList.contains('loading')) return;
  const label = btn.textContent;
  btn.classList.add('loading');
  btn.disabled = true;
  btn.setAttribute('aria-busy', 'true');
  btn.textContent = '上报中…';
  try {
    const r = await ec.uploadNow();
    const detail = r.files
      ? `已上报 ${r.files} 个文件（${fmtBytes(r.bytes)}）`
      : (r.message || '没有待上报的日志');
    toast(r.ok ? detail : (r.message || '上报失败'), r.ok ? 'ok' : 'err');
  } catch (err) {
    toast(`上报失败：${err.message}`, 'err');
  } finally {
    btn.classList.remove('loading');
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
    btn.textContent = label;
  }
  await refreshUploadStatus();
  if (!$('uploadLogsModal').hidden) refreshUploadLogs();
}

/* ---------------- Webhook 推送 ---------------- */

function readWebhook() {
  return {
    enabled: $('webhookEnabledInput').checked,
    url: $('webhookUrlInput').value.trim(),
    token: $('webhookTokenInput').value.trim(),
  };
}

async function saveWebhook() {
  const webhook = readWebhook();
  if (webhook.enabled && !webhook.url) {
    toast('启用推送前需要填写 Hook 地址。', 'err');
    return;
  }
  await saveConfig({ webhook }, 'Webhook 设置已保存。');
  fillForm(state.config);
  refreshWebhookStatus();
}

function renderWebhookStatus(st) {
  const el = $('webhookStatusText');
  state.webhook = st || null;
  if (!st || !st.enabled) {
    el.className = 'status-line';
    el.textContent = '未启用 Webhook 推送。';
    return;
  }
  const bits = [`已推送 ${st.sent || 0} 条`];
  if (st.failed) bits.push(`失败 ${st.failed} 条`);
  if (st.queueLen) bits.push(`队列 ${st.queueLen} 条`);
  if (st.lastAt) bits.push(`最近 ${fmtTime(st.lastAt)} ${st.lastOk ? '成功' : '失败'}`);
  let text = bits.join(' · ');
  if (st.message) text += `（${st.message}）`;
  el.className = 'status-line' + (st.lastAt && !st.lastOk ? ' err' : '');
  el.textContent = text;
}

/* ---------------- 设置页 ---------------- */

let uploadPollTimer = null;

function openSettings() {
  if (state.config) fillForm(state.config);
  renderUploadMetrics();
  refreshUploadStatus();
  refreshWebhookStatus();
  $('settingsPage').hidden = false;
  document.body.classList.add('settings-open');
  clearInterval(uploadPollTimer);
  uploadPollTimer = setInterval(() => {
    refreshUploadStatus();
    if (!$('uploadLogsModal').hidden) refreshUploadLogs();
  }, 5000);
  $('settingsCloseBtn').focus();
}

function closeSettings() {
  $('settingsPage').hidden = true;
  document.body.classList.remove('settings-open');
  clearInterval(uploadPollTimer);
  uploadPollTimer = null;
  closeUploadLogs();
}

function closeExportMenu() {
  $('exportMenu').hidden = true;
  $('exportBtn').setAttribute('aria-expanded', 'false');
}

/* ---------------- 代理状态 ---------------- */

function renderStatus(s) {
  if (!s) return;
  state.status = s;
  const pill = $('statusPill');
  const btn = $('toggleBtn');
  if (s.running) {
    pill.className = 'status-pill running';
    $('statusText').textContent = '代理运行中';
    let meta = `${s.host || '127.0.0.1'}:${s.port}`;
    if (s.pending) meta += ` · 待完成 ${s.pending}`;
    if (s.socksRunning) meta += ` · SOCKS ${s.socksPort}`;
    if (s.tunnels) meta += ` · 直通 ${s.tunnels}`;
    if (s.tlsRejects) meta += ` · ${s.tlsRejects} 次客户端拒绝证书`;
    if (s.error) meta += ` · ${s.error}`;
    $('statusMeta').textContent = meta;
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

  const caHint = $('caTrustHint');
  if (caHint) {
    const notes = [];
    caHint.className = 'hint';
    if (s.caTrustKnown) {
      notes.push(s.caTrusted ? '证书状态：已在系统受信任根证书库中。' : '证书状态：未在系统受信任根证书库中找到。');
      if (!s.caTrusted) caHint.className = 'hint warn';
    }
    if (s.tlsRejects) {
      if (s.caTrusted) {
        notes.push(`已检测到 ${s.tlsRejects} 次客户端拒绝证书。系统已信任本 CA，但目标程序仍然拒绝，通常是它使用自带证书库或证书固定（pinning），这类 HTTPS 无法解密。`);
      } else {
        notes.push(`已检测到 ${s.tlsRejects} 次客户端拒绝证书（目标程序不信任本应用的 CA），这类 HTTPS 抓不到数据，目标程序自己也会报网络错误。请点「安装 CA 证书」，然后完全退出目标程序再启动。`);
      }
      caHint.className = 'hint warn';
    }
    if (s.caTrustKnown && !s.caTrusted) {
      const manual = caCerPath();
      if (manual) {
        notes.push(`自动安装失败时，可双击手动导入：${manual}` +
          (isWindows() ? '（Windows 证书导入框不识别 .pem，请用这个 .cer 文件）' : '') + '。');
      }
    }
    if (!notes.length) {
      notes.push('HTTPS / WSS 需要目标程序信任上方 CA；安装后请完全退出目标程序再启动。');
    }
    caHint.textContent = notes.join(' ');
  }
  $('sysProxyInput').checked = !!s.systemProxy;
  $('socksInput').checked = !!(state.config && state.config.socksEnabled);

  const caURL = s.caServerUrl || '';
  const pacURL = s.pacUrl || '';
  $('caUrlText').textContent = caURL || '—';
  $('pacUrlText').textContent = pacURL || '—';
  $('openCaBtn').disabled = !caURL;
  $('copyPacBtn').disabled = !pacURL;

  if (!s.running) {
    $('netHint').textContent = '启动代理后，这里会显示手机等设备可用的接入地址。';
  } else if (s.lanUrl) {
    $('netHint').textContent = `手机浏览器打开 ${s.lanUrl} 下载 CA，再把 HTTP/HTTPS 代理指向 ${s.host}:${s.port}。`;
  } else if (s.systemProxy) {
    $('netHint').textContent = '系统代理已由本应用接管；退出应用或停止代理时会自动恢复原设置。';
  } else {
    $('netHint').textContent = '当前仅本机可用；勾选「允许局域网设备连接」后手机等设备可接入。';
  }
}

/* ---------------- 列表 ---------------- */

function isFiltering() {
  return !!(state.filter.q || state.filter.methods.length || state.filter.other || state.filter.status);
}

async function loadFlows() {
  const offset = state.page * PAGE_SIZE;
  const res = await ec.listFlows({ ...state.filter, limit: PAGE_SIZE, offset });
  const pages = Math.max(1, Math.ceil(res.total / PAGE_SIZE));
  if (state.page >= pages) {
    state.page = pages - 1;
    return loadFlows();
  }
  state.flows = res.items || [];
  state.listTotal = res.total;
  renderTable(state.flows);
  renderPager(res.total);
  refreshStats();
}

function renderPager(total) {
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const first = state.page * PAGE_SIZE + 1;
  const last = Math.min(total, (state.page + 1) * PAGE_SIZE);
  $('pageInfo').textContent = total
    ? `第 ${state.page + 1} / ${pages} 页 · ${first}-${last} / ${total} 条`
    : '暂无记录';
  $('prevPageBtn').disabled = state.page <= 0;
  $('nextPageBtn').disabled = state.page >= pages - 1;
}

async function refreshStats() {
  const stats = await ec.stats();
  $('statsText').textContent = `${stats.total} 条 · ${fmtBytes(stats.bytes)}`;
}

function rowHtml(f) {
  const { host, path } = splitUrl(f.url);
  const selected = f.id === state.selectedId ? 'selected' : '';
  return `<tr data-id="${f.id}" class="${selected}">
    <td class="cell-mono cell-dim">${escapeHtml(fmtTime(f.ts))}</td>
    <td class="cell-mono m ${escapeHtml(f.method)}">${escapeHtml(f.method)}</td>
    <td class="cell-mono s ${statusClass(f.status, f.error)}">${escapeHtml(f.error ? 'ERR' : (f.status || '-'))}</td>
    <td class="cell-mono cell-dim">${escapeHtml(fmtBytes(f.respSize))}</td>
    <td class="cell-mono cell-dim">${f.durationMs != null ? escapeHtml(f.durationMs + 'ms') : ''}</td>
    <td class="cell-mono cell-dim" title="${escapeHtml(host || f.host || '')}">${escapeHtml(host || f.host || '')}</td>
    <td class="cell-mono cell-path" title="${escapeHtml(f.url)}">${escapeHtml(path)}</td>
  </tr>`;
}

function renderTable(items) {
  const body = $('flowBody');
  if (!items.length) {
    body.innerHTML = '<tr class="empty"><td colspan="7">还没有抓到的请求。启动代理后让目标客户端走代理即可。</td></tr>';
    return;
  }
  body.innerHTML = items.map(rowHtml).join('');
}

function trimRows() {
  const body = $('flowBody');
  const rows = body.querySelectorAll('tr[data-id]');
  for (let i = rows.length - 1; i >= PAGE_SIZE; i--) {
    rows[i].remove();
  }
}

function upsertFlow(f) {
  const body = $('flowBody');
  const empty = body.querySelector('tr.empty');
  const existing = body.querySelector(`tr[data-id="${f.id}"]`);
  if (existing) {
    existing.outerHTML = rowHtml(f);
  } else {
    if (empty) empty.remove();
    body.insertAdjacentHTML('afterbegin', rowHtml(f));
    trimRows();
  }

  const idx = state.flows.findIndex((x) => x.id === f.id);
  if (idx >= 0) {
    state.flows[idx] = f;
  } else {
    state.flows.unshift(f);
    if (state.flows.length > PAGE_SIZE) state.flows.pop();
  }
}

/* ---------------- 详情 ---------------- */

function openDetail() {
  $('detailPanel').hidden = false;
  $('layout').classList.add('detail-open');
}

function closeDetail() {
  $('detailPanel').hidden = true;
  $('layout').classList.remove('detail-open');
  state.selectedId = null;
  state.detail = null;
  document.querySelectorAll('#flowBody tr.selected').forEach((tr) => tr.classList.remove('selected'));
}

async function selectFlow(id, keepScroll) {
  let flow;
  try {
    flow = await ec.getFlow(id);
  } catch (err) {
    // 以前抓取失败时，面板会继续显示上一个请求，
    // 也没有任何出错提示。现在改为明确提示。
    toast(`读取记录失败：${err.message}`, 'err');
    return;
  }
  if (!flow) {
    toast('这条记录已经不在内存里了。', 'err');
    return;
  }
  state.selectedId = id;
  state.detail = flow;
  openDetail();
  const scrollTop = keepScroll ? $('detailPanel').querySelector('.tab-panels')?.scrollTop : 0;
  renderDetail(flow);
  if (keepScroll) {
    const panels = $('detailPanel').querySelector('.tab-panels');
    if (panels) panels.scrollTop = scrollTop || 0;
  }
  document.querySelectorAll('#flowBody tr').forEach((tr) => {
    tr.classList.toggle('selected', Number(tr.dataset.id) === id);
  });
}

function renderDetail(f) {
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

  const messages = f.wsMessages || [];
  const wsTab = $('wsTab');
  wsTab.hidden = f.kind !== 'ws' && messages.length === 0;
  if (wsTab.hidden) {
    const active = document.querySelector('.tab.active');
    if (active === wsTab) selectTab('overview');
  }
  wsTab.textContent = `WS 消息 (${messages.length})`;
  $('vWsMessages').innerHTML = messages.length
    ? messages.map(wsMessageHtml).join('')
    : '<div class="hint">（无 WebSocket 消息）</div>';
}

function wsMessageHtml(m) {
  const arrow = m.dir === 'client' ? '↑ 客户端' : '↓ 服务端';
  const time = fmtTime(m.ts);
  return `<div class="ws-msg ${m.dir}">
    <div class="ws-meta"><span class="ws-dir">${arrow}</span><span class="cell-dim">${escapeHtml(time)} · ${fmtBytes(m.size)}</span></div>
    <pre class="body">${escapeHtml(m.text || '')}</pre>
  </div>`;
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
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      toast(`${label}已复制到剪贴板`, 'ok');
      return;
    }
  } catch {
    // 继续走下面的旧路径。
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  area.remove();
  toast(ok ? `${label}已复制到剪贴板` : '复制失败，请手动选择。', ok ? 'ok' : 'err');
}

/* ---------------- 首页方法过滤 ---------------- */

function renderMethodFilter() {
  const f = state.filter;
  const selected = new Set(f.methods);
  const mode = f.other ? 'other' : (selected.size === 0 ? 'all' : '');
  $('methodModeChips').querySelectorAll('.chip').forEach((btn) => {
    const on = btn.dataset.mode === mode;
    btn.classList.toggle('on', on);
    btn.setAttribute('aria-pressed', String(on));
  });
  $('methodFilterChips').querySelectorAll('.chip').forEach((btn) => {
    const on = selected.has(btn.dataset.method);
    btn.classList.toggle('on', on);
    btn.setAttribute('aria-pressed', String(on));
  });
  let label = '所有方法';
  if (f.other) label = '其他';
  else if (selected.size) label = KNOWN_METHODS.filter((m) => selected.has(m)).join(' / ');
  $('methodFilterLabel').textContent = label;
  $('methodFilterBtn').title = label;
  $('methodFilterBtn').classList.toggle('active', !!(selected.size || f.other));
}

function closeMethodMenu() {
  $('methodFilterMenu').hidden = true;
  $('methodFilterBtn').setAttribute('aria-expanded', 'false');
}

function applyMethodFilter() {
  state.page = 0;
  renderMethodFilter();
  loadFlows();
}

function setMethodMode(mode) {
  state.filter.methods = [];
  state.filter.other = mode === 'other';
  applyMethodFilter();
}

function toggleMethodFilter(method) {
  const methods = state.filter.methods;
  const idx = methods.indexOf(method);
  if (idx >= 0) methods.splice(idx, 1);
  else methods.push(method);
  // 具体方法多选与“其他”互斥；全部取消后回到“所有方法”。
  state.filter.other = false;
  applyMethodFilter();
}

function initMethodFilter() {
  const chips = $('methodFilterChips');
  chips.innerHTML = '';
  for (const m of KNOWN_METHODS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'chip';
    btn.dataset.method = m;
    btn.textContent = m;
    btn.onclick = () => toggleMethodFilter(m);
    chips.appendChild(btn);
  }
  $('methodModeChips').querySelectorAll('.chip').forEach((btn) => {
    btn.onclick = () => setMethodMode(btn.dataset.mode);
  });
  $('methodFilterBtn').onclick = (e) => {
    e.stopPropagation();
    const menu = $('methodFilterMenu');
    const open = menu.hidden;
    closeExportMenu();
    menu.hidden = !open;
    $('methodFilterBtn').setAttribute('aria-expanded', String(open));
  };
  renderMethodFilter();
}

/* ---------------- 事件绑定 ---------------- */

function selectTab(name) {
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.panel-view').forEach((v) => v.classList.toggle('active', v.dataset.view === name));
}

function bind() {
  initMethodFilter();
  $('toggleBtn').onclick = async () => {
    const running = (await ec.proxyStatus()).running;
    try {
      if (!running) {
        const port = Number($('portInput').value) || 8899;
        if (state.config && port !== state.config.port) {
          await saveConfig({ port });
        }
      }
      const s = running ? await ec.stopProxy() : await ec.startProxy();
      renderStatus(s);
      toast(running ? '代理已停止。' : `代理已启动：${s.host || '127.0.0.1'}:${s.port}`, 'ok');
    } catch (err) {
      toast(`操作失败：${err.message}`, 'err');
      refreshStatus().catch(() => {});
    }
  };

  $('installCaBtn').onclick = async () => {
    toast('正在把 CA 写入当前用户的受信任根证书库…');
    try {
      const r = await ec.installCa();
      toast(r.ok ? (r.message || 'CA 已导入受信任根证书。') : r.message, r.ok ? 'ok' : 'err');
    } catch (err) {
      toast(`安装失败：${err.message}`, 'err');
    }
    refreshStatus().catch(() => {});
  };

  $('revealCaBtn').onclick = async () => {
    try {
      const r = await ec.revealCa();
      if (!r.ok) toast(r.message || 'CA 尚未生成，请先启动代理。', 'err');
    } catch (err) {
      toast(`打开失败：${err.message}`, 'err');
    }
  };

  $('saveRulesBtn').onclick = saveRules;
  $('saveUploadBtn').onclick = saveUpload;
  $('saveWebhookBtn').onclick = saveWebhook;
  $('uploadNowBtn').onclick = () => runUploadNow($('uploadNowBtn'));
  $('uploadLogsBtn').onclick = openUploadLogs;
  $('uploadLogsCloseBtn').onclick = closeUploadLogs;
  $('uploadLogsRefreshBtn').onclick = () => {
    refreshUploadStatus();
    refreshUploadLogs();
  };
  $('uploadLogsClearAllBtn').onclick = clearAllUploadFiles;
  $('uploadLogsOpenDirBtn').onclick = async () => {
    try {
      const r = await ec.openOutputDir();
      if (!r.ok) toast(r.message || '无法打开日志文件夹', 'err');
    } catch (err) {
      toast(`打开日志文件夹失败：${err.message}`, 'err');
    }
  };
  $('uploadLogsPrevBtn').onclick = () => changeUploadLogsPage(-1);
  $('uploadLogsNextBtn').onclick = () => changeUploadLogsPage(1);
  $('uploadLogsBody').addEventListener('click', (e) => {
    const btn = e.target.closest('.upload-log-clear');
    if (!btn) return;
    clearUploadRecord(Number(btn.dataset.id) || 0);
  });

  $('settingsBtn').onclick = openSettings;
  $('settingsCloseBtn').onclick = closeSettings;

  $('exportSettingsBtn').onclick = async () => {
    try {
      const r = await ec.exportSettings();
      if (r.ok) toast(`设置已导出：${r.path}`, 'ok');
      else if (!r.canceled) toast(`导出失败：${r.message || '未知错误'}`, 'err');
    } catch (err) {
      toast(`导出失败：${err.message}`, 'err');
    }
  };

  $('importSettingsBtn').onclick = async () => {
    if (!window.confirm('导入将用 YAML 文件中的内容替换当前全部设置，确定继续？')) return;
    try {
      const r = await ec.importSettings();
      if (r.ok && r.config) {
        state.config = r.config.config;
        state.logDir = r.config.logDir || state.logDir;
        fillForm(state.config);
        await refreshStatus();
        refreshUploadStatus();
        refreshWebhookStatus();
        toast(`设置已导入：${r.path}`, 'ok');
      } else if (!r.canceled) {
        toast(`导入失败：${r.message || '未知错误'}`, 'err');
      }
    } catch (err) {
      toast(`导入失败：${err.message}`, 'err');
    }
  };

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!$('uploadLogsModal').hidden) {
      closeUploadLogs();
      return;
    }
    if (!$('exportMenu').hidden) {
      closeExportMenu();
      return;
    }
    if (!$('methodFilterMenu').hidden) {
      closeMethodMenu();
      return;
    }
    if (!$('settingsPage').hidden) {
      closeSettings();
      return;
    }
    if (!$('detailPanel').hidden) closeDetail();
  });

  document.addEventListener('click', (e) => {
    if (!$('uploadLogsModal').hidden && e.target === $('uploadLogsModal')) {
      closeUploadLogs();
    }
    if (!$('exportMenu').hidden && !e.target.closest('#exportBtn') && !e.target.closest('#exportMenu')) {
      closeExportMenu();
    }
    if (!$('methodFilterMenu').hidden && !e.target.closest('#methodFilterWrap')) {
      closeMethodMenu();
    }
  });
  $('exportBtn').onclick = (e) => {
    e.stopPropagation();
    closeMethodMenu();
    const open = $('exportMenu').hidden;
    $('exportMenu').hidden = !open;
    $('exportBtn').setAttribute('aria-expanded', String(open));
  };
  $('copyCaPathBtn').onclick = () => {
    const p = caPemPath();
    if (p) copy(p, '根证书路径');
  };
  $('copyCaCerPathBtn').onclick = () => {
    const p = caCerPath();
    if (p) copy(p, 'Windows 证书文件路径');
  };

  $('chooseCaDirBtn').onclick = async () => {
    if (!window.confirm('切换 CA 目录会重启代理。当前证书会复制到新目录，已安装客户端无需重新安装证书。确定继续？')) return;
    try {
      const r = await ec.chooseCADir();
      if (r.ok && r.config) {
        state.config = r.config.config;
        state.logDir = r.config.logDir || state.logDir;
        fillForm(state.config);
        await refreshStatus();
        toast(`CA 目录已切换到：${r.path}`, 'ok');
      } else if (!r.canceled) {
        toast(`切换失败：${r.message || '未知错误'}`, 'err');
      }
    } catch (err) {
      toast(`切换失败：${err.message}`, 'err');
    }
  };

  $('lanInput').onchange = async (e) => {
    const listenHost = e.target.checked ? '0.0.0.0' : '127.0.0.1';
    try {
      await saveConfig({ listenHost });
      const running = !!(state.status && state.status.running);
      toast((e.target.checked ? '已允许局域网设备连接。' : '已改为仅本机监听。') +
        (running ? '' : ' 启动代理后生效。'), 'ok');
    } catch {
      e.target.checked = !e.target.checked;
    }
  };

  $('sysProxyAutoInput').onchange = async (e) => {
    const systemProxyOnStart = e.target.checked;
    try {
      await saveConfig({ systemProxyOnStart });
      toast(systemProxyOnStart ? '下次启动代理时会自动接管系统代理。' : '已关闭启动时自动接管。', 'ok');
    } catch {
      e.target.checked = !systemProxyOnStart;
    }
  };

  $('socksInput').onchange = async (e) => {
    const socksEnabled = e.target.checked;
    try {
      await saveConfig({ socksEnabled });
      const running = !!(state.status && state.status.running);
      toast((socksEnabled ? 'SOCKS5 入口已启用。' : 'SOCKS5 入口已关闭。') +
        (running ? '' : ' 启动代理后生效。'), 'ok');
    } catch {
      e.target.checked = !e.target.checked;
    }
  };

  $('caServerInput').onchange = async (e) => {
    const caServerEnabled = e.target.checked;
    try {
      await saveConfig({ caServerEnabled });
      const running = !!(state.status && state.status.running);
      toast((caServerEnabled ? 'CA 下载页已启用。' : 'CA 下载页已关闭。') +
        (running ? '' : ' 启动代理后生效。'), 'ok');
    } catch {
      e.target.checked = !e.target.checked;
    }
  };

  $('quitKeepInput').onchange = async (e) => {
    const quitKeepsRunning = e.target.checked;
    try {
      await saveConfig({ quitKeepsRunning });
      toast(quitKeepsRunning
        ? '关闭窗口后会在状态栏继续运行；从状态栏菜单「退出程序」可真正退出。'
        : '关闭窗口或退出时结束进程。', 'ok');
    } catch {
      e.target.checked = !quitKeepsRunning;
    }
  };

  $('sysProxyInput').onchange = async (e) => {
    const on = e.target.checked;
    if (on && !(state.status && state.status.running)) {
      e.target.checked = false;
      toast('请先启动代理，再接管系统代理。', 'err');
      return;
    }
    try {
      toast(on ? '正在请求管理员权限以修改系统代理…' : '正在还原系统代理…');
      const s = await ec.setSystemProxy(on);
      renderStatus(s);
      toast(on ? '系统代理已指向本应用。' : '系统代理已还原。', 'ok');
    } catch (err) {
      e.target.checked = !on;
      toast(`系统代理操作失败：${err.message}`, 'err');
      refreshStatus().catch(() => {});
    }
  };

  $('openCaBtn').onclick = () => {
    const url = state.status && state.status.caServerUrl;
    if (url) ec.openExternal(url).catch(() => {});
  };
  $('copyPacBtn').onclick = () => {
    const url = state.status && state.status.pacUrl;
    if (url) copy(url, 'PAC 地址');
  };

  $('exportJsonlBtn').onclick = async () => {
    closeExportMenu();
    const r = await ec.exportFlows('jsonl');
    toast(r.ok ? `已导出：${r.path}` : (r.message || '导出失败'), r.ok ? 'ok' : 'err');
  };
  $('openOutBtn').onclick = async () => {
    closeExportMenu();
    if (state.config && state.config.outputDir) await ec.openPath(state.config.outputDir);
  };
  $('exportHarBtn').onclick = async () => {
    closeExportMenu();
    const r = await ec.exportFlows('har');
    toast(r.ok ? `已导出：${r.path}` : (r.message || '导出失败'), r.ok ? 'ok' : 'err');
  };
  $('clearBtn').onclick = async () => {
    closeExportMenu();
    await ec.clearFlows();
    state.flows = [];
    state.listTotal = 0;
    state.page = 0;
    renderTable([]);
    renderPager(0);
    closeDetail();
    refreshStats();
  };

  $('prevPageBtn').onclick = () => {
    if (state.page > 0) {
      state.page -= 1;
      loadFlows();
    }
  };
  $('nextPageBtn').onclick = () => {
    state.page += 1;
    loadFlows();
  };

  let searchTimer = null;
  $('searchInput').oninput = (e) => {
    clearTimeout(searchTimer);
    state.filter.q = e.target.value.trim();
    state.page = 0;
    searchTimer = setTimeout(loadFlows, 200);
  };
  $('statusFilter').onchange = (e) => {
    state.filter.status = e.target.value;
    state.page = 0;
    loadFlows();
  };

  $('openLogsBtn').onclick = async () => {
    try {
      const r = await ec.openLogs();
      if (!r.ok) toast(r.message || '无法打开日志目录', 'err');
    } catch (err) {
      toast(`打开日志目录失败：${err.message}`, 'err');
    }
  };

  $('seedMockBtn').onclick = async () => {
    const btn = $('seedMockBtn');
    btn.disabled = true;
    btn.textContent = '正在生成…';
    try {
      const st = await ec.seedMockFlows(100000);
      state.filter = { q: '', methods: [], other: false, status: '' };
      state.page = 0;
      $('searchInput').value = '';
      $('statusFilter').value = '';
      renderMethodFilter();
      closeDetail();
      await loadFlows();
      toast(`已生成 ${st.total} 条测试数据，列表按页渲染。`, 'ok');
    } catch (err) {
      toast(`生成测试数据失败：${err.message}`, 'err');
    } finally {
      btn.disabled = false;
      btn.textContent = '生成 10 万条测试数据';
    }
  };

  $('flowBody').addEventListener('click', (e) => {
    const tr = e.target.closest('tr[data-id]');
    if (tr) selectFlow(Number(tr.dataset.id));
  });

  document.querySelectorAll('.tab').forEach((tab) => {
    tab.onclick = () => selectTab(tab.dataset.tab);
  });

  $('detailCloseBtn').onclick = closeDetail;
  $('copyCurlBtn').onclick = () => state.detail && copy(buildCurl(state.detail), 'cURL');
  $('copyUrlBtn').onclick = () => state.detail && copy(state.detail.url, 'URL');
  $('copyRespBodyBtn').onclick = () => {
    if (!state.detail) return;
    if (!state.detail.respBody) {
      toast('当前记录没有返回数据', 'err');
      return;
    }
    copy(state.detail.respBody, '返回数据');
  };
}

bind();
boot().catch((err) => toast(`初始化失败：${err.message}`, 'err'));
