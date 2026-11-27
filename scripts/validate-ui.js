'use strict';
/**
 * 渲染层验证：用系统 Chromium 加载 renderer/index.html，注入 mock 的 window.ec 桥，
 * 检查列表渲染、筛选、详情面板、导出按钮等交互，并输出截图。
 */
const path = require('path');
const fs = require('fs');
const { chromium } = require('playwright');

const OUT = path.join(__dirname, '..', 'captures');
fs.mkdirSync(OUT, { recursive: true });

const FIXTURE = [
  { id: 1, ts: Date.now() - 9000, kind: 'http', method: 'POST', url: 'https://api.ec.com/v1/customer/query', host: 'api.ec.com', path: '/v1/customer/query', status: 200, durationMs: 142, reqSize: 512, respSize: 20480, reqContentType: 'application/json', respContentType: 'application/json', error: null, redacted: true,
    reqHeaders: { 'content-type': 'application/json', authorization: 'Bearer ***', 'x-request-id': 'a1b2c3' },
    respHeaders: { 'content-type': 'application/json', 'x-env': 'prod' },
    reqBody: '{"mobile":"1380***(11)","name":"张三","page":1}',
    respBody: '{"code":0,"total":128,"data":[{"name":"张三","mobile":"1380***(11)"}]}' },
  { id: 2, ts: Date.now() - 7000, kind: 'http', method: 'GET', url: 'https://api.ec.com/v1/opportunity/list?stage=1', host: 'api.ec.com', path: '/v1/opportunity/list?stage=1', status: 200, durationMs: 88, reqSize: 120, respSize: 5120, respContentType: 'application/json', error: null, redacted: false,
    reqHeaders: { accept: 'application/json' }, respHeaders: { 'content-type': 'application/json' },
    reqBody: '', respBody: '{"code":0,"data":[]}' },
  { id: 3, ts: Date.now() - 5000, kind: 'http', method: 'POST', url: 'https://open.work.weixin.qq.com/cgi-bin/msg/send', host: 'open.work.weixin.qq.com', path: '/cgi-bin/msg/send', status: 401, durationMs: 64, reqSize: 300, respSize: 90, respContentType: 'application/json', error: null, redacted: false,
    reqHeaders: { 'content-type': 'application/json' }, respHeaders: { 'content-type': 'application/json' },
    reqBody: '{"touser":"zhangsan"}', respBody: '{"errcode":40001,"errmsg":"invalid credential"}' },
  { id: 4, ts: Date.now() - 3000, kind: 'ws', method: 'WS', url: 'wss://api.ec.com/ws/push', host: 'api.ec.com', path: '/ws/push', status: 0, durationMs: 3000, reqSize: 0, respSize: 420, error: null, redacted: false, wsCount: 6,
    reqHeaders: {}, respHeaders: {}, reqBody: '', respBody: '', wsMessages: [{ ts: Date.now(), dir: 'server', size: 120, text: '{"type":"message","payload":"..."}' }] },
  { id: 5, ts: Date.now() - 1000, kind: 'http', method: 'GET', url: 'https://cdn.ec.com/static/logo.png', host: 'cdn.ec.com', path: '/static/logo.png', status: 200, durationMs: 22, reqSize: 0, respSize: 15360, error: null, redacted: false,
    reqHeaders: {}, respHeaders: {}, reqBody: '', respBody: '' },
];

const CONFIG = {
  port: 8899,
  sslCaDir: '/home/u/.ec-recorder/ca',
  outputDir: '/home/u/ECRecorder/captures',
  rules: { enabled: true, urlInclude: [], urlExclude: ['.png'], hosts: [], methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'], saveBody: true, maxBodyBytes: 262144, redact: true },
  redactKeys: ['token', 'mobile', 'authorization'],
};

(async () => {
  const browser = await chromium.launch({ args: ['--no-sandbox'] });
  const page = await browser.newPage({ viewport: { width: 1500, height: 900 } });

  const errors = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });

  await page.addInitScript(({ fixture, config }) => {
    window.__fixture = fixture;
    window.ec = {
      getConfig: async () => ({ config, configPath: '/tmp/config.json' }),
      setConfig: async (patch) => ({ ok: true, config: { ...config, ...patch } }),
      startProxy: async () => ({ running: true, port: config.port, host: '127.0.0.1', caPath: config.sslCaDir + '/certs/ca.pem', caReady: true, error: null }),
      stopProxy: async () => ({ running: false, port: config.port, host: '127.0.0.1', caPath: null, caReady: false, error: null }),
      proxyStatus: async () => ({ running: true, port: config.port, host: '127.0.0.1', caPath: config.sslCaDir + '/certs/ca.pem', caReady: true, error: null }),
      installCa: async () => ({ ok: true, message: 'CA 已导入系统受信任根证书库。' }),
      revealCa: async () => ({ ok: true }),
      listFlows: async (q) => {
        let items = window.__fixture;
        if (q && q.q) items = items.filter((f) => (f.url + f.method + f.host).toLowerCase().includes(q.q.toLowerCase()));
        if (q && q.method) items = items.filter((f) => f.method === q.method);
        return { total: items.length, items };
      },
      getFlow: async (id) => window.__fixture.find((f) => f.id === Number(id)) || null,
      stats: async () => ({ total: window.__fixture.length, bytes: 41230 }),
      clearFlows: async () => ({ ok: true }),
      exportFlows: async (f) => ({ ok: true, path: `/tmp/export.${f === 'har' ? 'har' : 'jsonl'}` }),
      openPath: async () => ({}), openExternal: async () => ({}),
      on: () => () => {},
    };
  }, { fixture: FIXTURE, config: CONFIG });

  await page.goto(`file://${path.join(__dirname, '..', 'src', 'renderer', 'index.html')}`);
  await page.waitForSelector('#flowBody tr', { timeout: 10000 });
  await page.waitForTimeout(400);

  // 基本断言
  const rowCount = await page.locator('#flowBody tr').count();
  if (rowCount !== FIXTURE.length) throw new Error(`列表行数不对: ${rowCount} != ${FIXTURE.length}`);

  const statusText = await page.locator('#statusText').textContent();
  if (!/运行中/.test(statusText)) throw new Error(`状态未显示运行中: ${statusText}`);

  const statsText = await page.locator('#statsText').textContent();
  if (!/5 条/.test(statsText)) throw new Error(`统计不对: ${statsText}`);

  // 搜索过滤
  await page.fill('#searchInput', 'customer');
  await page.waitForTimeout(500);
  const filtered = await page.locator('#flowBody tr').count();
  if (filtered !== 1) throw new Error(`搜索过滤结果不对: ${filtered}`);
  await page.fill('#searchInput', '');
  await page.waitForTimeout(500);

  // 点击行 -> 详情（列表按时间倒序，选 customer 那条）
  await page.locator('#flowBody tr', { hasText: '/v1/customer/query' }).first().click();
  await page.waitForTimeout(300);
  if (await page.locator('#detailBody').isHidden()) throw new Error('详情面板未打开');
  const url = await page.locator('#dUrl').textContent();
  if (!url.includes('/v1/customer/query')) throw new Error(`详情 URL 不对: ${url}`);

  // 切到请求体 tab
  await page.locator('.tab[data-tab="reqBody"]').click();
  await page.waitForTimeout(200);
  const bodyText = await page.locator('#vReqBody').textContent();
  if (!bodyText.includes('张三')) throw new Error('请求体未渲染');
  if (bodyText.includes('13800001111')) throw new Error('请求体未脱敏');

  await page.screenshot({ path: path.join(OUT, 'ui-detail.png') });

  // 回到概览再截一张整体图
  await page.locator('.tab[data-tab="overview"]').click();
  await page.waitForTimeout(200);
  await page.screenshot({ path: path.join(OUT, 'ui-overview.png') });

  await browser.close();

  if (errors.length) {
    console.error('渲染层报错:');
    errors.forEach((e) => console.error('  ' + e));
    process.exit(1);
  }
  console.log('UI 验证通过：列表/搜索/详情/脱敏/状态均正常');
})().catch((e) => { console.error('UI 验证失败:', e.message); process.exit(1); });
