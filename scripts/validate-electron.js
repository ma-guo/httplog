'use strict';
/**
 * 全栈验证：用 Playwright 启动真实的 Electron 应用（真实 main.js / preload / IPC），
 * 并让真实流量穿过代理，确认界面能收到并展示请求。
 */
const path = require('path');
const fs = require('fs');
const http = require('http');
const { _electron: electron } = require('playwright');

const OUT = path.join(__dirname, '..', 'captures');
fs.mkdirSync(OUT, { recursive: true });

function startTarget() {
  return new Promise((resolve) => {
    const srv = http.createServer((req, res) => {
      let b = '';
      req.on('data', (c) => { b += c; });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, echo: b, path: req.url }));
      });
    });
    srv.listen(0, '127.0.0.1', () => resolve({ srv, port: srv.address().port }));
  });
}

function proxyRequest(proxyPort, targetPort, pathName) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1', port: proxyPort, method: 'POST',
      path: `http://127.0.0.1:${targetPort}${pathName}`,
      headers: { 'Content-Type': 'application/json', 'X-Token': 'secret-token-abcdef' },
    }, (res) => {
      let b = '';
      res.on('data', (c) => { b += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: b }));
    });
    req.on('error', reject);
    req.end(JSON.stringify({ mobile: '13800001111', keyword: '测试' }));
  });
}

(async () => {
  const { srv, port: targetPort } = await startTarget();

  const app = await electron.launch({
    executablePath: path.join(__dirname, '..', 'node_modules', 'electron', 'dist', 'electron'),
    args: [path.join(__dirname, '..')],
    cwd: path.join(__dirname, '..'),
    env: { ...process.env, ELECTRON_DISABLE_SECURITY_WARNINGS: '1' },
  });

  const page = await app.firstWindow();
  const errors = [];
  page.on('pageerror', (e) => errors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(`console: ${m.text()}`); });

  await page.waitForSelector('#statusPill.running', { timeout: 40000 });
  const statusText = await page.locator('#statusText').textContent();
  if (!/运行中/.test(statusText)) throw new Error(`代理状态不对: ${statusText}`);

  const proxyPort = Number(await page.locator('#portInput').inputValue());
  console.log('代理端口:', proxyPort);

  // 真实流量穿过代理
  const res = await proxyRequest(proxyPort, targetPort, '/api/customer/query');
  if (res.status !== 200) throw new Error(`代理转发失败: ${res.status}`);
  console.log('代理转发 OK:', res.body.slice(0, 80));

  // 界面应当出现这条请求（注意：空状态本身也是一行 tr，不能只等 tr）
  await page.waitForSelector('#flowBody tr:has-text("/api/customer/query")', { timeout: 15000 });
  const rowText = await page.locator('#flowBody').innerText();
  if (!rowText.includes('/api/customer/query')) {
    throw new Error(`界面未显示抓到的请求:\n${rowText}`);
  }
  console.log('界面已显示请求: OK');

  // 打开详情，检查脱敏
  await page.locator('#flowBody tr', { hasText: '/api/customer/query' }).first().click();
  await page.waitForSelector('#detailBody:not([hidden])', { timeout: 5000 });
  await page.locator('.tab[data-tab="reqBody"]').click();
  const bodyText = await page.locator('#vReqBody').innerText();
  if (!bodyText.includes('测试')) throw new Error('详情里没有请求体');
  if (bodyText.includes('13800001111')) throw new Error('请求体未脱敏');
  console.log('详情与脱敏: OK');

  await page.screenshot({ path: path.join(OUT, 'app-electron.png') });

  await app.close();
  srv.close();

  if (errors.length) {
    console.error('渲染层报错:');
    errors.forEach((e) => console.error('  ' + e));
    process.exit(1);
  }
  console.log('\nElectron 全栈验证通过');
})().catch((e) => {
  console.error('Electron 验证失败:', e.message);
  process.exit(1);
});
