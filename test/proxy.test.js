'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const http = require('http');
const https = require('https');
const tls = require('tls');
const net = require('net');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const { RecorderProxy } = require('../src/core/proxy-server');
const { CaptureStore } = require('../src/core/store');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'ec-recorder-test-'));

function freePort() {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
  });
}

async function waitFor(fn, timeout = 8000, interval = 50) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const v = fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, interval));
  }
  throw new Error('等待超时');
}

function makeConfig(overrides = {}) {
  return {
    port: overrides.port || 0,
    sslCaDir: path.join(TMP, 'ca'),
    outputDir: path.join(TMP, 'captures'),
    rules: {
      enabled: true,
      urlInclude: [],
      urlExclude: [],
      hosts: [],
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
      saveBody: true,
      maxBodyBytes: 262144,
      redact: true,
      ...(overrides.rules || {}),
    },
    redactKeys: overrides.redactKeys || ['token', 'mobile', 'authorization'],
    maxRecordsInMemory: 1000,
  };
}

async function startRecorder(rules) {
  const config = makeConfig({ port: await freePort(), rules });
  const store = new CaptureStore({ outputDir: config.outputDir, maxRecords: 1000 });
  const proxy = new RecorderProxy({ config, store });
  await proxy.start();
  return { config, store, proxy };
}

function httpThroughProxy(proxyPort, targetPort, { method = 'GET', path = '/api/x', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: '127.0.0.1',
      port: proxyPort,
      method,
      path: `http://127.0.0.1:${targetPort}${path}`,
      headers,
    }, (res) => {
      let buf = '';
      res.on('data', (c) => { buf += c; });
      res.on('end', () => resolve({ status: res.statusCode, body: buf }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

/* ============================ HTTP 明文 ============================ */

test('端到端：HTTP 请求被完整记录', async (t) => {
  const target = http.createServer((req, res) => {
    let b = '';
    req.on('data', (c) => { b += c; });
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, echo: b, path: req.url }));
    });
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const targetPort = target.address().port;

  const { config, store, proxy } = await startRecorder();
  t.after(async () => { await proxy.stop(); target.close(); });

  const res = await httpThroughProxy(config.port, targetPort, {
    method: 'POST',
    path: '/api/customer?q=1',
    headers: { 'Content-Type': 'application/json', 'X-Token': 'supersecret123456' },
    body: JSON.stringify({ mobile: '13800001111', name: '张三' }),
  });
  assert.equal(res.status, 200);

  const rec = await waitFor(() => store.records.find((r) => r.url.includes('/api/customer')));
  assert.equal(rec.method, 'POST');
  assert.equal(rec.status, 200);
  assert.equal(rec.host, '127.0.0.1');
  assert.ok(rec.url.includes('/api/customer?q=1'), `url 不对: ${rec.url}`);
  assert.ok(rec.respBody.includes('"ok":true'), `响应体不对: ${rec.respBody}`);
  assert.ok(rec.reqBody.includes('张三'));

  // 敏感字段已脱敏
  assert.ok(!rec.reqBody.includes('13800001111'), '手机号未被脱敏');
  assert.ok(rec.reqBody.includes('1380***'), '手机号脱敏格式不对');
  assert.ok(!JSON.stringify(rec.reqHeaders).includes('supersecret123456'), '请求头 token 未脱敏');
  assert.equal(rec.redacted, true);

  // JSONL 已落盘（等写入流刷盘，内容非空才算数）
  const file = path.join(config.outputDir, `ec-${new Date().toISOString().slice(0, 10)}.jsonl`);
  await waitFor(() => fs.existsSync(file) && fs.readFileSync(file, 'utf8').trim().length > 0);
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n').filter(Boolean);
  assert.ok(lines.length >= 1);
  assert.ok(JSON.parse(lines[0]).url.includes('/api/customer'));
});

test('规则过滤：URL 排除命中的请求不入库', async (t) => {
  const target = http.createServer((req, res) => { res.writeHead(200); res.end('ok'); });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const targetPort = target.address().port;

  const { config, store, proxy } = await startRecorder({ urlExclude: ['/skip'] });
  t.after(async () => { await proxy.stop(); target.close(); });

  await httpThroughProxy(config.port, targetPort, { path: '/keep' });
  await httpThroughProxy(config.port, targetPort, { path: '/skip' });

  await waitFor(() => store.records.length >= 1);
  await new Promise((r) => setTimeout(r, 300));
  const urls = store.records.map((r) => r.path);
  assert.ok(urls.some((u) => u.includes('/keep')), '应记录 /keep');
  assert.ok(!urls.some((u) => u.includes('/skip')), '/skip 应被排除');
});

test('域名白名单只保留指定主机', async (t) => {
  const target = http.createServer((req, res) => { res.writeHead(200); res.end('ok'); });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const targetPort = target.address().port;

  const { config, store, proxy } = await startRecorder({ hosts: ['127.0.0.1'] });
  t.after(async () => { await proxy.stop(); target.close(); });

  await httpThroughProxy(config.port, targetPort, { path: '/only' });
  await waitFor(() => store.records.length >= 1);
  assert.equal(store.records.length, 1);
});

/* ============================ HTTPS 中间人 ============================ */

test('端到端：HTTPS 被中间人解密，拿到明文 body', async (t) => {
  // 造一个本地自签 HTTPS 服务
  const certDir = path.join(TMP, 'cert');
  fs.mkdirSync(certDir, { recursive: true });
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048',
    '-keyout', path.join(certDir, 'key.pem'),
    '-out', path.join(certDir, 'cert.pem'),
    '-days', '2', '-nodes', '-subj', '/CN=localhost',
  ], { stdio: 'ignore' });

  const target = https.createServer({
    key: fs.readFileSync(path.join(certDir, 'key.pem')),
    cert: fs.readFileSync(path.join(certDir, 'cert.pem')),
  }, (req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ secret: 'TOP-SECRET-PAYLOAD', path: req.url }));
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const targetPort = target.address().port;

  // 代理连上游自签证书时不做校验（仅测试环境）
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  t.after(() => { delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; });

  const { config, store, proxy } = await startRecorder();
  t.after(async () => { await proxy.stop(); target.close(); });

  const caPem = await proxy.ensureCa();
  assert.ok(caPem, 'CA 证书应已生成');
  assert.ok(fs.existsSync(caPem));

  // 走真实代理路径：先 CONNECT 建隧道，再在隧道里做 TLS（Electron --proxy-server 就是这个流程）
  const body = await new Promise((resolve, reject) => {
    const socket = net.connect(config.port, '127.0.0.1');
    let buf = '';
    let established = false;
    let tlsSocket = null;

    const timer = setTimeout(() => reject(new Error('CONNECT 超时')), 10000);

    socket.on('data', (chunk) => {
      if (!established) {
        buf += chunk.toString('latin1');
        const idx = buf.indexOf('\r\n\r\n');
        if (idx === -1) return;
        const head = buf.slice(0, idx);
        if (!/^HTTP\/1\.\d 200/.test(head)) {
          clearTimeout(timer);
          reject(new Error(`CONNECT 未建立: ${head.split('\r\n')[0]}`));
          return;
        }
        established = true;
        // 隧道已建立，在隧道上叠一层 TLS
        tlsSocket = tls.connect({
          socket,
          servername: 'localhost',
          ca: fs.readFileSync(caPem),
          rejectUnauthorized: true,
        });
        tlsSocket.on('error', (e) => { clearTimeout(timer); reject(e); });
        tlsSocket.write(
          `GET /secure/data HTTP/1.1\r\nHost: localhost:${targetPort}\r\nConnection: close\r\n\r\n`
        );
        let out = '';
        tlsSocket.on('data', (c) => { out += c.toString(); });
        tlsSocket.on('close', () => {
          clearTimeout(timer);
          const sep = out.indexOf('\r\n\r\n');
          const headPart = sep === -1 ? out : out.slice(0, sep);
          const payload = sep === -1 ? '' : out.slice(sep + 4);
          const status = Number((headPart.split('\r\n')[0].match(/HTTP\/1\.\d (\d+)/) || [])[1]);
          resolve({ status, body: payload, raw: headPart });
        });
      }
    });

    socket.on('error', (e) => { clearTimeout(timer); reject(e); });
    socket.write(`CONNECT localhost:${targetPort} HTTP/1.1\r\nHost: localhost:${targetPort}\r\n\r\n`);
  });

  assert.equal(body.status, 200);
  assert.ok(body.body.includes('TOP-SECRET-PAYLOAD'), `客户端应拿到明文，实际: ${body.body}`);

  const rec = await waitFor(() => store.records.find((r) => r.url.startsWith('https://')));
  assert.ok(rec.url.includes('/secure/data'), `url 不对: ${rec.url}`);
  assert.equal(rec.status, 200);
  assert.ok(rec.respBody.includes('TOP-SECRET-PAYLOAD'), '代理侧应记录到明文响应体');
  assert.ok(rec.respHeaders['content-type'].includes('json'));
});

/* ============================ 导出 ============================ */

test('导出 HAR 1.2 结构正确', async (t) => {
  const target = http.createServer((req, res) => {
    res.writeHead(201, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ id: 7 }));
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  const targetPort = target.address().port;

  const { config, store, proxy } = await startRecorder();
  t.after(async () => { await proxy.stop(); target.close(); });

  await httpThroughProxy(config.port, targetPort, { path: '/api/export' });
  await waitFor(() => store.records.length >= 1);

  const har = store.toHar();
  assert.equal(har.log.version, '1.2');
  assert.equal(har.log.creator.name, 'ec-recorder');
  assert.ok(har.log.entries.length >= 1);
  const e = har.log.entries[0];
  assert.equal(e.request.method, 'GET');
  assert.ok(e.request.url.includes('/api/export'));
  assert.equal(e.response.status, 201);
  assert.ok(e.request.headers.length > 0);
  assert.ok(e.startedDateTime);
});
