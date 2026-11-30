'use strict';
/**
 * Electron 主进程集成测试。
 * 把 require('electron') 换成桩实现，从而在无显示环境里跑通 main.js 的全部 IPC 接线。
 */
const { test } = require('node:test');
const assert = require('node:assert/strict');

const Module = require('module');
const fs = require('fs');
const os = require('os');
const path = require('path');

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'ec-recorder-main-'));
const USER_DATA = path.join(TMP, 'userData');
fs.mkdirSync(USER_DATA, { recursive: true });

/* ---------------- electron 桩 ---------------- */

const handlers = new Map();
const appListeners = new Map();
let readyResolve;
const readyPromise = new Promise((r) => { readyResolve = r; });

const appStub = {
  getPath: (name) => (name === 'userData' ? USER_DATA : TMP),
  whenReady: () => readyPromise,
  on: (evt, fn) => { appListeners.set(evt, fn); },
  requestSingleInstanceLock: () => true,
  quit: () => {},
};

class BrowserWindowStub {
  constructor(opts) { this.opts = opts; this.webContents = { send: () => {} }; }
  loadFile() {}
  on() {}
  isDestroyed() { return false; }
}

const electronStub = {
  app: appStub,
  BrowserWindow: BrowserWindowStub,
  ipcMain: {
    handle: (channel, fn) => handlers.set(channel, fn),
  },
  dialog: {
    showSaveDialog: async () => ({ canceled: true }),
    showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
  },
  shell: { showItemInFolder: () => {}, openPath: () => {}, openExternal: () => {} },
  Menu: { setApplicationMenu: () => {} },
};

const origLoad = Module._load;
Module._load = function patched(request, parent, isMain) {
  if (request === 'electron') return electronStub;
  return origLoad.call(this, request, parent, isMain);
};

require('../src/main/main.js');
Module._load = origLoad;

/* ---------------- 测试 ---------------- */

test('启动后注册了完整的 IPC 接口', async () => {
  readyResolve();
  await new Promise((r) => setTimeout(r, 400));

  const expected = [
    'config:get', 'config:set', 'config:export', 'config:import',
    'proxy:start', 'proxy:stop', 'proxy:status',
    'ca:install', 'ca:reveal',
    'flows:list', 'flows:get', 'flows:stats', 'flows:clear', 'flows:export',
    'app:open-path', 'app:open-external',
  ];
  for (const ch of expected) {
    assert.ok(handlers.has(ch), `缺少 IPC 通道: ${ch}`);
  }
});

test('config:get 返回默认配置与配置路径', async () => {
  const { config, configPath } = await handlers.get('config:get')();
  assert.equal(config.port, 8899);
  assert.equal(config.autoStart, true);
  assert.ok(Array.isArray(config.rules.methods));
  assert.ok(config.rules.methods.includes('GET'));
  assert.ok(configPath.startsWith(USER_DATA));
});

test('config:set 保存并持久化到磁盘', async () => {
  // IPC handler 签名是 (event, ...args)，要带一个假的 event
  const res = await handlers.get('config:set')({}, {
    port: 9911,
    rules: { urlInclude: ['/api/customer'], methods: ['POST'], redact: true },
    redactKeys: ['token', 'mobile'],
  });
  assert.equal(res.ok, true);
  assert.equal(res.config.port, 9911);
  assert.deepEqual(res.config.rules.urlInclude, ['/api/customer']);
  assert.deepEqual(res.config.redactKeys, ['token', 'mobile']);

  const onDisk = JSON.parse(fs.readFileSync(path.join(USER_DATA, 'config.json'), 'utf8'));
  assert.equal(onDisk.port, 9911);
  assert.deepEqual(onDisk.rules.methods, ['POST']);
});

test('代理可启停，状态如实反映', async () => {
  // 启动会生成 RSA CA，耗时不定，轮询等它就绪
  const waitRunning = async (want, timeout = 30000) => {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const s = await handlers.get('proxy:status')();
      if (s.running === want) return s;
      await new Promise((r) => setTimeout(r, 200));
    }
    throw new Error(`代理状态未变为 running=${want}`);
  };

  let s = await waitRunning(true);
  assert.equal(s.port, 9911);
  assert.ok(s.caReady, 'CA 应已生成');
  assert.ok(s.caPath.endsWith(path.join('certs', 'ca.pem')));

  s = await handlers.get('proxy:stop')();
  assert.equal(s.running, false);

  s = await handlers.get('proxy:start')();
  assert.equal(s.running, true);
  assert.equal(s.port, 9911);
});

test('flows:list / get / stats / clear 串得通', async () => {
  assert.deepEqual((await handlers.get('flows:list')({})).items, []);

  const status = await handlers.get('proxy:status')();
  assert.ok(status.running);

  const list = await handlers.get('flows:list')({ q: '' });
  assert.equal(list.total, 0);

  const stats = await handlers.get('flows:stats')();
  assert.equal(stats.total, 0);

  await handlers.get('flows:clear')();
  assert.equal((await handlers.get('flows:list')({})).total, 0);
});

test('flows:export 在取消时不写文件', async () => {
  const r = await handlers.get('flows:export')({ format: 'jsonl' });
  assert.equal(r.ok, false);
  assert.equal(r.canceled, true);
});

test('ca:reveal 在 CA 就绪时返回 ok', async () => {
  const r = await handlers.get('ca:reveal')();
  assert.equal(r.ok, true);
});

test('改端口后代理自动切到新端口并真的在监听', async () => {
  const net = require('net');
  const NEW_PORT = 9955;

  await handlers.get('config:set')({}, {
    port: NEW_PORT,
    rules: { urlInclude: [], urlExclude: [], hosts: [], methods: ['GET', 'POST'], saveBody: true, maxBodyBytes: 262144, redact: true },
    redactKeys: ['token'],
  });

  // 等到状态里的端口变成新端口
  const start = Date.now();
  let s = null;
  while (Date.now() - start < 30000) {
    s = await handlers.get('proxy:status')();
    if (s.running && s.port === NEW_PORT) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  assert.equal(s.running, true);
  assert.equal(s.port, NEW_PORT);

  // 新端口必须真的能连上（防止状态与实际监听脱节）
  await new Promise((resolve, reject) => {
    const sock = net.connect(NEW_PORT, '127.0.0.1');
    sock.on('connect', () => { sock.end(); resolve(); });
    sock.on('error', reject);
    setTimeout(() => reject(new Error('连接超时')), 5000);
  });
});

test('清理：关闭代理与写入流，进程可正常退出', async () => {  const quit = appListeners.get('window-all-closed');
  assert.ok(quit, '应注册 window-all-closed 清理钩子');
  quit();
  await new Promise((r) => setTimeout(r, 300));
});

