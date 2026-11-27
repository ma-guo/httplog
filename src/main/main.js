'use strict';

const { app, BrowserWindow, ipcMain, dialog, shell, Menu } = require('electron');
const path = require('path');
const fs = require('fs');
const { execFile } = require('child_process');

const { loadConfig, saveConfig } = require('../core/config');
const { CaptureStore } = require('../core/store');
const { RecorderProxy } = require('../core/proxy-server');

let win = null;
let store = null;
let proxy = null;
let configPath = null;
let config = null;

function createWindow() {
  win = new BrowserWindow({
    width: 1520,
    height: 920,
    minWidth: 1080,
    minHeight: 640,
    backgroundColor: '#12151c',
    title: 'EC Recorder · 本地抓包记录',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  win.on('closed', () => { win = null; });
}

function send(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}

function bootstrap() {
  configPath = path.join(app.getPath('userData'), 'config.json');
  config = loadConfig(configPath);

  store = new CaptureStore({
    outputDir: config.outputDir,
    maxRecords: config.maxRecordsInMemory,
  });
  store.on('record', (r) => send('flow:new', r));
  store.on('cleared', () => send('flows:cleared'));

  proxy = new RecorderProxy({
    config,
    store,
    onStatus: (s) => send('proxy:status', s),
  });

  registerIpc();
  createWindow();

  if (config.autoStart !== false) {
    proxy.start().catch((e) => {
      proxy.error = e && e.message ? e.message : String(e);
      send('proxy:status', proxy.getStatus());
    });
  }
}

function registerIpc() {
  ipcMain.handle('config:get', () => ({ config, configPath }));

  ipcMain.handle('config:set', (_e, patch) => {
    config = { ...config, ...patch, rules: { ...config.rules, ...(patch.rules || {}) } };
    saveConfig(configPath, config);
    proxy.applyConfig(config);
    store.outputDir = config.outputDir;
    send('proxy:status', proxy.getStatus());
    return { ok: true, config };
  });

  ipcMain.handle('proxy:start', async () => {
    await proxy.start();
    return proxy.getStatus();
  });

  ipcMain.handle('proxy:stop', async () => {
    await proxy.stop();
    return proxy.getStatus();
  });

  ipcMain.handle('proxy:status', () => proxy.getStatus());

  ipcMain.handle('ca:install', async () => {
    const caPath = await proxy.ensureCa();
    if (!caPath) return { ok: false, message: 'CA 证书尚未生成，请先启动代理并访问一次 HTTPS 站点。' };
    const script = path.join(__dirname, '..', '..', 'scripts', 'install-ca.ps1');
    if (!fs.existsSync(script)) return { ok: false, message: '缺少安装脚本 install-ca.ps1' };

    const resultFile = path.join(app.getPath('temp'), `ec-recorder-ca-${Date.now()}.txt`);

    if (process.platform !== 'win32') {
      // macOS / Linux：交给 shell 脚本
      const sh = path.join(__dirname, '..', '..', 'scripts', 'install-ca.sh');
      return new Promise((resolve) => {
        execFile('bash', [sh, caPath], (err, stdout, stderr) => {
          resolve(err
            ? { ok: false, message: `安装失败：${err.message}\n${stderr || ''}` }
            : { ok: true, message: (stdout || '').trim() || 'CA 已导入系统信任库。' });
        });
      });
    }

    // Windows：以 UAC 提权运行子进程，子进程把结果写进 resultFile
    const psCmd = [
      "$p = Start-Process -FilePath 'powershell.exe'",
      `-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','${script}','-CaPath','${caPath}','-ResultFile','${resultFile}')`,
      '-Verb RunAs -Wait -PassThru; exit $p.ExitCode',
    ].join(' ');

    return new Promise((resolve) => {
      execFile('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', psCmd], (err) => {
        let message = '';
        try {
          if (fs.existsSync(resultFile)) {
            message = fs.readFileSync(resultFile, 'utf8').replace(/^\uFEFF/, '').trim();
          }
        } catch { /* ignore */ }
        try { if (fs.existsSync(resultFile)) fs.unlinkSync(resultFile); } catch { /* ignore */ }

        if (err) {
          resolve({ ok: false, message: message || `安装失败：${err.message}（UAC 授权被拒绝或脚本异常）` });
        } else if (message.startsWith('OK|')) {
          resolve({ ok: true, message: message.slice(3) });
        } else {
          resolve({ ok: false, message: message || '安装失败，未知原因。' });
        }
      });
    });
  });

  ipcMain.handle('ca:reveal', async () => {
    const caPath = await proxy.ensureCa();
    if (!caPath) return { ok: false };
    shell.showItemInFolder(caPath);
    return { ok: true, caPath };
  });

  ipcMain.handle('flows:list', (_e, query) => store.list(query || {}));
  ipcMain.handle('flows:get', (_e, id) => store.get(id));
  ipcMain.handle('flows:stats', () => store.stats());
  ipcMain.handle('flows:clear', () => { store.clear(); return { ok: true }; });

  ipcMain.handle('flows:export', async (_e, { format } = {}) => {
    const label = format === 'har' ? 'HAR 文件' : 'JSONL 文件';
    const ext = format === 'har' ? 'har' : 'jsonl';
    const { canceled, filePath } = await dialog.showSaveDialog(win, {
      title: '导出抓包记录',
      defaultPath: path.join(config.outputDir, `ec-export-${Date.now()}.${ext}`),
      filters: [{ name: label, extensions: [ext] }],
    });
    if (canceled || !filePath) return { ok: false, canceled: true };
    const out = format === 'har' ? store.exportHar(filePath) : store.exportJsonl(filePath);
    return { ok: true, path: out };
  });

  ipcMain.handle('app:open-path', (_e, p) => { shell.openPath(p); return { ok: true }; });
  ipcMain.handle('app:open-external', (_e, url) => { shell.openExternal(url); return { ok: true }; });
}

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
  });
  app.whenReady().then(bootstrap);
}

app.on('window-all-closed', () => {
  if (proxy) proxy.stop().catch(() => {});
  if (store) store.close();
  if (process.platform !== 'darwin') app.quit();
});

app.on('activate', () => {
  if (BrowserWindow.getAllWindows().length === 0) createWindow();
});
