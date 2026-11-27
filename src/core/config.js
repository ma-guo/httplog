'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');

const DEFAULT_REDACT_KEYS = [
  'token', 'authorization', 'password', 'passwd', 'pwd', 'secret', 'cookie',
  'sessionid', 'session_id', 'access_token', 'refresh_token', 'accessToken',
  'refreshToken', 'sign', 'signature', 'secretkey', 'appsecret', 'idcard',
  'idno', 'bankcard', 'mobile', 'phone', 'mobilephone', 'tel',
];

function defaultConfig() {
  const home = os.homedir();
  return {
    port: 8899,
    autoStart: true,
    sslCaDir: path.join(home, '.ec-recorder', 'ca'),
    outputDir: path.join(home, 'ECRecorder', 'captures'),
    rules: {
      enabled: true,
      urlInclude: [],
      urlExclude: ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.woff', '.woff2', '.ttf', '.mp4', '.ico'],
      hosts: [],
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
      saveBody: true,
      maxBodyBytes: 262144,
      redact: true,
    },
    redactKeys: DEFAULT_REDACT_KEYS.slice(),
    maxRecordsInMemory: 2000,
  };
}

function deepMerge(base, patch) {
  if (Array.isArray(base) || Array.isArray(patch)) {
    return patch === undefined ? base : patch;
  }
  if (typeof base !== 'object' || base === null) {
    return patch === undefined ? base : patch;
  }
  const out = { ...base };
  for (const [k, v] of Object.entries(patch || {})) {
    out[k] = deepMerge(base[k], v);
  }
  return out;
}

function loadConfig(configPath) {
  const base = defaultConfig();
  if (!configPath || !fs.existsSync(configPath)) return base;
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    return deepMerge(base, raw);
  } catch (err) {
    console.error('[config] 读取失败，回退默认配置:', err.message);
    return base;
  }
}

function saveConfig(configPath, config) {
  if (!configPath) return;
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2), 'utf8');
}

module.exports = { defaultConfig, loadConfig, saveConfig, deepMerge, DEFAULT_REDACT_KEYS };
