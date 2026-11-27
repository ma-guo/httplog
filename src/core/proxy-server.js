'use strict';

const fs = require('fs');
const path = require('path');
const { Proxy } = require('http-mitm-proxy');

const { matchRules } = require('./rules');
const { redactBody, redactHeaders, redactQuery } = require('./redact');

const SWEEP_INTERVAL_MS = 5000;
const STALE_AFTER_MS = 30000;

/**
 * MITM 代理封装。
 *
 * http-mitm-proxy 1.1.0 的实测行为（踩过的坑都记在这）：
 *  - listen({host}) 必须显式传 '127.0.0.1'，默认 'localhost' 在部分环境解析到 IPv6 导致连不上
 *  - ctx.clientToProxyRequest.url 只有 path，完整 URL 要用 proxyToServerRequestOptions 重建
 *  - 请求/响应体不在 rawData 里，必须用 onRequestData / onResponseData 累积
 *  - onRequestEnd / onResponseEnd 这两个钩子「定义了但从未被调用」，不能拿来收尾
 *  - 收尾改用上游响应 serverToProxyResponse 的 'end' 事件，另加超时兜底扫描
 *  - CA 生成在 <sslCaDir>/certs/ca.pem，listen() 之后即存在
 *  - ctx.uuid 是单次请求的关联键，用来把各阶段串起来
 */
class RecorderProxy {
  constructor({ config, store, onStatus } = {}) {
    this.config = config;
    this.store = store;
    this.onStatus = onStatus || (() => {});
    this.proxy = null;
    this.running = false;
    this.error = null;
    this.activePort = null;
    this.pending = new Map(); // uuid -> 累积中的记录
    this.sweeper = null;
    this._chain = Promise.resolve();
  }

  /* -------------------- 生命周期 -------------------- */

  /**
   * 启停都串行化到同一条 Promise 链上。
   * 否则会出现「启动进行中时改端口」→ 旧端口的 start 迟到覆盖新状态，
   * 结果代理还监听在旧端口、界面却显示新端口。
   */
  start() {
    this._chain = this._chain.then(() => this._doStart(), () => this._doStart());
    return this._chain;
  }

  stop() {
    this._chain = this._chain.then(() => this._doStop(), () => this._doStop());
    return this._chain;
  }

  restart() {
    this._chain = this._chain
      .then(() => this._doStop(), () => this._doStop())
      .then(() => this._doStart(), () => this._doStart());
    return this._chain;
  }

  applyConfig(config) {
    const portChanged = this.activePort !== null && this.activePort !== config.port;
    this.config = config;
    if (this.running || portChanged) this.restart();
  }

  async _doStart() {
    if (this.running) return this.getStatus();
    const { port, sslCaDir } = this.config;
    try {
      fs.mkdirSync(sslCaDir, { recursive: true });
    } catch (e) {
      this.error = `无法创建 CA 目录 ${sslCaDir}：${e.message}`;
      this._emitStatus();
      return this.getStatus();
    }

    const proxy = new Proxy();
    proxy.onRequest((ctx, cb) => { this._onRequest(ctx); cb(); });
    proxy.onRequestData((ctx, chunk, cb) => { this._onRequestData(ctx, chunk); cb(null, chunk); });
    proxy.onResponse((ctx, cb) => { this._onResponse(ctx); cb(); });
    proxy.onResponseData((ctx, chunk, cb) => { this._onResponseData(ctx, chunk); cb(null, chunk); });
    proxy.onError((ctx, err, kind) => { this._onError(ctx, err, kind); });
    proxy.onWebSocketConnection((ctx, cb) => { this._onWsConnection(ctx); cb(); });
    proxy.onWebSocketFrame((ctx, type, fromServer, data, flags, cb) => {
      this._onWsFrame(ctx, type, fromServer, data);
      cb(null, data, flags);
    });
    proxy.onWebSocketClose((ctx, code, reason, cb) => {
      this._onWsClose(ctx, code);
      cb(null);
    });

    try {
      await new Promise((resolve, reject) => {
        proxy.listen({ port, host: '127.0.0.1', sslCaDir, keepAlive: true, timeout: 30000 }, (err) => {
          if (err) reject(err instanceof Error ? err : new Error(String(err))); else resolve();
        });
      });
    } catch (e) {
      this.error = e && e.message ? e.message : String(e);
      this._emitStatus();
      try { proxy.close(); } catch { /* ignore */ }
      return this.getStatus();
    }

    this.proxy = proxy;
    this.running = true;
    this.activePort = port;
    this.error = null;
    this._startSweeper();
    this._emitStatus();
    return this.getStatus();
  }

  async _doStop() {
    if (this.sweeper) { clearInterval(this.sweeper); this.sweeper = null; }
    // 停止时把没收尾的记录补齐，避免丢数据
    for (const rec of [...this.pending.values()]) {
      this.pending.delete(rec.uuid);
      this._finalize(rec);
    }
    if (this.proxy) {
      try { this.proxy.close(); } catch { /* ignore */ }
      this.proxy = null;
    }
    this.running = false;
    this.activePort = null;
    this._emitStatus();
    return this.getStatus();
  }

  getStatus() {
    return {
      running: this.running,
      port: this.activePort || this.config.port,
      host: '127.0.0.1',
      caPath: this.caPath(),
      caReady: !!this.caPath(),
      error: this.error,
      pending: this.pending.size,
    };
  }

  caPath() {
    const p = path.join(this.config.sslCaDir, 'certs', 'ca.pem');
    return fs.existsSync(p) ? p : null;
  }

  async ensureCa() {
    const p = this.caPath();
    if (p) return p;
    // listen() 之后 CA 是异步落盘的，最多等 3 秒
    for (let i = 0; i < 30; i += 1) {
      await new Promise((r) => setTimeout(r, 100));
      const found = this.caPath();
      if (found) return found;
    }
    return null;
  }

  _emitStatus() {
    try { this.onStatus(this.getStatus()); } catch { /* ignore */ }
  }

  _startSweeper() {
    if (this.sweeper) clearInterval(this.sweeper);
    this.sweeper = setInterval(() => {
      const now = Date.now();
      for (const rec of [...this.pending.values()]) {
        // WebSocket 是长连接，不做超时清理
        if (rec.kind === 'ws') continue;
        if (now - rec.ts > STALE_AFTER_MS) {
          this.pending.delete(rec.uuid);
          this._finalize(rec);
        }
      }
    }, SWEEP_INTERVAL_MS);
    if (this.sweeper.unref) this.sweeper.unref();
  }

  /* -------------------- HTTP 各阶段 -------------------- */

  _onRequest(ctx) {
    const req = ctx.clientToProxyRequest;
    const opts = ctx.proxyToServerRequestOptions || {};
    if (!req) return;

    const isSSL = !!ctx.isSSL;
    const host = opts.host || '';
    const port = opts.port || (isSSL ? 443 : 80);
    const protocol = isSSL ? 'https' : 'http';
    const defaultPort = protocol === 'https' ? 443 : 80;
    const portPart = Number(port) === defaultPort ? '' : `:${port}`;
    const rawUrl = `${protocol}://${host}${portPart}${opts.path || req.url || '/'}`;

    const rules = this.config.rules || {};
    if (!matchRules(rules, { method: req.method, url: rawUrl, host })) return;

    this.pending.set(ctx.uuid, {
      uuid: ctx.uuid,
      ts: Date.now(),
      kind: 'http',
      method: req.method,
      url: rawUrl,
      host,
      path: opts.path || req.url || '/',
      httpVersion: `HTTP/${req.httpVersion || '1.1'}`,
      reqHeaders: { ...req.headers },
      reqContentType: req.headers['content-type'] || '',
      respHeaders: {},
      reqChunks: [],
      respChunks: [],
      reqSize: 0,
      respSize: 0,
      redacted: false,
      finalized: false,
    });
  }

  _onRequestData(ctx, chunk) {
    const rec = this.pending.get(ctx.uuid);
    if (!rec || !chunk) return;
    rec.reqSize += chunk.length;
    if (rec.reqChunks.length < 500) rec.reqChunks.push(chunk);
  }

  _onResponse(ctx) {
    const rec = this.pending.get(ctx.uuid);
    if (!rec) return;
    const res = ctx.serverToProxyResponse;
    if (res) {
      rec.status = res.statusCode;
      rec.statusText = res.statusMessage || '';
      rec.respHeaders = { ...res.headers };
      rec.respContentType = res.headers['content-type'] || '';

      // 收尾点：上游响应读完
      const done = () => {
        const r = this.pending.get(ctx.uuid);
        if (r) { this.pending.delete(ctx.uuid); this._finalize(r); }
      };
      res.on('end', done);
      res.on('aborted', done);
      res.on('error', done);
    }
  }

  _onResponseData(ctx, chunk) {
    const rec = this.pending.get(ctx.uuid);
    if (!rec || !chunk) return;
    rec.respSize += chunk.length;
    if (rec.respChunks.length < 500) rec.respChunks.push(chunk);
  }

  _onError(ctx, err, kind) {
    const rec = ctx && ctx.uuid ? this.pending.get(ctx.uuid) : null;
    const message = (err && err.message) || kind || 'unknown error';
    if (rec) {
      this.pending.delete(ctx.uuid);
      rec.error = message;
      this._finalize(rec);
    }
  }

  /* -------------------- WebSocket -------------------- */

  _onWsConnection(ctx) {
    if (!ctx || !ctx.url) return;
    this.pending.set(ctx.uuid, {
      uuid: ctx.uuid,
      ts: Date.now(),
      kind: 'ws',
      method: 'WS',
      url: ctx.url,
      host: safeHost(ctx.url),
      path: safePath(ctx.url),
      httpVersion: 'WebSocket',
      reqHeaders: {},
      respHeaders: {},
      wsMessages: [],
      reqSize: 0,
      respSize: 0,
      redacted: false,
      finalized: false,
    });
  }

  _onWsFrame(ctx, type, fromServer, data) {
    if (type !== 'message' || !data) return;
    const rec = this.pending.get(ctx.uuid);
    if (!rec) return;
    const text = Buffer.isBuffer(data) ? data.toString('utf8') : String(data);
    if (!text) return;
    rec.wsMessages.push({
      ts: Date.now(),
      dir: fromServer ? 'server' : 'client',
      size: text.length,
      text: text.slice(0, 8192),
    });
    if (fromServer) rec.respSize += text.length; else rec.reqSize += text.length;
    // 长连接实时更新，界面能看到消息在涨
    this._finalize(rec, true);
  }

  _onWsClose(ctx, code) {
    const rec = this.pending.get(ctx.uuid);
    if (!rec) return;
    this.pending.delete(ctx.uuid);
    rec.wsCloseCode = code;
    this._finalize(rec);
  }

  /* -------------------- 落盘 -------------------- */

  _finalize(rec, upsert = false) {
    if (rec.finalized && !upsert) return;
    rec.finalized = true;

    const rules = this.config.rules || {};
    const keys = this.config.redactKeys || [];
    const max = Number(rules.maxBodyBytes) || 262144;

    let reqBody = '';
    if (rules.saveBody !== false && rec.reqChunks.length) {
      reqBody = Buffer.concat(rec.reqChunks).toString('utf8');
      if (reqBody.length > max) reqBody = `${reqBody.slice(0, max)}\n...[截断，共 ${reqBody.length} 字节]`;
    }

    let respBody = '';
    if (rules.saveBody !== false && rec.respChunks.length) {
      respBody = Buffer.concat(rec.respChunks).toString('utf8');
      if (respBody.length > max) respBody = `${respBody.slice(0, max)}\n...[截断，共 ${respBody.length} 字节]`;
    }

    let url = rec.url;
    let reqHeaders = rec.reqHeaders || {};
    let respHeaders = rec.respHeaders || {};

    if (rules.redact) {
      const before = `${reqBody}${respBody}`;
      reqBody = redactBody(reqBody, rec.reqContentType, keys);
      respBody = redactBody(respBody, rec.respContentType, keys);
      reqHeaders = redactHeaders(reqHeaders, keys);
      respHeaders = redactHeaders(respHeaders, keys);
      url = redactQuery(url, keys);
      rec.redacted = before !== `${reqBody}${respBody}`;
    }

    const record = {
      uuid: rec.uuid,
      ts: rec.ts,
      kind: rec.kind || 'http',
      method: rec.method,
      url,
      host: rec.host,
      path: rec.path,
      status: rec.status || 0,
      statusText: rec.statusText || '',
      httpVersion: rec.httpVersion,
      durationMs: Date.now() - rec.ts,
      reqHeaders,
      respHeaders,
      reqContentType: rec.reqContentType || '',
      respContentType: rec.respContentType || '',
      reqBody,
      respBody,
      reqSize: rec.reqSize,
      respSize: rec.respSize,
      error: rec.error || null,
      redacted: !!rec.redacted,
    };

    if (rec.wsMessages) record.wsMessages = rec.wsMessages;
    if (rec.wsCloseCode !== undefined) record.wsCloseCode = rec.wsCloseCode;

    if (this.store) this.store.add(record);
  }
}

function safeHost(u) {
  try { return new URL(u).host; } catch { return ''; }
}
function safePath(u) {
  try { const x = new URL(u); return x.pathname + x.search; } catch { return u; }
}

module.exports = { RecorderProxy };
