'use strict';

const fs = require('fs');
const path = require('path');
const { EventEmitter } = require('events');

/**
 * 抓包记录仓库：
 *  - 内存环形缓冲（给界面用）
 *  - JSONL 落盘（给归档/分析用）
 *  - 支持导出 JSONL 与 HAR 1.2
 */
class CaptureStore extends EventEmitter {
  constructor(options = {}) {
    super();
    this.outputDir = options.outputDir || path.join(process.cwd(), 'captures');
    this.maxRecords = options.maxRecords || 2000;
    this.records = [];
    this.seq = 0;
    this.stream = null;
    this.filePath = null;
  }

  _ensureStream() {
    if (this.stream) return this.stream;
    fs.mkdirSync(this.outputDir, { recursive: true });
    const day = new Date().toISOString().slice(0, 10);
    this.filePath = path.join(this.outputDir, `ec-${day}.jsonl`);
    this.stream = fs.createWriteStream(this.filePath, { flags: 'a' });
    this.stream.on('error', (e) => console.error('[store] 写入失败:', e.message));
    return this.stream;
  }

  /**
   * 写入一条记录。
   * 带 uuid 的记录（WebSocket 等长连接）走 upsert：同 uuid 覆盖更新，界面可看到实时增长。
   */
  add(record) {
    const existingIdx = record.uuid
      ? this.records.findIndex((r) => r.uuid === record.uuid)
      : -1;

    let full;
    if (existingIdx >= 0) {
      full = { ...this.records[existingIdx], ...record };
      this.records[existingIdx] = full;
    } else {
      this.seq += 1;
      full = { id: this.seq, ...record };
      this.records.push(full);
      if (this.records.length > this.maxRecords) {
        this.records.splice(0, this.records.length - this.maxRecords);
      }
    }

    try {
      this._ensureStream().write(`${JSON.stringify(full)}\n`);
    } catch (err) {
      console.error('[store] 落盘失败:', err.message);
    }
    this.emit('record', full);
    return full;
  }

  list(query = {}) {
    const { q = '', method = '', host = '', status = '', limit = 500, offset = 0 } = query;
    let items = this.records;
    if (method) items = items.filter((r) => r.method === method);
    if (host) items = items.filter((r) => String(r.host || '').includes(host));
    if (status) items = items.filter((r) => String(r.status || '') === status);
    if (q) {
      const needle = String(q).toLowerCase();
      items = items.filter((r) =>
        String(r.url || '').toLowerCase().includes(needle) ||
        String(r.method || '').toLowerCase().includes(needle) ||
        String(r.host || '').toLowerCase().includes(needle));
    }
    const total = items.length;
    const start = Math.max(0, Number(offset) || 0);
    const size = Math.min(Math.max(1, Number(limit) || 500), 5000);
    return { total, items: items.slice(start, start + size).map(summarize) };
  }

  get(id) {
    return this.records.find((r) => r.id === Number(id)) || null;
  }

  clear() {
    this.records = [];
    this.emit('cleared');
  }

  stats() {
    const byHost = {};
    const byMethod = {};
    let bytes = 0;
    for (const r of this.records) {
      byHost[r.host] = (byHost[r.host] || 0) + 1;
      byMethod[r.method] = (byMethod[r.method] || 0) + 1;
      bytes += r.respSize || 0;
    }
    return {
      total: this.records.length,
      bytes,
      byHost: Object.entries(byHost).sort((a, b) => b[1] - a[1]).slice(0, 50),
      byMethod,
    };
  }

  exportJsonl(destPath) {
    const p = destPath || path.join(this.outputDir, `ec-export-${Date.now()}.jsonl`);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, this.records.map((r) => JSON.stringify(r)).join('\n') + '\n', 'utf8');
    return p;
  }

  exportHar(destPath) {
    const p = destPath || path.join(this.outputDir, `ec-export-${Date.now()}.har`);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, JSON.stringify(this.toHar(), null, 2), 'utf8');
    return p;
  }

  toHar() {
    const entries = this.records.map((r) => {
      const u = safeUrl(r.url);
      const queryString = u
        ? [...u.searchParams.entries()].map(([name, value]) => ({ name, value }))
        : [];
      const reqHeaders = Object.entries(r.reqHeaders || {}).map(([name, value]) => ({ name, value: String(value) }));
      const respHeaders = Object.entries(r.respHeaders || {}).map(([name, value]) => ({ name, value: String(value) }));
      const reqBody = r.reqBody || '';
      const respBody = r.respBody || '';
      return {
        startedDateTime: new Date(r.ts).toISOString(),
        time: Math.max(0, (r.durationMs || 0)),
        request: {
          method: r.method,
          url: r.url,
          httpVersion: r.httpVersion || 'HTTP/1.1',
          cookies: [],
          headers: reqHeaders,
          queryString,
          postData: reqBody
            ? { mimeType: r.reqContentType || 'application/octet-stream', text: reqBody }
            : undefined,
          headersSize: -1,
          bodySize: reqBody.length,
        },
        response: {
          status: r.status || 0,
          statusText: r.statusText || '',
          httpVersion: r.httpVersion || 'HTTP/1.1',
          cookies: [],
          headers: respHeaders,
          content: {
            size: respBody.length,
            mimeType: r.respContentType || 'application/octet-stream',
            text: respBody,
          },
          redirectURL: (respHeaders.find((h) => h.name.toLowerCase() === 'location') || {}).value || '',
          headersSize: -1,
          bodySize: respBody.length,
        },
        cache: {},
        timings: { send: 0, wait: r.durationMs || 0, receive: 0 },
        _source: 'ec-recorder',
      };
    });
    return {
      log: {
        version: '1.2',
        creator: { name: 'ec-recorder', version: '0.1.0' },
        entries,
      },
    };
  }

  close() {
    if (this.stream) {
      this.stream.end();
      this.stream = null;
    }
  }
}

function safeUrl(u) {
  try {
    return new URL(u);
  } catch {
    return null;
  }
}

/** 列表视图用的精简结构，避免把大 body 全部推给渲染进程 */
function summarize(r) {
  return {
    id: r.id,
    ts: r.ts,
    kind: r.kind || 'http',
    method: r.method,
    url: r.url,
    host: r.host,
    path: r.path,
    status: r.status,
    durationMs: r.durationMs,
    reqSize: r.reqSize,
    respSize: r.respSize,
    reqContentType: r.reqContentType,
    respContentType: r.respContentType,
    error: r.error,
    redacted: r.redacted,
    wsCount: r.wsMessages ? r.wsMessages.length : 0,
  };
}

module.exports = { CaptureStore, summarize };
