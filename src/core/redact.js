'use strict';

/**
 * 脱敏：把请求/响应里敏感字段的值替换成掩码。
 * 支持 JSON、application/x-www-form-urlencoded、query string；其它类型原样保留。
 */

function maskValue(value) {
  if (value === null || value === undefined) return value;
  if (typeof value !== 'string') {
    if (typeof value === 'number' || typeof value === 'boolean') return '***';
    return '***';
  }
  const v = value.trim();
  if (!v) return v;
  // "Bearer xxx" / "Basic xxx" 这类带凭据前缀的，保留前缀、整体掩码凭据部分
  if (/\s/.test(v)) {
    const parts = v.split(/\s+/);
    return parts.length === 2 ? `${parts[0]} ***` : '***';
  }
  if (v.length <= 8) return '***';
  return `${v.slice(0, 4)}***(${v.length})`;
}

function isSensitiveKey(key, keys) {
  const k = String(key).toLowerCase();
  return keys.some((rk) => k.includes(String(rk).toLowerCase()));
}

function redactObject(obj, keys) {
  if (Array.isArray(obj)) return obj.map((v) => redactObject(v, keys));
  if (obj === null || typeof obj !== 'object') return obj;
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (isSensitiveKey(k, keys)) {
      out[k] = maskValue(v);
    } else if (v && typeof v === 'object') {
      out[k] = redactObject(v, keys);
    } else {
      out[k] = v;
    }
  }
  return out;
}

function redactJsonText(text, keys) {
  try {
    const parsed = JSON.parse(text);
    return JSON.stringify(redactObject(parsed, keys));
  } catch {
    return text;
  }
}

function redactFormText(text, keys) {
  const params = new URLSearchParams(text);
  let changed = false;
  for (const [k] of [...params.entries()]) {
    if (isSensitiveKey(k, keys)) {
      params.set(k, maskValue(params.get(k)));
      changed = true;
    }
  }
  return changed ? params.toString() : text;
}

function redactQuery(url, keys) {
  try {
    const u = new URL(url);
    let changed = false;
    for (const [k] of [...u.searchParams.entries()]) {
      if (isSensitiveKey(k, keys)) {
        u.searchParams.set(k, maskValue(u.searchParams.get(k)));
        changed = true;
      }
    }
    return changed ? u.toString() : url;
  } catch {
    return url;
  }
}

function redactHeaders(headers, keys) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    out[k] = isSensitiveKey(k, keys) ? maskValue(v) : v;
  }
  return out;
}

/** 根据 content-type 对 body 文本做脱敏 */
function redactBody(text, contentType, keys) {
  if (text === null || text === undefined || text === '') return text;
  const ct = String(contentType || '').toLowerCase();
  if (ct.includes('json')) return redactJsonText(text, keys);
  if (ct.includes('x-www-form-urlencoded')) return redactFormText(text, keys);
  return text;
}

module.exports = {
  maskValue,
  redactObject,
  redactBody,
  redactHeaders,
  redactQuery,
  isSensitiveKey,
};
