'use strict';

/** 规则引擎：决定一条请求要不要被记录下来 */

function hostMatches(host, pattern) {
  const h = String(host || '').toLowerCase();
  const p = String(pattern || '').toLowerCase().trim();
  if (!p) return false;
  if (p.startsWith('*.')) {
    const suffix = p.slice(1); // ".example.com"
    return h === p.slice(2) || h.endsWith(suffix);
  }
  return h === p;
}

function matchRules(rules, meta) {
  const r = rules || {};
  if (r.enabled === false) return false;

  const methods = (r.methods || []).map((m) => String(m).toUpperCase());
  if (methods.length && !methods.includes(String(meta.method || '').toUpperCase())) return false;

  const hosts = (r.hosts || []).filter(Boolean);
  if (hosts.length && !hosts.some((h) => hostMatches(meta.host, h))) return false;

  const exclude = (r.urlExclude || []).filter(Boolean);
  if (exclude.length && exclude.some((k) => String(meta.url || '').includes(k))) return false;

  const include = (r.urlInclude || []).filter(Boolean);
  if (include.length && !include.some((k) => String(meta.url || '').includes(k))) return false;

  return true;
}

/** 把逗号/换行分隔的输入拆成数组 */
function parseList(input) {
  if (Array.isArray(input)) return input.map((s) => String(s).trim()).filter(Boolean);
  return String(input || '')
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

module.exports = { matchRules, hostMatches, parseList };
