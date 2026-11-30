'use strict';

/**
 * 极简 YAML 读写工具，只覆盖设置文件需要的数据结构：
 * 对象、字符串数组、布尔、数字、null 与嵌套对象。
 * 读取时兼容常见的缩进块、行内数组 / 对象、引号、注释与简单块字符串。
 */

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isUnsafeKey(key) {
  return key === '__proto__' || key === 'constructor' || key === 'prototype';
}

function quote(str) {
  return JSON.stringify(str);
}

function needsQuote(str) {
  if (str === '') return true;
  // YAML 布尔、null、数字等会被解析成其他类型，必须加引号保持字符串
  if (/^(true|false|null|~|yes|no|on|off)$/i.test(str)) return true;
  if (/^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$/.test(str)) return true;
  // 以 YAML 特殊字符开头
  if (/^[*&!|>{}\[\]@`"'#,?:-]/.test(str)) return true;
  // 包含会破坏纯量语法的字符
  if (/[:#]/.test(str) || /\s$/.test(str) || /^\s/.test(str)) return true;
  if (/[\r\n\t]/.test(str)) return true;
  return false;
}

function scalarToString(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  const str = String(value);
  return needsQuote(str) ? quote(str) : str;
}

function keyToString(key) {
  const str = String(key);
  return needsQuote(str) ? quote(str) : str;
}

function stringify(obj, indent = 0) {
  const pad = ' '.repeat(indent);
  const lines = [];

  if (Array.isArray(obj)) {
    if (!obj.length) return `${pad}[]`;
    for (const item of obj) {
      if (isPlainObject(item)) {
        lines.push(`${pad}-`);
        lines.push(stringify(item, indent + 2));
      } else if (Array.isArray(item)) {
        lines.push(`${pad}-`);
        lines.push(stringify(item, indent + 2));
      } else {
        lines.push(`${pad}- ${scalarToString(item)}`);
      }
    }
    return lines.join('\n');
  }

  if (isPlainObject(obj)) {
    const entries = Object.entries(obj);
    if (!entries.length) return `${pad}{}`;
    for (const [key, value] of entries) {
      if (isPlainObject(value) || Array.isArray(value)) {
        if (isPlainObject(value) && !Object.keys(value).length) {
          lines.push(`${pad}${keyToString(key)}: {}`);
        } else if (Array.isArray(value) && !value.length) {
          lines.push(`${pad}${keyToString(key)}: []`);
        } else {
          lines.push(`${pad}${keyToString(key)}:`);
          lines.push(stringify(value, indent + 2));
        }
      } else {
        lines.push(`${pad}${keyToString(key)}: ${scalarToString(value)}`);
      }
    }
    return lines.join('\n');
  }

  return `${pad}${scalarToString(obj)}`;
}

/* ---------------- 解析 ---------------- */

function stripComment(text) {
  let quoteChar = null;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoteChar === '"') {
      if (escaped) { escaped = false; continue; }
      if (ch === '\\') { escaped = true; continue; }
      if (ch === '"') quoteChar = null;
      continue;
    }
    if (quoteChar === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") { i++; continue; }
        quoteChar = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") { quoteChar = ch; continue; }
    if (ch === '#' && (i === 0 || /\s/.test(text[i - 1]))) {
      return text.slice(0, i);
    }
  }
  return text;
}

function splitKeyValue(text) {
  let quoteChar = null;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoteChar === '"') {
      if (escaped) { escaped = false; continue; }
      if (ch === '\\') { escaped = true; continue; }
      if (ch === '"') quoteChar = null;
      continue;
    }
    if (quoteChar === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") { i++; continue; }
        quoteChar = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") { quoteChar = ch; continue; }
    if (ch === ':' && (i === text.length - 1 || /\s/.test(text[i + 1]))) {
      return { key: text.slice(0, i).trim(), rest: text.slice(i + 1).trim() };
    }
  }
  return null;
}

function splitFlow(text) {
  const parts = [];
  let quoteChar = null;
  let escaped = false;
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoteChar === '"') {
      if (escaped) { escaped = false; continue; }
      if (ch === '\\') { escaped = true; continue; }
      if (ch === '"') quoteChar = null;
      continue;
    }
    if (quoteChar === "'") {
      if (ch === "'") {
        if (text[i + 1] === "'") { i++; continue; }
        quoteChar = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") { quoteChar = ch; continue; }
    if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') depth--;
    else if (ch === ',' && depth === 0) {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(text.slice(start).trim());
  return parts.filter((p) => p !== '');
}

function parseQuoted(text) {
  if (text.startsWith('"')) {
    try {
      return JSON.parse(text);
    } catch {
      throw new Error(`无效的双引号字符串：${text}`);
    }
  }
  // 单引号：内部两个单引号表示一个单引号
  return text.slice(1, -1).replace(/''/g, "'");
}

function parseScalar(text) {
  const value = text.trim();
  if (value === '') return null;
  if (value === '[]') return [];
  if (value === '{}') return {};

  if (value.startsWith('[') && value.endsWith(']')) {
    return splitFlow(value.slice(1, -1)).map(parseScalar);
  }
  if (value.startsWith('{') && value.endsWith('}')) {
    const obj = {};
    for (const part of splitFlow(value.slice(1, -1))) {
      const kv = splitKeyValue(part);
      if (!kv) throw new Error(`无效的行内对象：${part}`);
      const key = parseKey(kv.key);
      if (isUnsafeKey(key)) continue;
      obj[key] = parseScalar(kv.rest);
    }
    return obj;
  }

  if ((value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))) {
    return parseQuoted(value);
  }

  if (/^(true|false)$/i.test(value)) return value.toLowerCase() === 'true';
  if (/^(null|~)$/i.test(value)) return null;
  if (/^[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?$/.test(value)) return Number(value);

  return value;
}

function parseKey(text) {
  const key = text.trim();
  if ((key.startsWith('"') && key.endsWith('"')) ||
      (key.startsWith("'") && key.endsWith("'"))) {
    return parseQuoted(key);
  }
  return key;
}

function isSeqLine(text) {
  return text === '-' || text.startsWith('- ');
}

function parseLines(text) {
  const rawLines = String(text).replace(/^\uFEFF/, '').split(/\r?\n/);
  const lines = [];
  for (const raw of rawLines) {
    if (!raw.trim()) continue;
    if (/^\s*#/.test(raw)) continue;
    const indentText = raw.match(/^[ \t]*/)[0];
    if (indentText.includes('\t')) throw new Error('YAML 缩进不能使用 Tab');
    const content = stripComment(raw.slice(indentText.length)).trimEnd();
    if (!content || content === '---' || content === '...') continue;
    lines.push({ indent: indentText.length, text: content });
  }
  return lines;
}

function parseBlock(lines, state, indent) {
  const line = lines[state.i];
  if (!line) return null;
  if (isSeqLine(line.text)) return parseSequence(lines, state, indent);
  return parseMapping(lines, state, indent);
}

function parseMapping(lines, state, indent) {
  const obj = {};
  while (state.i < lines.length) {
    const line = lines[state.i];
    if (line.indent < indent) break;
    if (line.indent > indent) throw new Error(`第 ${state.i + 1} 行缩进不正确`);
    if (isSeqLine(line.text)) break;

    const kv = splitKeyValue(line.text);
    if (!kv) throw new Error(`第 ${state.i + 1} 行不是有效的 key: value`);
    const key = parseKey(kv.key);
    state.i++;
    if (isUnsafeKey(key)) {
      if (kv.rest === '' && state.i < lines.length && lines[state.i].indent > indent) {
        parseBlock(lines, state, lines[state.i].indent);
      }
      continue;
    }

    if (kv.rest === '') {
      if (state.i < lines.length && lines[state.i].indent > indent) {
        obj[key] = parseBlock(lines, state, lines[state.i].indent);
      } else {
        obj[key] = null;
      }
    } else if (kv.rest === '|' || kv.rest === '>' ||
               /^[|>][-+]?$/.test(kv.rest)) {
      obj[key] = parseBlockScalar(lines, state, indent, kv.rest);
    } else {
      obj[key] = parseScalar(kv.rest);
    }
  }
  return obj;
}

function parseSequence(lines, state, indent) {
  const arr = [];
  while (state.i < lines.length) {
    const line = lines[state.i];
    if (line.indent < indent) break;
    if (line.indent > indent) throw new Error(`第 ${state.i + 1} 行缩进不正确`);
    if (!isSeqLine(line.text)) break;

    const rest = line.text === '-' ? '' : line.text.slice(2).trim();
    state.i++;

    if (rest === '') {
      if (state.i < lines.length && lines[state.i].indent > indent) {
        arr.push(parseBlock(lines, state, lines[state.i].indent));
      } else {
        arr.push(null);
      }
    } else if (splitKeyValue(rest)) {
      // 数组中的对象，例如：- name: demo
      const childIndent = indent + 2;
      const itemLines = [{ indent: childIndent, text: rest }];
      while (state.i < lines.length && lines[state.i].indent > indent) {
        itemLines.push(lines[state.i]);
        state.i++;
      }
      const innerState = { i: 0 };
      arr.push(parseBlock(itemLines, innerState, childIndent));
    } else {
      arr.push(parseScalar(rest));
    }
  }
  return arr;
}

function parseBlockScalar(lines, state, indent, marker) {
  const parts = [];
  let blockIndent = null;
  const folded = marker.startsWith('>');
  const strip = marker.includes('-');

  while (state.i < lines.length) {
    const line = lines[state.i];
    if (line.indent <= indent) break;
    if (blockIndent === null) blockIndent = line.indent;
    parts.push(line.text);
    state.i++;
  }

  if (!parts.length) return '';
  const separators = [];
  for (let i = 1; i < parts.length; i++) {
    const prev = parts[i - 1];
    const cur = parts[i];
    separators.push(folded && prev && cur ? ' ' : '\n');
  }
  let out = parts[0] + separators.map((sep, i) => sep + parts[i + 1]).join('');
  if (!strip) out += '\n';
  return out;
}

function parse(text) {
  const lines = parseLines(text);
  if (!lines.length) return null;
  const state = { i: 0 };
  const result = parseBlock(lines, state, lines[0].indent);
  if (state.i < lines.length) {
    throw new Error(`第 ${state.i + 1} 行无法解析`);
  }
  return result;
}

module.exports = { stringify, parse };
