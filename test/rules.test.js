'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { matchRules, hostMatches, parseList } = require('../src/core/rules');

test('hostMatches 支持精确、泛域名与自身匹配', () => {
  assert.equal(hostMatches('api.example.com', 'api.example.com'), true);
  assert.equal(hostMatches('api.example.com', 'example.com'), false);
  assert.equal(hostMatches('a.b.example.com', '*.example.com'), true);
  assert.equal(hostMatches('example.com', '*.example.com'), true);
  assert.equal(hostMatches('evil-example.com', '*.example.com'), false);
  assert.equal(hostMatches('', ''), false);
});

test('method 白名单', () => {
  const rules = { enabled: true, methods: ['GET', 'POST'] };
  assert.equal(matchRules(rules, { method: 'GET', url: '/x' }), true);
  assert.equal(matchRules(rules, { method: 'DELETE', url: '/x' }), false);
  // 未配置方法则不过滤
  assert.equal(matchRules({ enabled: true }, { method: 'DELETE', url: '/x' }), true);
});

test('URL 包含 / 排除', () => {
  const rules = { enabled: true, urlInclude: ['/api/customer'], urlExclude: ['.png'] };
  assert.equal(matchRules(rules, { method: 'GET', url: 'https://x/api/customer/1' }), true);
  assert.equal(matchRules(rules, { method: 'GET', url: 'https://x/api/other' }), false);
  assert.equal(matchRules(rules, { method: 'GET', url: 'https://x/api/customer/1.png' }), false);
});

test('域名白名单', () => {
  const rules = { enabled: true, hosts: ['api.example.com'] };
  assert.equal(matchRules(rules, { method: 'GET', url: 'https://api.example.com/x', host: 'api.example.com' }), true);
  assert.equal(matchRules(rules, { method: 'GET', url: 'https://other.com/x', host: 'other.com' }), false);
});

test('enabled=false 时一律不记录', () => {
  assert.equal(matchRules({ enabled: false }, { method: 'GET', url: '/x' }), false);
});

test('parseList 支持逗号与换行', () => {
  assert.deepEqual(parseList('a, b\nc,,  '), ['a', 'b', 'c']);
  assert.deepEqual(parseList(['x', ' y ']), ['x', 'y']);
  assert.deepEqual(parseList(''), []);
});
