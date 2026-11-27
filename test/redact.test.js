'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const { redactBody, redactHeaders, redactQuery, maskValue } = require('../src/core/redact');

const KEYS = ['token', 'mobile', 'authorization'];

test('maskValue 保留前 4 位并标注长度', () => {
  assert.equal(maskValue('abcdefghijkl'), 'abcd***(12)');
  assert.equal(maskValue('short'), '***');
  assert.equal(maskValue(''), '');
  assert.equal(maskValue(12345), '***');
});

test('JSON body 递归脱敏', () => {
  const body = JSON.stringify({ user: { name: '张三', mobile: '13800001111' }, token: 'abcdefgh1234' });
  const out = JSON.parse(redactBody(body, 'application/json', KEYS));
  assert.equal(out.user.name, '张三');
  assert.equal(out.user.mobile, '1380***(11)');
  assert.equal(out.token, 'abcd***(12)');
});

test('form body 脱敏', () => {
  const out = redactBody('user=zhang&mobile=13800001111', 'application/x-www-form-urlencoded', KEYS);
  assert.match(out, /user=zhang/);
  assert.match(out, /mobile=1380\*\*\*/);
});

test('非 JSON body 原样保留', () => {
  const out = redactBody('hello=world', 'text/plain', KEYS);
  assert.equal(out, 'hello=world');
});

test('query 参数脱敏', () => {
  const out = redactQuery('https://x.com/a?token=abcdefgh1234&page=2', KEYS);
  assert.match(out, /page=2/);
  assert.match(out, /token=abcd\*\*\*/);
});

test('请求头脱敏', () => {
  const out = redactHeaders({ 'content-type': 'application/json', authorization: 'Bearer abcdefgh1234' }, KEYS);
  assert.equal(out['content-type'], 'application/json');
  assert.equal(out.authorization, 'Bearer ***');
});

test('非法 JSON 不抛异常', () => {
  assert.equal(redactBody('{bad json', 'application/json', KEYS), '{bad json');
});
