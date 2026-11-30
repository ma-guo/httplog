'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const yaml = require('../src/core/yaml');

test('设置对象可以 YAML 序列化并还原', () => {
  const config = {
    port: 8899,
    autoStart: true,
    sslCaDir: '/Users/demo/.ec-recorder/ca',
    outputDir: '/Users/demo/ECRecorder/captures',
    rules: {
      enabled: true,
      hosts: ['*.example.com', 'api.example.com'],
      urlInclude: [],
      urlExclude: ['.png', '.woff2'],
      methods: ['GET', 'POST'],
      saveBody: false,
      maxBodyBytes: 262144,
      redact: true,
    },
    redactKeys: ['token', 'mobile'],
    maxRecordsInMemory: 2000,
  };

  const text = yaml.stringify(config);
  assert.match(text, /hosts:\n    - "\*\.example\.com"/);
  assert.deepEqual(yaml.parse(text), config);
});

test('解析支持注释、文档标记、行内数组与引号', () => {
  const parsed = yaml.parse(`---
# 注释
port: 8899
autoStart: false
rules:
  hosts: [a.com, "b.com"]
  methods:
    - GET
    - "POST"
  maxBodyBytes: 1024 # 行尾注释
redactKeys:
  - 'token'
...
`);
  assert.equal(parsed.port, 8899);
  assert.equal(parsed.autoStart, false);
  assert.deepEqual(parsed.rules.hosts, ['a.com', 'b.com']);
  assert.deepEqual(parsed.rules.methods, ['GET', 'POST']);
  assert.equal(parsed.rules.maxBodyBytes, 1024);
  assert.deepEqual(parsed.redactKeys, ['token']);
});

test('字符串形式的数字和布尔值加引号后仍是字符串', () => {
  const config = { port: '8899', enabled: 'true', path: 'a: b' };
  assert.deepEqual(yaml.parse(yaml.stringify(config)), config);
});

test('拒绝无法识别的行与不安全的键', () => {
  assert.throws(() => yaml.parse('port 8899'), /无法解析|不是有效/);
  const parsed = yaml.parse('__proto__:\n  polluted: true\nport: 8899');
  assert.equal(parsed.port, 8899);
  assert.equal({}.polluted, undefined);
});
