import test from 'node:test';
import assert from 'node:assert/strict';
import { TokenBucket, urlKey, classifyUrl, rootOf, isWildcardAnswer, Wildcards, hamming, providerOf, normDomain } from '../src/util.js';

test('rootOf devolve o sufixo mais específico', () => {
  const roots = new Set(['example.com', 'api.example.com']);
  assert.equal(rootOf('a.b.api.example.com', roots), 'api.example.com');
  assert.equal(rootOf('x.other.org', roots), '');
});

test('TokenBucket respeita a taxa', () => {
  const b = new TokenBucket(2, 2);
  assert.ok(b.tryTake(1)); assert.ok(b.tryTake(1)); assert.ok(!b.tryTake(1));
  assert.ok(new TokenBucket(0).tryTake(1000));          // 0 = sem limite
});

test('urlKey deduplica ids e ignora estáticos', () => {
  const a = urlKey('https://a.example.com/user/1?id=5'), b = urlKey('https://a.example.com/user/2?id=9');
  assert.equal(a?.key, b?.key);
  assert.equal(urlKey('https://a.example.com/logo.png'), null);
  assert.equal(urlKey('ftp://a.example.com/x'), null);
});

test('classifyUrl', () => {
  assert.equal(classifyUrl('https://a.com/.env'), 'segredos');
  assert.equal(classifyUrl('https://a.com/db.sql'), 'backup');
  assert.equal(classifyUrl('https://a.com/index.html'), 'outros');
});

test('wildcard: respostas dentro do conjunto são descartadas', async () => {
  assert.ok(isWildcardAnswer(['1.1.1.1'], new Set(['1.1.1.1', '2.2.2.2'])));
  assert.ok(!isWildcardAnswer(['3.3.3.3'], new Set(['1.1.1.1'])));
  assert.ok(!isWildcardAnswer(['1.1.1.1'], new Set()));
  let calls = 0;
  const w = new Wildcards(async (names) => { calls++; assert.equal(names.length, 3); return [['9.9.9.9'], ['9.9.9.9'], []]; });
  assert.deepEqual([...(await w.get('example.com'))], ['9.9.9.9']);
  await w.get('example.com');
  assert.equal(calls, 1);                                // uma sondagem por zona
});

test('misc', () => {
  assert.equal(hamming(0b1011n, 0b0001n), 2);
  assert.equal(providerOf('foo.github.io'), 'GitHub Pages');
  assert.equal(normDomain('https://*.Example.com:443/x'), 'example.com');
});

import { parseResolvers, shotKey } from '../src/util.js';

test('parseResolvers ignora comentários, lixo, IPs inválidos e repetidos', () => {
  const r = parseResolvers('# x\n1.1.1.1\n 8.8.8.8 # g\n\nlixo\n999.1.1.1\n1.1.1.1\n2001:4860:4860::8888\n9.9.9.9:53, 149.112.112.112');
  assert.deepEqual(r, ['1.1.1.1', '8.8.8.8', '2001:4860:4860::8888', '9.9.9.9:53', '149.112.112.112']);
});

test('shotKey ignora barra final e porta padrão, mas não confunde portas trocadas', () => {
  assert.equal(shotKey('https://a.com:443/'), 'https://a.com');
  assert.equal(shotKey('http://a.com:80/x'), 'http://a.com/x');
  assert.equal(shotKey('HTTP://A.com:8080/'), 'http://a.com:8080');
  assert.notEqual(shotKey('http://a.com:443'), shotKey('http://a.com'));
  assert.notEqual(shotKey('https://a.com:80'), shotKey('https://a.com'));
});
