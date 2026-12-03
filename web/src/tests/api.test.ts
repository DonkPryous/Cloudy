import assert from 'node:assert/strict';
import { test } from 'node:test';
import { forgetSession, login, request } from '../api';
import { ApiError, describeError } from '../errors';
import { install, mutations } from './fixtures';

test('every call carries the session secret login returned; a mutation also carries JSON and a fresh Idempotency-Key', async () => {
  const { calls } = install({ 'POST /services/stop-all': { body: { completed: true } } });
  await login('owner-fixture-password');
  await request('GET', '/status');
  await request('POST', '/services/stop-all', {});
  await request('POST', '/services/stop-all', {});
  const [read] = calls.filter((c) => c.path === '/status');
  assert.equal(read?.headers['X-CSRF-Token'], 'csrf-1', 'a cookie alone is refused, reads included');
  assert.equal(read?.headers['Idempotency-Key'], undefined);
  const [a, b] = mutations(calls).filter((c) => c.path === '/services/stop-all');
  assert.equal(a?.headers['X-CSRF-Token'], 'csrf-1');
  assert.equal(a?.headers['Content-Type'], 'application/json');
  assert.ok((a?.headers['Idempotency-Key'] ?? '').length >= 16);
  assert.ok(a?.headers['Idempotency-Key'] !== b?.headers['Idempotency-Key'], 'every mutation gets its own key');
});

test('the session secret lives in memory only: a page that has not logged in has none, signing out forgets it, no web storage is touched', async () => {
  const forbidden = { get: () => assert.fail('web storage must not be used for the session') };
  for (const name of ['localStorage', 'sessionStorage', 'indexedDB']) Object.defineProperty(globalThis, name, { ...forbidden, configurable: true });
  const { calls } = install();
  await request('GET', '/status');
  await login('owner-fixture-password');
  await request('GET', '/status');
  forgetSession();
  await request('GET', '/status');
  assert.deepEqual(
    calls.filter((c) => c.path === '/status').map((c) => c.headers['X-CSRF-Token']),
    ['', 'csrf-1', ''],
  );
  for (const name of ['localStorage', 'sessionStorage', 'indexedDB']) Reflect.deleteProperty(globalThis, name);
});

test('requests stay on the panel origin: relative /api/v1 URLs only', async () => {
  const { calls } = install();
  await request('GET', '/status');
  assert.ok(calls.every((c) => !c.path.includes('://')));
});
test('errors carry the machine code and become readable text', async () => {
  install({ 'POST /clients': { status: 422, body: { code: 'client-required' } }, 'POST /session': { status: 429, body: { code: 'login-rate-limited' }, headers: { 'Retry-After': '7' } } });
  const error = await request('POST', '/clients', {}).catch((e: unknown) => e);
  assert.ok(error instanceof ApiError);
  assert.equal((error as ApiError).code, 'client-required');
  assert.match(describeError(error), /no client yet/);
  const limited = await request('POST', '/session', { password: 'x' }).catch((e: unknown) => e);
  assert.match(describeError(limited), /7 s/);
  assert.match(describeError(new Error('network')), /did not answer/);
});
