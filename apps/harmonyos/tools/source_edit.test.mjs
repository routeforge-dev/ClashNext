import assert from 'node:assert/strict';
import test from 'node:test';
import { SourceEdit, EDIT_LIMIT } from '../entry/src/main/ets/SourceEdit.ts';

const bytes = text => new TextEncoder().encode(text).buffer;
const base = bytes('mode: rule');
const next = bytes('mode: global');
const compare = () => JSON.stringify({ schema_version: 2, origin: 'offline_profile', status: 'ok',
  old_mode: 'rule', new_mode: 'global', rules: { old_count: 2, new_count: 3 } });
const unexpected = () => assert.fail('unexpected cache access');

test('invalid or unchanged drafts never create an applicable replacement', () => {
  const edit = new SourceEdit(base, false);
  assert.throws(() => new SourceEdit(new ArrayBuffer(EDIT_LIMIT + 1), false), /size/);
  for (const data of [base.slice(0), bytes(''), bytes('界'.repeat(100000))]) {
    assert.throws(() => edit.preview(data, unexpected), /invalid draft/);
  }
  edit.preview(next, compare);
  assert.throws(() => edit.preview(next, () => compare().replace('offline_profile', 'other')), /invalid diff/);
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('discard never reads or publishes, even after reconnect', () => {
  const edit = new SourceEdit(base, false);
  assert.equal(edit.preview(next, compare), '模式 rule → global · 规则 2 → 3');
  edit.resolve(false, false, base, unexpected, unexpected);
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('confirmation rechecks session and cache; failed publication remains retryable', () => {
  const edit = new SourceEdit(base, false);
  edit.preview(next, compare);
  assert.throws(() => edit.resolve(true, false, base, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, next, unexpected, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, base, () => next, unexpected), /stale edit/);
  assert.throws(() => edit.resolve(true, true, base, () => base, () => { throw Error('disk'); }), /disk/);
  const writes = [];
  edit.resolve(true, true, base, () => base.slice(0), (data, save) => writes.push([data, save]));
  assert.deepEqual(writes, [[next, true]]);
  assert.deepEqual(base, bytes('mode: rule'));
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('teaching samples stay in memory', () => {
  const edit = new SourceEdit(base, true);
  edit.preview(next, compare);
  const writes = [];
  edit.resolve(true, true, base, unexpected, (data, save) => writes.push([data, save]));
  assert.deepEqual(writes, [[next, false]]);
});
