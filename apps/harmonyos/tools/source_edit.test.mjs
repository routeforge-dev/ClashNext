import assert from 'node:assert/strict';
import test from 'node:test';
import { SourceEdit, EDIT_LIMIT } from '../entry/src/main/ets/SourceEdit.ts';

const bytes = text => new TextEncoder().encode(text).buffer;
const base = bytes('mode: rule');
const next = bytes('mode: global');
const compare = () => JSON.stringify({ schema_version: 2, origin: 'offline_profile', status: 'ok',
  old_mode: 'rule', new_mode: 'global', rules: { old_count: 2, new_count: 3 } });
const unexpected = () => assert.fail('unexpected cache access');

const decode = data => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);

test('field edits patch the latest UTF-8 snapshot only, invalidating any preview', () => {
  const edit = new SourceEdit(base, true);
  let text = '\uFEFF# 手改 🌍\r\nmode: "rule" # keep\r\nmixed-port: 7890\r\nallow-lan: false\r\nipv6: false\r\nlog-level: info\r\ndns:\r\n  ipv6: false';
  for (const [key, old, value] of [['mode', 'rule', 'global'], ['mixed-port', '7890', '65535'],
    ['allow-lan', 'false', 'true'], ['ipv6', 'false', 'true'], ['log-level', 'info', 'warning']]) {
    edit.preview(bytes(text), compare);
    const index = text.indexOf(old, text.indexOf(`${key}:`));
    const start = bytes(text.slice(0, index)).byteLength;
    const updated = edit.patch(text, key, value, bytes, decode, (draft, field, scalar) => {
      assert.deepEqual(draft, bytes(text));
      assert.equal(decode(field), key);
      assert.equal(decode(scalar), value);
      return JSON.stringify({ start, end: start + old.length, replacement: value });
    });
    assert.equal(updated, text.slice(0, index) + value + text.slice(index + old.length));
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
    text = updated;
  }
  edit.preview(bytes(text), compare);
  edit.resolve(true, true, base, unexpected, (data, save) => {
    assert.equal(save, false);
    assert.deepEqual(data, bytes(text));
  });
});

test('malformed patches, invalid encoding and overflow leave no publishable draft', () => {
  const edit = new SourceEdit(base, false);
  const patch = (text, result) => edit.patch(text, 'mode', 'global', bytes, decode, () => result);
  for (const [start, end, replacement = 'global'] of [[-1, 10], [6.5, 10], ['6', 10], [6, 6],
    [10, 6], [6, 11], [6, 10, 'direct'], [1, 4]]) {
    edit.preview(next, compare);
    assert.throws(() => patch('mode: rule', JSON.stringify({ start, end, replacement })));
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  }
  assert.throws(() => patch('mode: rule', '{'));
  assert.throws(() => patch('界', '{"start":1,"end":3,"replacement":"global"}'));
  assert.throws(() => patch('\ud800', '{}'), /encoding/);
  assert.throws(() => patch('mode: rule'.padEnd(EDIT_LIMIT), '{"start":6,"end":10,"replacement":"global"}'), /size/);
  for (const value of ['0', '01', '+1', '65536', '1.5']) {
    assert.throws(() => edit.patch('mixed-port: 1', 'mixed-port', value, bytes, decode, unexpected), /invalid field/);
  }
  edit.preview(next, compare);
  edit.invalidate();
  assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
});

test('review shows only known scalar changes and rejects unsafe values', () => {
  const edit = new SourceEdit(base, false);
  const review = changes => edit.preview(next, () => JSON.stringify({ ...JSON.parse(compare()), setting_changes: changes }));
  assert.equal(review({ 'log-level': ['info', 'warning'], ipv6: ['false', 'true'], secret: ['a', 'b'],
    'mixed-port': ['7890', '8080'], 'allow-lan': ['false', 'true'] }),
    '模式 rule → global · 规则 2 → 3\nmixed-port  7890 → 8080\nallow-lan  false → true\nipv6  false → true\nlog-level  info → warning');
  for (const changes of [{ ipv6: ['false'] }, { 'log-level': ['info', 'secret'] }, { 'mixed-port': [1, 2] }]) {
    assert.throws(() => review(changes), /invalid diff/);
    assert.throws(() => edit.resolve(true, true, base, unexpected, unexpected), /stale edit/);
  }
});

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
