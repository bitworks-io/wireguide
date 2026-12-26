import test from 'node:test';
import assert from 'node:assert/strict';
import { stepLabel, stepDetail, refusalNeedsKillSwitchOff, resetSucceeded } from './reset-dns.js';

// Mirrors the real translator: unknown keys come back unchanged.
const table = {
  'reset_dns.step.firewall': 'Firewall rules',
  'reset_dns.detail.dns_recovery_pending': 'Still pending for {tunnels}',
};
const t = (key, params = {}) => {
  const v = table[key];
  if (v === undefined) return key;
  return v.replace(/\{(\w+)\}/g, (_, n) => params[n] ?? `{${n}}`);
};

test('stepLabel translates known steps and falls back to the wire name', () => {
  assert.equal(stepLabel(t, 'firewall'), 'Firewall rules');
  assert.equal(stepLabel(t, 'something_new'), 'something_new');
});

test('stepDetail localizes with params, else uses the English detail', () => {
  assert.equal(
    stepDetail(t, { detail_key: 'reset_dns.detail.dns_recovery_pending', detail_params: { tunnels: 'home-vpn' }, detail: 'Still pending for home-vpn' }),
    'Still pending for home-vpn',
  );
  assert.equal(stepDetail(t, { detail_key: 'reset_dns.detail.unknown', detail: 'English text' }), 'English text');
  assert.equal(stepDetail(t, { detail: 'only English' }), 'only English');
  assert.equal(stepDetail(t, null), '');
});

test('only a kill switch refusal offers an option in the sheet', () => {
  assert.equal(refusalNeedsKillSwitchOff({ refused: true, reason: 'kill_switch_on' }), true);
  assert.equal(refusalNeedsKillSwitchOff({ refused: true, reason: 'tunnels_active', connected_tunnels: ['a'] }), false);
  assert.equal(refusalNeedsKillSwitchOff({ refused: false, steps: [] }), false);
  assert.equal(refusalNeedsKillSwitchOff(null), false);
});

test('resetSucceeded requires every step ok and no refusal', () => {
  assert.equal(resetSucceeded({ refused: false, steps: [{ ok: true }, { ok: true }] }), true);
  assert.equal(resetSucceeded({ refused: false, steps: [{ ok: true }, { ok: false }] }), false);
  assert.equal(resetSucceeded({ refused: true, steps: [] }), false);
  assert.equal(resetSucceeded(null), false);
});
