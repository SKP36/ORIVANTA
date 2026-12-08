import test from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_WATCHTOWER_RULES, evaluateWatchtower, updateWatchtowerRule } from '../watchtower.js';

const rows = Array.from({ length: 10 }, (_, i) => ({ id: String(i), amount: i < 3 ? 12000 : 1000, status: i < 3 ? 'failed' : i < 5 ? 'pending' : 'success', createdAt: `2026-12-${String(i + 1).padStart(2, '0')}T00:00:00.000Z` }));

test('watchtower detects failure-rate, failed-value and pending-backlog thresholds', () => {
  const result = evaluateWatchtower(rows, DEFAULT_WATCHTOWER_RULES, [], '2026-12-08T00:00:00.000Z');
  assert.equal(result.metrics.failureRate, 30);
  assert.deepEqual(result.alerts.map(x => x.ruleId).sort(), ['failed-value', 'failure-rate']);
  assert.equal(result.activeCount, 2);
});

test('watchtower retains acknowledgement for the same evidence fingerprint', () => {
  const first = evaluateWatchtower(rows, DEFAULT_WATCHTOWER_RULES, [], '2026-12-08T00:00:00.000Z');
  const acknowledged = first.alerts.map(x => ({ ...x, status: 'acknowledged' }));
  const next = evaluateWatchtower(rows, DEFAULT_WATCHTOWER_RULES, acknowledged, '2026-12-08T00:01:00.000Z');
  assert.equal(next.acknowledgedCount, 2);
  assert.equal(next.activeCount, 0);
});

test('watchtower rule updates validate threshold boundaries and enabled type', () => {
  assert.equal(updateWatchtowerRule(DEFAULT_WATCHTOWER_RULES, 'failure-rate', { threshold: 101 }).error, 'Failure-rate threshold must be between 0 and 100.');
  assert.match(updateWatchtowerRule(DEFAULT_WATCHTOWER_RULES, 'failed-value', { enabled: 'yes' }).error, /true or false/);
  const updated = updateWatchtowerRule(DEFAULT_WATCHTOWER_RULES, 'failure-rate', { threshold: 18, enabled: false });
  assert.equal(updated.rule.threshold, 18);
  assert.equal(updated.rule.enabled, false);
});
