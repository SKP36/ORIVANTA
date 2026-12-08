import { createHash, randomUUID } from 'node:crypto';

export const DEFAULT_WATCHTOWER_RULES = [
  { id: 'failure-rate', name: 'Elevated failure rate', description: 'Trigger when the failed-record share reaches the configured threshold.', enabled: true, threshold: 25, unit: '%', severity: 'high', minRecords: 8 },
  { id: 'failed-value', name: 'Failed value exposure', description: 'Trigger when the total value of failed INR records reaches the configured threshold.', enabled: true, threshold: 25000, unit: 'INR', severity: 'high', minRecords: 1 },
  { id: 'pending-backlog', name: 'Pending record backlog', description: 'Trigger when the number of pending records reaches the configured threshold.', enabled: true, threshold: 10, unit: 'records', severity: 'medium', minRecords: 1 }
];

const round = value => Math.round((Number(value) + Number.EPSILON) * 100) / 100;
const fingerprint = value => createHash('sha256').update(value).digest('hex').slice(0, 20);

export function evaluateWatchtower(transactions = [], rules = DEFAULT_WATCHTOWER_RULES, previousAlerts = [], at = new Date().toISOString()) {
  const rows = Array.isArray(transactions) ? transactions : [];
  const configured = Array.isArray(rules) ? rules : DEFAULT_WATCHTOWER_RULES;
  const previous = Array.isArray(previousAlerts) ? previousAlerts : [];
  const total = rows.length;
  const failed = rows.filter(row => row.status === 'failed');
  const pending = rows.filter(row => row.status === 'pending');
  const failedValue = round(failed.reduce((sum, row) => sum + (Number(row.amount) || 0), 0));
  const failureRate = total ? round((failed.length / total) * 100) : 0;
  const latest = rows.reduce((max, row) => Math.max(max, Date.parse(row.createdAt) || 0), 0);
  const metrics = { totalRecords: total, failedRecords: failed.length, failureRate, failedValue, pendingRecords: pending.length };
  const active = [];

  for (const rule of configured) {
    if (!rule?.enabled || !Number.isFinite(Number(rule.threshold)) || Number(rule.threshold) <= 0) continue;
    let observed = 0;
    let evidence = '';
    if (rule.id === 'failure-rate') {
      if (total < Number(rule.minRecords || 8)) continue;
      observed = failureRate;
      evidence = `${failed.length} failed records among ${total} total records.`;
    } else if (rule.id === 'failed-value') {
      if (failed.length < Number(rule.minRecords || 1)) continue;
      observed = failedValue;
      evidence = `${failed.length} failed records contribute INR ${failedValue.toLocaleString('en-IN')} in recorded value.`;
    } else if (rule.id === 'pending-backlog') {
      observed = pending.length;
      evidence = `${pending.length} records currently have pending status.`;
    } else continue;

    if (observed < Number(rule.threshold)) continue;
    const key = fingerprint(`${rule.id}|${total}|${latest}|${round(observed)}`);
    const old = previous.find(item => item.fingerprint === key);
    active.push({
      id: old?.id || randomUUID(), fingerprint: key, ruleId: rule.id, title: rule.name,
      severity: rule.severity || 'medium', status: old?.status === 'acknowledged' ? 'acknowledged' : 'open',
      observed: round(observed), threshold: Number(rule.threshold), unit: rule.unit || '',
      evidence, detectedAt: old?.detectedAt || at, updatedAt: at
    });
  }

  const activeKeys = new Set(active.map(item => item.fingerprint));
  const cleared = previous.filter(item => !activeKeys.has(item.fingerprint) && item.status !== 'cleared')
    .map(item => ({ ...item, status: 'cleared', clearedAt: at }));
  const history = [...active, ...cleared, ...previous.filter(item => activeKeys.has(item.fingerprint) && !active.some(x => x.fingerprint === item.fingerprint))]
    .sort((a, b) => Date.parse(b.detectedAt || 0) - Date.parse(a.detectedAt || 0)).slice(0, 50);
  return { evaluatedAt: at, metrics, rules: configured.map(rule => ({ ...rule })), alerts: history, activeCount: active.filter(x => x.status === 'open').length, acknowledgedCount: active.filter(x => x.status === 'acknowledged').length };
}

export function updateWatchtowerRule(rules = DEFAULT_WATCHTOWER_RULES, id, patch = {}) {
  const next = rules.map(rule => ({ ...rule }));
  const rule = next.find(item => item.id === id);
  if (!rule) return { error: 'Watchtower rule not found.' };
  if (patch.threshold !== undefined) {
    const threshold = Number(patch.threshold);
    if (!Number.isFinite(threshold) || threshold <= 0 || threshold > 1000000000) return { error: 'Threshold must be a positive number no greater than 1,000,000,000.' };
    if (id === 'failure-rate' && threshold > 100) return { error: 'Failure-rate threshold must be between 0 and 100.' };
    rule.threshold = round(threshold);
  }
  if (patch.enabled !== undefined) {
    if (typeof patch.enabled !== 'boolean') return { error: 'Enabled must be true or false.' };
    rule.enabled = patch.enabled;
  }
  return { rules: next, rule };
}
