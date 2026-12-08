import test from 'node:test';
import assert from 'node:assert/strict';
import { createTotpSecret, totpCode, verifyTotp, customerLifecycle, validatedForecast, planObjective } from '../decision-intelligence.js';

test('TOTP setup creates a valid six-digit time-based code', () => {
  const secret=createTotpSecret(); const code=totpCode(secret, 1_700_000_000_000);
  assert.match(secret,/^[A-Z2-7]+$/); assert.match(code,/^\d{6}$/); assert.equal(verifyTotp(secret,code,1_700_000_000_000),true); assert.equal(verifyTotp(secret,'123456',1_700_000_000_000),false);
});
test('customer lifecycle derives transparent segments from dated activity', () => {
  const now=Date.parse('2026-12-05T00:00:00Z');
  const rows=[{customer:'New',createdAt:'2026-12-01T00:00:00Z',status:'success',amount:100},{customer:'Repeat',createdAt:'2026-10-01T00:00:00Z',status:'success',amount:200},{customer:'Repeat',createdAt:'2026-12-01T00:00:00Z',status:'failed',amount:200},{customer:'Dormant',createdAt:'2026-07-01T00:00:00Z',status:'success',amount:300}];
  const result=customerLifecycle(rows,now); assert.equal(result.customerCount,3); assert.equal(result.segments.new,1); assert.equal(result.segments.dormant,1); assert.ok(result.customers.every(x=>Number.isFinite(x.riskScore)));
});
test('forecast compares naive and linear baselines using rolling-origin backtest', () => {
  const rows=Array.from({length:14},(_,i)=>({customer:'A',createdAt:new Date(Date.UTC(2026,0,1+i)).toISOString(),status:'success',amount:100+i*10}));
  const result=validatedForecast(rows,5); assert.equal(result.status,'ok'); assert.ok(['linear-trend','naive-last-value'].includes(result.model)); assert.equal(result.forecast.length,5); assert.ok(result.backtest.folds>0); assert.ok(result.backtest.selectedMAE>=0);
});
test('objective planner composes multiple task steps and states assumptions', () => {
  const result=planObjective('Explain declining revenue and identify customer churn');
  assert.ok(result.steps.some(x=>x.id==='revenue')); assert.ok(result.steps.some(x=>x.id==='customers')); assert.ok(result.assumptions.length>0);
});
