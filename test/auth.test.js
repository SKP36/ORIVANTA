import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { totpCode } from '../decision-intelligence.js';

const projectDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
async function getFreePort() {
  const probe = net.createServer();
  await new Promise((resolve, reject) => { probe.once('error', reject); probe.listen(0, '127.0.0.1', resolve); });
  const { port } = probe.address();
  await new Promise((resolve, reject) => probe.close(error => error ? reject(error) : resolve()));
  return port;
}
let port;
let base;
let child;
let dataDir;
let cookieA;
let cookieB;
const password = 'Orivanta-Strong-Password-2026';
async function request(route, options = {}, cookie) {
  return fetch(base + route, { ...options, headers: { ...(options.body ? { 'content-type': 'application/json' } : {}), ...(cookie ? { cookie } : {}), ...(options.headers || {}) } });
}
async function waitForServer() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(base + '/api/health'); if (r.ok) return; } catch {}
    await new Promise(r => setTimeout(r, 150));
  }
  throw new Error('Server did not start');
}
test('account authentication and tenant isolation', async t => {
  dataDir = await mkdtemp(path.join(os.tmpdir(), 'orivanta-auth-'));
  port = await getFreePort();
  base = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ['server.js'], { cwd: projectDir, env: { ...process.env, PORT: String(port), HOST: '127.0.0.1', DATA_DIR: dataDir, SESSION_SECRET: 'test-secret-with-more-than-thirty-two-characters', NODE_ENV: 'test' }, stdio: 'ignore' });
  t.after(async () => {
    if (child && child.exitCode === null) {
      child.kill();
      await new Promise(resolve => child.once('exit', resolve));
    }
    await rm(dataDir, { recursive: true, force: true });
  });
  await waitForServer();

  let r = await request('/api/auth/register', { method: 'POST', body: JSON.stringify({ email: 'one@example.test', password }) });
  assert.equal(r.status, 201);
  cookieA = r.headers.get('set-cookie').split(';')[0];
  r = await request('/api/state', {}, cookieA); assert.equal(r.status, 200);
  const before = await r.json();
  r = await request('/api/transactions', { method: 'POST', body: JSON.stringify({ customer: 'Private Account A', amount: 12345, currency: 'INR', status: 'success' }) }, cookieA);
  assert.equal(r.status, 201);

  r = await request('/api/auth/register', { method: 'POST', body: JSON.stringify({ email: 'two@example.test', password }) });
  assert.equal(r.status, 201);
  cookieB = r.headers.get('set-cookie').split(';')[0];
  r = await request('/api/state', {}, cookieB); assert.equal(r.status, 200);
  const second = await r.json();
  assert.equal(second.transactions.some(x => x.customer === 'Private Account A'), false);
  assert.equal(second.transactions.length, before.transactions.length);
  const parallelWrites = await Promise.all([
    request('/api/transactions',{method:'POST',body:JSON.stringify({customer:'Parallel Tenant A',amount:111,currency:'INR',status:'success'})},cookieA),
    request('/api/transactions',{method:'POST',body:JSON.stringify({customer:'Parallel Tenant B',amount:222,currency:'INR',status:'success'})},cookieB)
  ]); assert.deepEqual(parallelWrites.map(x=>x.status),[201,201]);
  const parallelReads = await Promise.all([request('/api/state',{},cookieA),request('/api/state',{},cookieB)]);
  const parallelData = await Promise.all(parallelReads.map(x=>x.json()));
  assert.equal(parallelData[0].transactions.some(x=>x.customer==='Parallel Tenant A'),true); assert.equal(parallelData[0].transactions.some(x=>x.customer==='Parallel Tenant B'),false);
  assert.equal(parallelData[1].transactions.some(x=>x.customer==='Parallel Tenant B'),true); assert.equal(parallelData[1].transactions.some(x=>x.customer==='Parallel Tenant A'),false);

  r = await request('/api/state'); assert.equal(r.status, 401);
  r = await request('/api/analytics', {}, cookieA); assert.equal(r.status, 200);
  const analytics = await r.json(); assert.equal(analytics.method, 'transparent-rules');
  r = await request('/api/auth/mfa/setup', { method:'POST', body:JSON.stringify({}) }, cookieA); assert.equal(r.status,200); const setup=await r.json();
  r = await request('/api/auth/mfa/enable', { method:'POST', body:JSON.stringify({code:totpCode(setup.secret)}) }, cookieA); assert.equal(r.status,200);
  r = await request('/api/auth/logout', { method: 'POST' }, cookieA); assert.equal(r.status, 200);
  r = await request('/api/state',{},cookieA); assert.equal(r.status,401);
  r = await request('/api/auth/login',{method:'POST',body:JSON.stringify({email:'one@example.test',password})}); assert.equal(r.status,202); const challenge=await r.json();
  r = await request('/api/auth/mfa/verify',{method:'POST',body:JSON.stringify({challenge:challenge.challenge,code:totpCode(setup.secret)})}); assert.equal(r.status,200); cookieA=r.headers.get('set-cookie').split(';')[0];
  r = await request('/api/organizations',{method:'POST',body:JSON.stringify({name:'Test Organization'})},cookieA); assert.equal(r.status,201); const org=await r.json();
  r = await request(`/api/organizations/${org.id}/members`,{method:'POST',body:JSON.stringify({email:'two@example.test',role:'analyst'})},cookieA); assert.equal(r.status,200);
  r = await request('/api/organizations',{},cookieB); assert.equal(r.status,200); const orgs=await r.json(); assert.equal(orgs.items.some(x=>x.id===org.id),true);
  r = await request('/api/customer-lifecycle',{},cookieA); assert.equal(r.status,200);
  r = await request('/api/forecast/validated',{},cookieA); assert.equal(r.status,200);
  r = await request('/api/objective/plan',{method:'POST',body:JSON.stringify({query:'Explain declining revenue and customer churn'})},cookieA); assert.equal(r.status,200);
  r = await request('/api/integrations/status',{},cookieA); assert.equal(r.status,200);
  r = await request('/api/integrations/ga4/report',{},cookieA); assert.equal(r.status,503);
  r = await request('/api/auth/password-reset/request',{method:'POST',body:JSON.stringify({email:'one@example.test'})}); assert.equal(r.status,200);
  r = await request('/api/audit',{},cookieA); assert.equal(r.status,200);
  r = await request('/api/transactions',{method:'POST',body:JSON.stringify({customer:'Failed Customer',amount:500,currency:'INR',status:'failed',reason:'gateway_timeout',region:'South',channel:'web'})},cookieA); assert.equal(r.status,201);
  r = await request('/api/decision-lab',{},cookieA); assert.equal(r.status,200); const decision=await r.json(); assert.equal(decision.brief.diagnosis.failedRecords,1); assert.equal(decision.brief.quality.rowCount,3);
  r = await request('/api/scenarios',{method:'POST',body:JSON.stringify({name:'Test case',recoveryRate:50,volumeUplift:10})},cookieA); assert.equal(r.status,201); const scenario=await r.json(); assert.equal(scenario.scenario.recoveredValue,250); assert.equal(scenario.scenario.volumeUpliftValue,1246);
  r = await request('/api/import',{method:'POST',body:JSON.stringify({csv:'customer,amount,currency,status,reason\nCSV Import Customer,750,INR,success,manual test'})},cookieA); assert.equal(r.status,200); const imported=await r.json(); assert.equal(imported.added,1);
  r = await request('/api/action-plans',{method:'POST',body:JSON.stringify({})},cookieA); assert.equal(r.status,201); const actionPlan=await r.json(); assert.ok(actionPlan.items.length>0);
  r = await request(`/api/action-plans/${actionPlan.id}/steps/${actionPlan.items[0].id}`,{method:'PATCH',body:JSON.stringify({status:'done'})},cookieA); assert.equal(r.status,200); const changed=await r.json(); assert.equal(changed.plan.items[0].status,'done');
  r = await request('/api/decision-lab',{},cookieB); assert.equal(r.status,200); const otherDecision=await r.json(); assert.equal(otherDecision.scenarios.length,0); assert.equal(otherDecision.actionPlans.length,0);
  r = await request('/api/watchtower/rules/failed-value',{method:'PATCH',body:JSON.stringify({threshold:100})},cookieA); assert.equal(r.status,200);
  r = await request('/api/watchtower',{},cookieA); assert.equal(r.status,200); const watchtower=await r.json(); assert.equal(watchtower.alerts.some(x=>x.ruleId==='failed-value'&&x.status==='open'),true); const alert=watchtower.alerts.find(x=>x.ruleId==='failed-value');
  r = await request(`/api/watchtower/alerts/${alert.id}`,{method:'PATCH',body:JSON.stringify({status:'acknowledged'})},cookieA); assert.equal(r.status,200);
  r = await request('/api/watchtower',{},cookieA); assert.equal(r.status,200); const acknowledged=await r.json(); assert.equal(acknowledged.acknowledgedCount,1);
  r = await request('/api/watchtower',{},cookieB); assert.equal(r.status,200); const otherWatchtower=await r.json(); assert.equal(otherWatchtower.alerts.length,0); assert.equal(otherWatchtower.rules.find(x=>x.id==='failed-value').threshold,25000);
});
