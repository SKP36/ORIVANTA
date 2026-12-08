import { mkdir, readFile, writeFile, rename } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(ROOT, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
let pool = null;
let usePostgres = false;
let eventClient = null;
const eventListeners = new Set();

export async function initStorage() {
  await mkdir(DATA_DIR, { recursive: true });
  if (process.env.DATABASE_URL) {
    try {
      const { Pool } = await import('pg');
      const sslCa = process.env.PGSSL_CA ? await readFile(path.resolve(process.env.PGSSL_CA), 'utf8') : undefined;
      pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'false' ? false : (sslCa ? { ca: sslCa, rejectUnauthorized: true } : { rejectUnauthorized: true }), max: Number(process.env.PG_POOL_SIZE || 5) });
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_tenants (user_id TEXT PRIMARY KEY REFERENCES wm_users(id) ON DELETE CASCADE, payload JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
      await pool.query(`ALTER TABLE wm_users ADD COLUMN IF NOT EXISTS mfa_secret TEXT, ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE, ADD COLUMN IF NOT EXISTS email_verify_hash TEXT, ADD COLUMN IF NOT EXISTS email_verify_expires TIMESTAMPTZ, ADD COLUMN IF NOT EXISTS reset_hash TEXT, ADD COLUMN IF NOT EXISTS reset_expires TIMESTAMPTZ, ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_organizations (id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT NOT NULL REFERENCES wm_users(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_memberships (organization_id TEXT NOT NULL REFERENCES wm_organizations(id) ON DELETE CASCADE, user_id TEXT NOT NULL REFERENCES wm_users(id) ON DELETE CASCADE, role TEXT NOT NULL CHECK(role IN ('owner','admin','analyst','viewer')), created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(organization_id,user_id))`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_transactions (id TEXT NOT NULL, organization_id TEXT NOT NULL, customer TEXT NOT NULL, amount NUMERIC(18,2) NOT NULL DEFAULT 0, currency CHAR(3) NOT NULL, status TEXT NOT NULL, region TEXT, channel TEXT, occurred_at TIMESTAMPTZ, payload JSONB NOT NULL DEFAULT '{}'::jsonb, PRIMARY KEY(organization_id,id))`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_customers (organization_id TEXT NOT NULL, customer_key TEXT NOT NULL, display_name TEXT NOT NULL, first_seen TIMESTAMPTZ, last_seen TIMESTAMPTZ, transaction_count INTEGER NOT NULL DEFAULT 0, successful_value NUMERIC(18,2) NOT NULL DEFAULT 0, failed_count INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(organization_id,customer_key))`);
      await pool.query(`CREATE INDEX IF NOT EXISTS wm_transactions_org_date_idx ON wm_transactions(organization_id, occurred_at DESC)`);
      await pool.query(`CREATE INDEX IF NOT EXISTS wm_transactions_org_customer_idx ON wm_transactions(organization_id, customer)`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_audit_events (id TEXT PRIMARY KEY, organization_id TEXT, actor_id TEXT, action TEXT NOT NULL, detail JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
      await pool.query(`CREATE TABLE IF NOT EXISTS wm_integrations (id TEXT PRIMARY KEY, organization_id TEXT NOT NULL, provider TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', config JSONB NOT NULL DEFAULT '{}'::jsonb, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(organization_id,provider))`);
      await pool.query('SELECT 1');
      eventClient = await pool.connect(); await eventClient.query('LISTEN wm_events'); eventClient.on('notification', msg => { try { const payload=JSON.parse(msg.payload||'{}'); for(const listener of eventListeners) listener(payload); } catch(e) { console.error('Invalid PostgreSQL event payload:',e.message); } }); eventClient.on('error',e=>console.error('PostgreSQL event listener connection error:',e.message));
      usePostgres = true;
      console.log('Storage: PostgreSQL');
    } catch (error) {
      console.error('PostgreSQL initialization failed. Set a valid DATABASE_URL and ensure pg is installed.', error.message);
      throw error;
    }
  } else {
    try { JSON.parse(await readFile(USERS_FILE, 'utf8')); }
    catch { await atomicWrite(USERS_FILE, []); }
    console.log('Storage: local JSON (development only)');
  }
}

async function atomicWrite(file, value) {
  const tmp = `${file}.${randomUUID()}.tmp`;
  await writeFile(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
  await rename(tmp, file);
}
async function readUsers() { try { return JSON.parse(await readFile(USERS_FILE, 'utf8')); } catch { return []; } }
export async function findUserByEmail(email) {
  if (usePostgres) { const r = await pool.query('SELECT id,email,password_hash AS "passwordHash",created_at AS "createdAt",mfa_secret AS "mfaSecret",mfa_enabled AS "mfaEnabled",email_verified AS "emailVerified",email_verify_hash AS "emailVerifyHash",email_verify_expires AS "emailVerifyExpires",reset_hash AS "resetHash",reset_expires AS "resetExpires",session_version AS "sessionVersion" FROM wm_users WHERE email=$1', [email]); return r.rows[0] || null; }
  return (await readUsers()).find(x => x.email === email) || null;
}
export async function findUserById(id) {
  if (usePostgres) { const r = await pool.query('SELECT id,email,password_hash AS "passwordHash",created_at AS "createdAt",mfa_secret AS "mfaSecret",mfa_enabled AS "mfaEnabled",email_verified AS "emailVerified",email_verify_hash AS "emailVerifyHash",email_verify_expires AS "emailVerifyExpires",reset_hash AS "resetHash",reset_expires AS "resetExpires",session_version AS "sessionVersion" FROM wm_users WHERE id=$1', [id]); return r.rows[0] || null; }
  return (await readUsers()).find(x => x.id === id) || null;
}
export async function updateUser(id, patch) {
  const allowed = ['mfaSecret','mfaEnabled','emailVerified','emailVerifyHash','emailVerifyExpires','resetHash','resetExpires','passwordHash','sessionVersion'];
  const entries = Object.entries(patch).filter(([k]) => allowed.includes(k));
  if (!entries.length) return;
  if (usePostgres) {
    const columns = {mfaSecret:'mfa_secret',mfaEnabled:'mfa_enabled',emailVerified:'email_verified',emailVerifyHash:'email_verify_hash',emailVerifyExpires:'email_verify_expires',resetHash:'reset_hash',resetExpires:'reset_expires',passwordHash:'password_hash',sessionVersion:'session_version'};
    const sets = entries.map(([k],i)=>`${columns[k]}=$${i+2}`).join(', ');
    await pool.query(`UPDATE wm_users SET ${sets} WHERE id=$1`, [id,...entries.map(([,v])=>v)]); return;
  }
  const users=await readUsers(); const user=users.find(x=>x.id===id); if(!user)return; Object.assign(user,patch); await atomicWrite(USERS_FILE,users);
}
export async function createOrganization(id, name, ownerId) {
  if (usePostgres) { const c=await pool.connect(); try { await c.query('BEGIN'); await c.query('INSERT INTO wm_organizations(id,name,owner_id) VALUES($1,$2,$3)',[id,name,ownerId]); await c.query("INSERT INTO wm_memberships(organization_id,user_id,role) VALUES($1,$2,'owner')",[id,ownerId]); await c.query('COMMIT'); } catch(e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); } return; }
  const file=path.join(DATA_DIR,'organizations.json'); let rows=[]; try{rows=JSON.parse(await readFile(file,'utf8'));}catch{} rows.push({id,name,ownerId,members:[{userId:ownerId,role:'owner'}],createdAt:new Date().toISOString()}); await atomicWrite(file,rows);
}
export async function listOrganizations(userId) {
  if (usePostgres) { const r=await pool.query(`SELECT o.id,o.name,o.owner_id AS "ownerId",m.role FROM wm_organizations o JOIN wm_memberships m ON m.organization_id=o.id WHERE m.user_id=$1 ORDER BY o.created_at`,[userId]); return r.rows; }
  try { const rows=JSON.parse(await readFile(path.join(DATA_DIR,'organizations.json'),'utf8')); return rows.filter(o=>o.members.some(m=>m.userId===userId)).map(o=>({id:o.id,name:o.name,ownerId:o.ownerId,role:o.members.find(m=>m.userId===userId)?.role||'viewer',memberCount:o.members.length,createdAt:o.createdAt})); } catch { return []; }
}
export async function addOrganizationMember(orgId, actorId, email, role) {
  if (usePostgres) { const org=await pool.query(`SELECT 1 FROM wm_organizations o JOIN wm_memberships m ON m.organization_id=o.id WHERE o.id=$1 AND m.user_id=$2 AND m.role IN ('owner','admin')`,[orgId,actorId]); if(!org.rowCount)throw Object.assign(new Error('Organization admin permission required.'),{status:403}); const target=await pool.query('SELECT id FROM wm_users WHERE email=$1',[email]); if(!target.rowCount)throw Object.assign(new Error('Invitee must create an account before being added.'),{status:404}); await pool.query('INSERT INTO wm_memberships(organization_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT(organization_id,user_id) DO UPDATE SET role=EXCLUDED.role',[orgId,target.rows[0].id,role]); return; }
  const users=await readUsers(); const target=users.find(x=>x.email===email); if(!target)throw Object.assign(new Error('Invitee must create an account before being added.'),{status:404}); const file=path.join(DATA_DIR,'organizations.json'); const rows=JSON.parse(await readFile(file,'utf8')); const org=rows.find(o=>o.id===orgId); if(!org||!org.members.some(m=>m.userId===actorId&&['owner','admin'].includes(m.role)))throw Object.assign(new Error('Organization admin permission required.'),{status:403}); const existing=org.members.find(m=>m.userId===target.id); if(existing)existing.role=role; else org.members.push({userId:target.id,role}); await atomicWrite(file,rows);
}
export async function createUser(user, initialTenant) {
  if (usePostgres) {
    const client = await pool.connect();
    try { await client.query('BEGIN'); await client.query('INSERT INTO wm_users(id,email,password_hash) VALUES($1,$2,$3)', [user.id,user.email,user.passwordHash]); await client.query('INSERT INTO wm_tenants(user_id,payload) VALUES($1,$2::jsonb)', [user.id,JSON.stringify(initialTenant)]); await client.query('COMMIT'); }
    catch (e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); }
    return;
  }
  const users = await readUsers();
  if (users.some(x => x.email === user.email)) throw Object.assign(new Error('An account with this email already exists.'), { status: 409 });
  users.push(user); await atomicWrite(USERS_FILE, users);
  await saveTenant(user.id, initialTenant);
}
export async function loadTenant(userId, fallback) {
  if (usePostgres) { const r = await pool.query('SELECT payload FROM wm_tenants WHERE user_id=$1', [userId]); return r.rows[0]?.payload || structuredClone(fallback); }
  const file = path.join(DATA_DIR, 'tenants', `${userId}.json`);
  try { return JSON.parse(await readFile(file, 'utf8')); } catch { return structuredClone(fallback); }
}
export async function saveTenant(userId, payload) {
  if (usePostgres) {
    const client=await pool.connect();
    try { await client.query('BEGIN'); await client.query(`INSERT INTO wm_tenants(user_id,payload,updated_at) VALUES($1,$2::jsonb,NOW()) ON CONFLICT(user_id) DO UPDATE SET payload=EXCLUDED.payload,updated_at=NOW()`, [userId,JSON.stringify(payload)]);
      const tx=Array.isArray(payload.transactions)?payload.transactions:[]; const ids=tx.map(x=>String(x.id));
      for(const x of tx){const at=Date.parse(x.createdAt);await client.query(`INSERT INTO wm_transactions(organization_id,id,customer,amount,currency,status,region,channel,occurred_at,payload) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb) ON CONFLICT(organization_id,id) DO UPDATE SET customer=EXCLUDED.customer,amount=EXCLUDED.amount,currency=EXCLUDED.currency,status=EXCLUDED.status,region=EXCLUDED.region,channel=EXCLUDED.channel,occurred_at=EXCLUDED.occurred_at,payload=EXCLUDED.payload`,[userId,String(x.id),String(x.customer||'Unknown'),Number(x.amount)||0,String(x.currency||'INR'),String(x.status||'pending'),String(x.region||''),String(x.channel||''),Number.isFinite(at)?new Date(at):null,JSON.stringify(x)]);}
      await client.query('DELETE FROM wm_transactions WHERE organization_id=$1 AND NOT (id=ANY($2::text[]))',[userId,ids]);
      const customers=new Map();for(const x of tx){const key=String(x.customer||'Unknown');const c=customers.get(key)||{first:x.createdAt,last:x.createdAt,count:0,value:0,failed:0};c.count++;if(Date.parse(x.createdAt)<Date.parse(c.first))c.first=x.createdAt;if(Date.parse(x.createdAt)>Date.parse(c.last))c.last=x.createdAt;if(x.status==='success')c.value+=Number(x.amount)||0;if(x.status==='failed')c.failed++;customers.set(key,c);}
      for(const [name,c] of customers)await client.query(`INSERT INTO wm_customers(organization_id,customer_key,display_name,first_seen,last_seen,transaction_count,successful_value,failed_count) VALUES($1,$2,$2,$3,$4,$5,$6,$7) ON CONFLICT(organization_id,customer_key) DO UPDATE SET display_name=EXCLUDED.display_name,first_seen=EXCLUDED.first_seen,last_seen=EXCLUDED.last_seen,transaction_count=EXCLUDED.transaction_count,successful_value=EXCLUDED.successful_value,failed_count=EXCLUDED.failed_count`,[userId,name,Number.isFinite(Date.parse(c.first))?new Date(c.first):null,Number.isFinite(Date.parse(c.last))?new Date(c.last):null,c.count,c.value,c.failed]);
      await client.query('DELETE FROM wm_customers WHERE organization_id=$1 AND NOT (customer_key=ANY($2::text[]))',[userId,[...customers.keys()]]);
      const audit=Array.isArray(payload.audit)?payload.audit:[];for(const a of audit.slice(0,500))await client.query(`INSERT INTO wm_audit_events(id,organization_id,actor_id,action,detail,created_at) VALUES($1,$2,$3,$4,$5::jsonb,$6) ON CONFLICT(id) DO NOTHING`,[String(a.id),userId,String(a.actor||''),String(a.action||'unknown'),JSON.stringify({target:a.target}),Number.isFinite(Date.parse(a.at))?new Date(a.at):new Date()]);
      await client.query('COMMIT');
    } catch(e) { await client.query('ROLLBACK'); throw e; } finally { client.release(); } return;
  }
  const dir = path.join(DATA_DIR, 'tenants'); await mkdir(dir, { recursive: true }); await atomicWrite(path.join(dir, `${userId}.json`), payload);
}
export async function publishTenantEvent(payload) { if(usePostgres) await pool.query('SELECT pg_notify($1,$2)', ['wm_events',JSON.stringify(payload)]); else for(const fn of eventListeners) fn(payload); }
export function subscribeTenantEvents(fn) { eventListeners.add(fn); return () => eventListeners.delete(fn); }
export const storageMode = () => usePostgres ? 'postgresql' : 'local-json';
