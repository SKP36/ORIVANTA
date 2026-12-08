import './env.js';
import http from 'node:http';
import { AsyncLocalStorage } from 'node:async_hooks';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID, timingSafeEqual, scryptSync, randomBytes, createHmac, createSign, createHash, createCipheriv, createDecipheriv } from 'node:crypto';
import { initStorage, findUserByEmail, findUserById, createUser, updateUser, createOrganization, listOrganizations, addOrganizationMember, loadTenant, saveTenant, publishTenantEvent, subscribeTenantEvents, storageMode } from './storage.js';
import { buildIntelligence } from './intelligence.js';
import { createTotpSecret, totpCode, verifyTotp, customerLifecycle, validatedForecast, planObjective } from './decision-intelligence.js';
import { buildDecisionBrief, simulateScenario, createActionPlan } from './decision-room.js';
import { DEFAULT_WATCHTOWER_RULES, evaluateWatchtower, updateWatchtowerRule } from './watchtower.js';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(ROOT, 'public');
const DATA = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(ROOT, 'data');
const DB_FILE = path.join(DATA, 'db.json');
const PORT = Number(process.env.PORT || 4173);
const HOST = process.env.HOST || (process.env.NODE_ENV === 'production' ? '0.0.0.0' : '127.0.0.1');
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const SESSION_DAYS = Math.max(1, Math.min(30, Number(process.env.SESSION_DAYS || 7)));
const requestContext = new AsyncLocalStorage();
let seedDB = null;
let baseDB = null;
const db = new Proxy(Object.create(null), {
  get(_target, key) { const target = requestContext.getStore()?.db || baseDB; const value = target?.[key]; return typeof value === 'function' ? value.bind(target) : value; },
  set(_target, key, value) { const target = requestContext.getStore()?.db || baseDB; if (!target) throw new Error('Database context is not initialized.'); target[key] = value; return true; },
  ownKeys() { return Reflect.ownKeys(requestContext.getStore()?.db || baseDB || {}); },
  getOwnPropertyDescriptor(_target, key) { const target = requestContext.getStore()?.db || baseDB || {}; return key in target ? { configurable: true, enumerable: true, writable: true, value: target[key] } : undefined; }
});
const currentUserId = () => requestContext.getStore()?.userId || null;
const currentUser = () => requestContext.getStore()?.user || null;
function setRequestUser(user) { const store = requestContext.getStore(); if (store) { store.user = user || null; store.userId = user?.id || null; } }
function setRequestDB(value) { const store = requestContext.getStore(); if (store) store.db = value; else baseDB = value; }
const MAX_BODY_BYTES = 1_000_000;
const requestWindows = new Map();
const authWindows = new Map();
let lastWindowCleanup = 0;
function pruneRateWindows(){const t=Date.now();if(t-lastWindowCleanup<60_000)return;lastWindowCleanup=t;for(const [k,v] of requestWindows)if(t-v.start>120_000)requestWindows.delete(k);for(const [k,v] of authWindows)if(t-v.start>1_000_000)authWindows.delete(k);for(const [k,v] of mfaChallenges)if(v.expires<t)mfaChallenges.delete(k);}
let writeQueue = Promise.resolve();
const MIME = { '.html':'text/html; charset=utf-8', '.css':'text/css; charset=utf-8', '.js':'text/javascript; charset=utf-8', '.json':'application/json; charset=utf-8', '.svg':'image/svg+xml' };
const clients = new Map();
const mfaChallenges = new Map();
let ga4TokenCache = { token:null, expiresAt:0 };
const now = () => new Date().toISOString();
const id = prefix => `${prefix}-${randomUUID().slice(0,8).toUpperCase()}`;
async function loadDB(){
 await mkdir(DATA,{recursive:true});
 try { baseDB=JSON.parse(await readFile(DB_FILE,'utf8')); }
 catch { baseDB={transactions:[],workspaces:[],feedback:[],settings:{density:'comfortable',highContrast:false,largeText:false,reducedMotion:false,autoAdapt:true},events:[],audit:[],integrations:[],datasetMeta:{source:'empty'}}; }
 db.transactions=Array.isArray(db.transactions)?db.transactions:[];
 db.workspaces=Array.isArray(db.workspaces)?db.workspaces:[];
 db.feedback=Array.isArray(db.feedback)?db.feedback:[];
 db.events=Array.isArray(db.events)?db.events:[];db.audit=Array.isArray(db.audit)?db.audit:[];db.integrations=Array.isArray(db.integrations)?db.integrations:[];db.actionPlans=Array.isArray(db.actionPlans)?db.actionPlans:[];db.scenarios=Array.isArray(db.scenarios)?db.scenarios:[];db.watchtower=db.watchtower&&typeof db.watchtower==='object'?db.watchtower:{rules:structuredClone(DEFAULT_WATCHTOWER_RULES),alerts:[]};db.watchtower.rules=Array.isArray(db.watchtower.rules)?db.watchtower.rules:structuredClone(DEFAULT_WATCHTOWER_RULES);db.watchtower.alerts=Array.isArray(db.watchtower.alerts)?db.watchtower.alerts:[];
 db.settings={density:'comfortable',highContrast:false,largeText:false,reducedMotion:false,autoAdapt:true,...(db.settings||{})};
 db.datasetMeta=db.datasetMeta||{source:'unknown'};
 seedDB=structuredClone(baseDB);
}
async function saveDB(){
 const snapshot=structuredClone(requestContext.getStore()?.db || baseDB); const tenantId=currentUserId();
 writeQueue=writeQueue.catch(()=>{}).then(async()=>{
   if(tenantId) await saveTenant(tenantId,snapshot);
   else { const tmp=DB_FILE+'.tmp'; await writeFile(tmp,JSON.stringify(snapshot,null,2),{mode:0o600}); await rename(tmp,DB_FILE); }
 });
 return writeQueue;
}
function hashPassword(password,salt=randomBytes(16).toString('hex')){return `${salt}:${scryptSync(password,salt,64).toString('hex')}`;}
function verifyPassword(password,stored){try{const [salt,hex]=String(stored).split(':');const expected=Buffer.from(hex,'hex');const actual=scryptSync(password,salt,64);return expected.length===actual.length&&timingSafeEqual(expected,actual);}catch{return false;}}
function signSession(userId,expires,version=0){const payload=`${userId}.${expires}.${version}`;return `${payload}.${createHmac('sha256',SESSION_SECRET).update(payload).digest('hex')}`;}
function readSession(req){const raw=String(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('wm_session='))?.slice(11);if(!raw)return null;let decoded;try{decoded=decodeURIComponent(raw);}catch{return null;}const parts=decoded.split('.');if(parts.length!==4)return null;const [uid,exp,version,sig]=parts;const payload=`${uid}.${exp}.${version}`;const expected=createHmac('sha256',SESSION_SECRET).update(payload).digest();let actual;try{actual=Buffer.from(sig,'hex');}catch{return null;}if(actual.length!==expected.length||!timingSafeEqual(actual,expected)||!/^\d+$/.test(exp)||Number(exp)<Date.now()||!/^\d+$/.test(version))return null;return {uid,version:Number(version)};}
function sessionCookie(user){const exp=Date.now()+SESSION_DAYS*86400000;const value=encodeURIComponent(signSession(user.id,exp,Number(user.sessionVersion)||0));return `wm_session=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS*86400}${process.env.NODE_ENV==='production'?'; Secure':''}`;}
function constantEqual(a,b){const x=Buffer.from(String(a||''));const y=Buffer.from(String(b||''));return x.length===y.length&&timingSafeEqual(x,y);}
function encryptMfaSecret(secret){const key=createHash('sha256').update(SESSION_SECRET||'development-only-mfa-key').digest();const iv=randomBytes(12);const cipher=createCipheriv('aes-256-gcm',key,iv);const encrypted=Buffer.concat([cipher.update(String(secret),'utf8'),cipher.final()]);return `enc:v1:${iv.toString('hex')}:${cipher.getAuthTag().toString('hex')}:${encrypted.toString('hex')}`;}
function decryptMfaSecret(value){const text=String(value||'');if(!text.startsWith('enc:v1:'))return text;const [, ,ivHex,tagHex,dataHex]=text.split(':');const key=createHash('sha256').update(SESSION_SECRET||'development-only-mfa-key').digest();const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(ivHex,'hex'));decipher.setAuthTag(Buffer.from(tagHex,'hex'));return Buffer.concat([decipher.update(Buffer.from(dataHex,'hex')),decipher.final()]).toString('utf8');}
function clearSessionCookie(){return `wm_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${process.env.NODE_ENV==='production'?'; Secure':''}`;}
async function ga4AccessToken(){
 if(ga4TokenCache.token&&ga4TokenCache.expiresAt>Date.now()+60_000)return ga4TokenCache.token;
 const file=process.env.GOOGLE_APPLICATION_CREDENTIALS;if(!file)throw Object.assign(new Error('Set GOOGLE_APPLICATION_CREDENTIALS to a Google service-account JSON file.'),{status:503});
 const credentials=JSON.parse(await readFile(path.resolve(file),'utf8'));if(!credentials.client_email||!credentials.private_key||!credentials.token_uri)throw Object.assign(new Error('Google service-account JSON is missing required fields.'),{status:500});
 const nowSeconds=Math.floor(Date.now()/1000);const b64=v=>Buffer.from(JSON.stringify(v)).toString('base64url');const unsigned=`${b64({alg:'RS256',typ:'JWT',kid:credentials.private_key_id})}.${b64({iss:credentials.client_email,scope:'https://www.googleapis.com/auth/analytics.readonly',aud:credentials.token_uri,iat:nowSeconds,exp:nowSeconds+3600})}`;const signer=createSign('RSA-SHA256');signer.update(unsigned);signer.end();const assertion=`${unsigned}.${signer.sign(credentials.private_key).toString('base64url')}`;
 const response=await fetch(credentials.token_uri,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion}),signal:AbortSignal.timeout(12000)});const payload=await response.json();if(!response.ok)throw Object.assign(new Error(payload.error_description||payload.error||'Google token exchange failed.'),{status:502});ga4TokenCache={token:payload.access_token,expiresAt:Date.now()+Number(payload.expires_in||3600)*1000};return payload.access_token;
}
function safeUser(user){return user?{id:user.id,email:user.email,createdAt:user.createdAt||null,mfaEnabled:Boolean(user.mfaEnabled),emailVerified:Boolean(user.emailVerified)}:null;}
const tokenHash = value => createHmac('sha256', SESSION_SECRET || 'development-only-token-key').update(String(value)).digest('hex');
async function sendEmail(to, subject, html) { if(!process.env.RESEND_API_KEY || !process.env.EMAIL_FROM) return false; const r=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${process.env.RESEND_API_KEY}`,'Content-Type':'application/json'},body:JSON.stringify({from:process.env.EMAIL_FROM,to,subject,html}),signal:AbortSignal.timeout(10000)}); if(!r.ok)throw new Error(`Email provider returned ${r.status}`); return true; }
function authRateAllowed(req){pruneRateWindows();const key=req.socket.remoteAddress||'unknown';const t=Date.now();const old=authWindows.get(key)||{start:t,count:0};if(t-old.start>900_000){old.start=t;old.count=0;}old.count++;authWindows.set(key,old);return old.count<=12;}
function secureHeaders(res){res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');res.setHeader('Cross-Origin-Resource-Policy','same-origin');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");}
function rateAllowed(req){pruneRateWindows();const key=req.socket.remoteAddress||'unknown';const t=Date.now();const old=requestWindows.get(key)||{start:t,count:0};if(t-old.start>60_000){old.start=t;old.count=0;}old.count++;requestWindows.set(key,old);return old.count<=180;}
function event(type,title,detail,meta={}){ const e={id:randomUUID(),type,title,detail,at:now(),...meta}; db.events.unshift(e); db.events=db.events.slice(0,100); if(storageMode()==='postgresql')publishTenantEvent({tenantId:currentUserId(),payload:{kind:'event',event:e}}).catch(console.error);else broadcast({kind:'event',event:e}); saveDB().catch(console.error); return e; }
function broadcastToTenant(targetTenant,payload){ const line=`data: ${JSON.stringify(payload)}\n\n`; for(const [res,tenantId] of clients){ if(tenantId!==targetTenant)continue; try{res.write(line)}catch{clients.delete(res);} } }
function broadcast(payload){broadcastToTenant(currentUserId(),payload);}
function json(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data));}
async function rawBody(req){let raw='';for await(const chunk of req){raw+=chunk;if(Buffer.byteLength(raw)>MAX_BODY_BYTES)throw Object.assign(new Error('Request body exceeds 1 MB.'),{status:413});}return raw;}
async function body(req){const raw=await rawBody(req);try{const value=raw?JSON.parse(raw):{};if(!value||typeof value!=='object'||Array.isArray(value))throw new Error();return value;}catch{throw Object.assign(new Error('Request body must be a JSON object.'),{status:400});}}
const allowedIntents=new Set(['incident','revenue','customer','operations','security','product','executive','overview']);
const allowedModules=new Set(['transactions','root-cause','related-events','resolution','revenue-kpis','trend-analysis','regional-breakdown','forecast','customer-health','churn-signals','segments','recommended-actions','service-health','latency','event-stream','runbook','access-anomalies','risk-events','identity-audit','response','adoption-funnel','feature-usage','cohorts','experiments','business-kpis','critical-risks','cross-domain-signals','recommendations','live-activity','workspace-health']);
const clean=(v,max=200)=>String(v??'').trim().slice(0,max);
const validStatus=v=>['success','failed','pending'].includes(String(v).toLowerCase());
const validRisk=v=>['low','medium','high'].includes(String(v).toLowerCase());
function normalizeIntent(text) {
    const t = String(text || '')
        .toLowerCase()
        .replace(/[^a-z0-9\s-]/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();

    const groups = [
        {
            key: 'incident',
            label: 'Incident investigation',
            phrases: [
                'failed transactions',
                'transaction failures',
                'root cause',
                'payment failures',
                'payment gateway',
                'failure analysis',
                'error investigation',
                'resolve incidents'
            ],
            words: [
                'incident', 'failed', 'failure', 'outage',
                'declined', 'gateway', 'transaction',
                'investigate', 'debug', 'errors'
            ]
        },
        {
            key: 'revenue',
            label: 'Revenue intelligence',
            phrases: [
                'revenue analysis',
                'revenue performance',
                'sales performance',
                'financial report',
                'revenue forecast',
                'business growth',
                'profit analysis'
            ],
            words: [
                'revenue', 'sales', 'profit', 'income',
                'financial', 'forecast', 'growth',
                'earnings'
            ]
        },
        {
            key: 'customer',
            label: 'Customer intelligence',
            phrases: [
                'customer segmentation',
                'customer retention',
                'customer health',
                'churn analysis',
                'customer engagement',
                'lifetime value',
                'at risk customers'
            ],
            words: [
                'customer', 'churn', 'retention',
                'engagement', 'segments', 'loyalty'
            ]
        },
        {
            key: 'operations',
            label: 'Operations command',
            phrases: [
                'system health',
                'service monitoring',
                'api performance',
                'infrastructure monitoring',
                'response time',
                'server monitoring',
                'service availability'
            ],
            words: [
                'latency', 'uptime', 'infrastructure',
                'monitoring', 'operations', 'server',
                'deployment', 'availability'
            ]
        },
        {
            key: 'security',
            label: 'Trust & security',
            phrases: [
                'security audit',
                'access control',
                'suspicious activity',
                'fraud detection',
                'identity audit',
                'permission analysis',
                'security monitoring'
            ],
            words: [
                'security', 'fraud', 'suspicious',
                'threat', 'permission', 'identity',
                'unauthorized', 'breach'
            ]
        },
        {
            key: 'product',
            label: 'Product discovery',
            phrases: [
                'product adoption',
                'feature usage',
                'user experience',
                'conversion funnel',
                'product analytics',
                'user onboarding',
                'feature performance'
            ],
            words: [
                'product', 'adoption', 'features',
                'activation', 'funnel', 'onboarding',
                'usage', 'experiments'
            ]
        },
        {
            key: 'executive',
            label: 'Executive briefing',
            phrases: [
                'executive summary',
                'management report',
                'board presentation',
                'business overview',
                'strategic recommendations',
                'monthly report'
            ],
            words: [
                'executive', 'briefing', 'board',
                'summary', 'priorities', 'strategy'
            ]
        }
    ];

    const scored = groups.map(group => {
        let score = 0;
        const evidence = [];

        for (const phrase of group.phrases) {
            if (t.includes(phrase)) {
                score += 4;
                evidence.push(phrase);
            }
        }

        for (const word of group.words) {
            const escaped = word.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const regex = new RegExp('(^|\\s)' + escaped + '($|\\s)');

            if (regex.test(t)) {
                score += 1.5;
                evidence.push(word);
            }
        }

        return {
            key: group.key,
            label: group.label,
            score,
            evidence
        };
    }).sort((a, b) => b.score - a.score);

    const primary = scored[0].score > 0
        ? scored[0]
        : {
            key: 'overview',
            label: 'Command overview',
            score: 0,
            evidence: []
        };

    const second = scored[1];

    const secondary = scored
        .filter(x => x.score > 0 && x.key !== primary.key)
        .slice(0, 3)
        .map(x => ({
            key: x.key,
            label: x.label,
            score: x.score
        }));

    const confidence = primary.score === 0
        ? 0.35
        : Math.min(
            0.96,
            0.55 +
            Math.min(primary.score, 10) * 0.025 +
            ((primary.score - second.score) /
            (primary.score + second.score + 3)) * 0.25
        );

    const plans = {
        incident: [
            'transactions',
            'root-cause',
            'related-events',
            'resolution'
        ],
        revenue: [
            'revenue-kpis',
            'trend-analysis',
            'regional-breakdown',
            'forecast'
        ],
        customer: [
            'customer-health',
            'churn-signals',
            'segments',
            'recommended-actions'
        ],
        operations: [
            'service-health',
            'latency',
            'event-stream',
            'runbook'
        ],
        security: [
            'access-anomalies',
            'risk-events',
            'identity-audit',
            'response'
        ],
        product: [
            'adoption-funnel',
            'feature-usage',
            'cohorts',
            'experiments'
        ],
        executive: [
            'business-kpis',
            'critical-risks',
            'cross-domain-signals',
            'recommendations'
        ],
        overview: [
            'business-kpis',
            'live-activity',
            'transactions',
            'workspace-health'
        ]
    };

    const titles = {
        transactions: 'Transaction failures',
        'root-cause': 'Root-cause signals',
        'related-events': 'Related events',
        resolution: 'Resolution queue',
        'revenue-kpis': 'Revenue pulse',
        'trend-analysis': 'Performance trend',
        'regional-breakdown': 'Regional mix',
        forecast: 'Forward outlook',
        'customer-health': 'Customer health',
        'churn-signals': 'Churn signals',
        segments: 'Customer segments',
        'recommended-actions': 'Retention actions',
        'service-health': 'Service health',
        latency: 'Latency watch',
        'event-stream': 'Live event stream',
        runbook: 'Operational runbook',
        'access-anomalies': 'Access anomalies',
        'risk-events': 'Risk events',
        'identity-audit': 'Identity audit',
        response: 'Response actions',
        'adoption-funnel': 'Adoption funnel',
        'feature-usage': 'Feature usage',
        cohorts: 'Cohort signals',
        experiments: 'Experiment watch',
        'business-kpis': 'Business pulse',
        'critical-risks': 'Critical risks',
        'cross-domain-signals': 'Cross-domain signals',
        recommendations: 'Recommended next steps',
        'live-activity': 'Live activity',
        'workspace-health': 'Workspace health'
    };

    const selectedIntents = [primary, ...scored.filter(x => x.score > 0 && x.key !== primary.key).slice(0, 2)];
    const steps = [...new Set(selectedIntents.flatMap(x => plans[x.key] || []))].slice(0, 8);
    const composedReason = selectedIntents.length > 1 ? `Composed ${selectedIntents.length} related intent areas from ${selectedIntents.reduce((n,x)=>n+x.evidence.length,0)} matching signals.` : (primary.score ? `Identified ${primary.label.toLowerCase()} using ${primary.evidence.length} matching signals.` : 'No strong task signal found; showing a balanced command overview.');

    return {
        id: randomUUID(),
        query: String(text || ''),
        intent: primary.key,
        label: primary.label,
        confidence: Math.round(confidence * 100) / 100,
        secondary,
        evidence: primary.evidence,
        steps,
        components: steps.map((key, index) => ({
            key,
            title: titles[key] || key,
            priority: index + 1
        })),
        reason: composedReason,
        createdAt: now()
    };
}
async function analyzeObjective(text){
 const cleanQuery=clean(text,1500);
 if(!cleanQuery) throw Object.assign(new Error('Enter an objective to analyze.'),{status:400});
 const local=normalizeIntent(cleanQuery);
 // Optional real LLM layer. If no key is configured or the provider is unreachable,
 // the deterministic local classifier remains fully functional.
 if(!process.env.OPENAI_API_KEY)return {...local,engine:'local-intent-engine'};
 try{
  const model=process.env.OPENAI_MODEL||'gpt-4.1-mini';
  const response=await fetch(process.env.OPENAI_BASE_URL||'https://api.openai.com/v1/chat/completions',{
   method:'POST',headers:{'Authorization':`Bearer ${process.env.OPENAI_API_KEY}`,'Content-Type':'application/json'},
   signal:AbortSignal.timeout(12000),
   body:JSON.stringify({model,temperature:0.1,response_format:{type:'json_object'},messages:[
    {role:'system',content:'You are the intent planner for Orivanta, an evidence-led decision workspace. Return JSON only with keys intent,label,confidence,secondary,steps,reason. intent must be one of incident,revenue,customer,operations,security,product,executive,overview. confidence is 0..1. secondary is an array of up to 3 intent keys. steps must contain only modules from the known module registry: transactions,root-cause,related-events,resolution,revenue-kpis,trend-analysis,regional-breakdown,forecast,customer-health,churn-signals,segments,recommended-actions,service-health,latency,event-stream,runbook,access-anomalies,risk-events,identity-audit,response,adoption-funnel,feature-usage,cohorts,experiments,business-kpis,critical-risks,cross-domain-signals,recommendations,live-activity,workspace-health. Pick 3-5 relevant modules in useful order. Never claim data exists; the UI will render data availability honestly.'},
    {role:'user',content:`Create an adaptive workspace plan for this objective: ${cleanQuery}`}
   ]})
  });
  if(!response.ok)throw new Error(`LLM provider returned ${response.status}`);
  const payload=await response.json();const raw=payload.choices?.[0]?.message?.content;const plan=JSON.parse(raw);
  const allowed=new Set(['incident','revenue','customer','operations','security','product','executive','overview']);
  const validModules=new Set(['transactions','root-cause','related-events','resolution','revenue-kpis','trend-analysis','regional-breakdown','forecast','customer-health','churn-signals','segments','recommended-actions','service-health','latency','event-stream','runbook','access-anomalies','risk-events','identity-audit','response','adoption-funnel','feature-usage','cohorts','experiments','business-kpis','critical-risks','cross-domain-signals','recommendations','live-activity','workspace-health']);
  if(!allowed.has(plan.intent)||!Array.isArray(plan.steps))throw new Error('Invalid LLM plan');
  const steps=plan.steps.filter(x=>validModules.has(x)).slice(0,5);if(!steps.length)throw new Error('LLM returned no supported modules');
  const labels={incident:'Incident investigation',revenue:'Revenue intelligence',customer:'Customer intelligence',operations:'Operations command',security:'Trust & security',product:'Product discovery',executive:'Executive briefing',overview:'Command overview'};
  return {...local,intent:plan.intent,label:labels[plan.intent],confidence:Math.max(0,Math.min(1,Number(plan.confidence)||0.7)),secondary:Array.isArray(plan.secondary)?plan.secondary.filter(x=>allowed.has(x)&&x!==plan.intent).slice(0,3).map(key=>({key,label:labels[key]})):[],steps,components:steps.map((key,i)=>({key,title:key.replaceAll('-',' '),priority:i+1})),reason:String(plan.reason||'Workspace planned by the configured language model.'),engine:'llm:'+model};
 }catch(err){console.warn('LLM intent fallback:',err.message);return {...local,engine:'local-fallback',llmNotice:'LLM unavailable; local intent engine used.'};}
}
function metrics(){const tx=db.transactions;const failed=tx.filter(x=>x.status==='failed');const success=tx.filter(x=>x.status==='success');const pending=tx.filter(x=>x.status==='pending');const sum=a=>a.reduce((s,x)=>s+Number(x.amount||0),0);return {total:tx.length,failed:failed.length,success:success.length,pending:pending.length,successRate:tx.length?Math.round(success.length/tx.length*100):0,failedValue:sum(failed),successfulValue:sum(success),pendingValue:sum(pending),totalValue:sum(tx),averageValue:tx.length?sum(tx)/tx.length:0,customers:new Set(tx.map(x=>x.customer)).size,updatedAt:now()};}
function parseCSV(text){
 const rows=[];let row=[],cell='',quoted=false;
 for(let i=0;i<text.length;i++){const c=text[i];
  if(c==='"'&&quoted&&text[i+1]==='"'){cell+='"';i++;}
  else if(c==='"'){quoted=!quoted;}
  else if(c===','&&!quoted){row.push(cell);cell='';}
  else if((c==='\n'||c==='\r')&&!quoted){if(c==='\r'&&text[i+1]==='\n')i++;row.push(cell);if(row.some(v=>v.trim()))rows.push(row);row=[];cell='';}
  else cell+=c;
 }
 if(quoted)throw Object.assign(new Error('CSV contains an unclosed quoted field.'),{status:400});
 row.push(cell);if(row.some(v=>v.trim()))rows.push(row);
 if(rows.length<2)return[];
 const headers=rows.shift().map(x=>x.trim().toLowerCase().replace(/[\s_-]+/g,''));
 if(!headers.includes('customer')&&!headers.includes('client')&&!headers.includes('account'))throw Object.assign(new Error('CSV must include a customer column.'),{status:400});
 if(!headers.includes('amount')&&!headers.includes('value'))throw Object.assign(new Error('CSV must include an amount column.'),{status:400});
 return rows.slice(0,5000).map(r=>Object.fromEntries(headers.map((h,i)=>[h,(r[i]||'').trim()])));
}

async function handleRequest(req,res){
 secureHeaders(res);
 let url;try{url=new URL(req.url,'http://localhost');}catch{return json(res,400,{error:'Invalid request URL.'});}
 const p=url.pathname;
 try{
  const unsafe=['POST','PATCH','PUT','DELETE'].includes(req.method);
  if(unsafe){const origin=req.headers.origin;const fetchSite=req.headers['sec-fetch-site'];if(fetchSite==='cross-site')return json(res,403,{error:'Cross-site requests are not allowed.'});if(origin){let parsed;try{parsed=new URL(origin);}catch{return json(res,403,{error:'Invalid request origin.'});}if(parsed.host!==req.headers.host||!['http:','https:'].includes(parsed.protocol))return json(res,403,{error:'Request origin does not match this application.'});}}
  if(!rateAllowed(req))return json(res,429,{error:'Too many requests. Please wait a minute and try again.'});
  if((p==='/api/auth/register'||p==='/api/auth/login')&&!authRateAllowed(req))return json(res,429,{error:'Too many sign-in attempts. Please wait 15 minutes and try again.'});
  if(p==='/api/health'&&req.method==='GET')return json(res,200,{ok:true,name:'Orivanta Signal Core',version:'1.1.0',uptime:process.uptime(),time:now(),storage:storageMode(),node:process.version,memory:{rss:process.memoryUsage().rss,heapUsed:process.memoryUsage().heapUsed},activeEventStreams:clients.size});
  if(p==='/api/ready'&&req.method==='GET')return json(res,200,{ready:true,storage:storageMode(),checkedAt:now()});
  if(p==='/api/auth/register'&&req.method==='POST'){
    const b=await body(req);const email=clean(b.email,254).toLowerCase();const password=String(b.password||'');
    if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return json(res,400,{error:'Enter a valid email address.'});
    if(password.length<12||password.length>128||!/[a-z]/.test(password)||!/[A-Z]/.test(password)||!/[0-9]/.test(password))return json(res,400,{error:'Password must be 12–128 characters and include uppercase, lowercase and a number.'});
    if(await findUserByEmail(email))return json(res,409,{error:'An account with this email already exists.'});
    const user={id:randomUUID(),email,passwordHash:hashPassword(password),createdAt:now(),mfaEnabled:false,emailVerified:false};
    try{await createUser(user,seedDB); }catch(e){return json(res,e.status||409,{error:e.message||'Could not create account.'});}
    if(process.env.RESEND_API_KEY&&process.env.EMAIL_FROM){const verifyToken=randomBytes(32).toString('hex');await updateUser(user.id,{emailVerifyHash:tokenHash(verifyToken),emailVerifyExpires:new Date(Date.now()+24*60*60_000).toISOString()});const link=`${process.env.APP_URL||`http://localhost:${PORT}`}/?verify=${encodeURIComponent(verifyToken)}&email=${encodeURIComponent(email)}`;try{await sendEmail(email,'Verify your Orivanta email',`<p><a href="${link}">Verify your Orivanta email address</a></p>`);}catch(e){console.error('Registration verification email failed:',e.message);}}
    if(process.env.REQUIRE_VERIFIED_EMAIL==='true'&&!user.emailVerified)return json(res,201,{verificationRequired:true,user:safeUser(user)});res.setHeader('Set-Cookie',sessionCookie(user));return json(res,201,{user:safeUser(user)});
  }
  if(p==='/api/auth/login'&&req.method==='POST'){
    const b=await body(req);const email=clean(b.email,254).toLowerCase();const user=await findUserByEmail(email);
    if(!user||!verifyPassword(String(b.password||''),user.passwordHash))return json(res,401,{error:'Email or password is incorrect.'});
    if(process.env.REQUIRE_VERIFIED_EMAIL==='true'&&!user.emailVerified)return json(res,403,{error:'Verify your email address before signing in.'});
    if(user.mfaEnabled){const challenge=randomBytes(24).toString('hex');mfaChallenges.set(challenge,{userId:user.id,expires:Date.now()+5*60_000,attempts:0});return json(res,202,{mfaRequired:true,challenge});}
    res.setHeader('Set-Cookie',sessionCookie(user));return json(res,200,{user:safeUser(user)});
  }
  if(p==='/api/auth/mfa/verify'&&req.method==='POST'){
    const b=await body(req);const challenge=mfaChallenges.get(String(b.challenge||''));if(!challenge||challenge.expires<Date.now()){mfaChallenges.delete(String(b.challenge||''));return json(res,401,{error:'MFA challenge expired. Sign in again.'});}
    challenge.attempts++;if(challenge.attempts>5){mfaChallenges.delete(String(b.challenge));return json(res,429,{error:'Too many authenticator attempts. Sign in again.'});}const user=await findUserById(challenge.userId);if(!user?.mfaEnabled||!user.mfaSecret||!verifyTotp(decryptMfaSecret(user.mfaSecret),b.code)){if(challenge.attempts>=5)mfaChallenges.delete(String(b.challenge));return json(res,401,{error:'Authenticator code is invalid.'});}
    mfaChallenges.delete(String(b.challenge));res.setHeader('Set-Cookie',sessionCookie(user));return json(res,200,{user:safeUser(user)});
  }
  if(p==='/api/auth/email-verification/resend'&&req.method==='POST'){
    const b=await body(req);const email=clean(b.email,254).toLowerCase();const user=await findUserByEmail(email);if(user&&!user.emailVerified&&process.env.RESEND_API_KEY&&process.env.EMAIL_FROM){const token=randomBytes(32).toString('hex');await updateUser(user.id,{emailVerifyHash:tokenHash(token),emailVerifyExpires:new Date(Date.now()+24*60*60_000).toISOString()});const link=`${process.env.APP_URL||`http://localhost:${PORT}`}/?verify=${encodeURIComponent(token)}&email=${encodeURIComponent(email)}`;try{await sendEmail(email,'Verify your Orivanta email',`<p><a href="${link}">Verify your Orivanta email address</a></p>`);}catch(e){console.error('Verification resend failed:',e.message);}}
    return json(res,200,{ok:true,message:'If the account exists and email delivery is configured, a verification link will be sent.'});
  }
  if(p==='/api/auth/verify-email'&&req.method==='POST'){
    const b=await body(req);const token=String(b.token||'');if(token.length<24)return json(res,400,{error:'Verification token is invalid.'});const usersEmail=clean(b.email,254).toLowerCase();const user=await findUserByEmail(usersEmail);if(!user||!user.emailVerifyHash||!constantEqual(tokenHash(token),user.emailVerifyHash)||user.emailVerifyExpires&&Date.parse(user.emailVerifyExpires)<Date.now())return json(res,400,{error:'Verification link is invalid or expired.'});await updateUser(user.id,{emailVerified:true,emailVerifyHash:null,emailVerifyExpires:null});return json(res,200,{ok:true,message:'Email address verified.'});
  }
  if(p==='/api/auth/password-reset/request'&&req.method==='POST'){
    const b=await body(req);const user=await findUserByEmail(clean(b.email,254).toLowerCase());if(user){const token=randomBytes(32).toString('hex');await updateUser(user.id,{resetHash:tokenHash(token),resetExpires:new Date(Date.now()+30*60_000).toISOString()});const link=`${process.env.APP_URL||`http://localhost:${PORT}`}/?reset=${encodeURIComponent(token)}&email=${encodeURIComponent(user.email)}`;try{await sendEmail(user.email,'Reset your Orivanta password',`<p>Use this link within 30 minutes to reset your password:</p><p><a href="${link}">Reset password</a></p>`);}catch(e){console.error('Password reset email failed:',e.message);}}
    return json(res,200,{ok:true,message:'If the account exists and email delivery is configured, reset instructions will be sent.'});
  }
  if(p==='/api/auth/password-reset/complete'&&req.method==='POST'){
    const b=await body(req);const user=await findUserByEmail(clean(b.email,254).toLowerCase());const password=String(b.password||'');if(!user||!user.resetHash||user.resetExpires&&Date.parse(user.resetExpires)<Date.now()||!constantEqual(tokenHash(b.token),user.resetHash))return json(res,400,{error:'Reset link is invalid or expired.'});if(password.length<12||password.length>128||!/[a-z]/.test(password)||!/[A-Z]/.test(password)||!/[0-9]/.test(password))return json(res,400,{error:'Password must be 12–128 characters and include uppercase, lowercase and a number.'});await updateUser(user.id,{passwordHash:hashPassword(password),resetHash:null,resetExpires:null,sessionVersion:Number(user.sessionVersion||0)+1});return json(res,200,{ok:true,message:'Password updated. Sign in with your new password.'});
  }
  if(p==='/api/auth/me'&&req.method==='GET'){
    const session=readSession(req);const user=session?await findUserById(session.uid):null;const valid=user&&Number(user.sessionVersion||0)===session.version;return json(res,valid?200:401,{user:safeUser(valid?user:null)});
  }
  if(p==='/api/auth/logout'&&req.method==='POST'){const session=readSession(req);if(session){const user=await findUserById(session.uid);if(user)await updateUser(user.id,{sessionVersion:Number(user.sessionVersion||0)+1});}res.setHeader('Set-Cookie',clearSessionCookie());return json(res,200,{ok:true});}
  if(p==='/api/webhooks/stripe'&&req.method==='POST'){
    if(!process.env.STRIPE_WEBHOOK_SECRET||!process.env.WEBHOOK_TENANT_ID)return json(res,503,{error:'Stripe webhook is not configured.'});
    const raw=await rawBody(req);const sig=String(req.headers['stripe-signature']||'');const parts=Object.fromEntries(sig.split(',').map(x=>x.split('=')));const timestamp=Number(parts.t);if(!timestamp||Math.abs(Date.now()/1000-timestamp)>300)return json(res,400,{error:'Stripe webhook timestamp is missing or outside the replay window.'});
    const expected=createHmac('sha256',process.env.STRIPE_WEBHOOK_SECRET).update(`${timestamp}.${raw}`).digest('hex');const received=Buffer.from(String(parts.v1||''));const wanted=Buffer.from(expected);if(received.length!==wanted.length||!timingSafeEqual(received,wanted))return json(res,401,{error:'Invalid Stripe signature.'});
    const payload=JSON.parse(raw);const obj=payload.data?.object||{};const user=await findUserById(process.env.WEBHOOK_TENANT_ID);if(!user)return json(res,503,{error:'Webhook tenant does not exist.'});setRequestUser(user);setRequestDB(await loadTenant(user.id,seedDB));db.transactions=Array.isArray(db.transactions)?db.transactions:[];db.events=Array.isArray(db.events)?db.events:[];
    if(['payment_intent.succeeded','payment_intent.payment_failed'].includes(payload.type)&&String(obj.currency||'').toUpperCase()==='INR') { const tx={id:clean(obj.id,80)||id('STRIPE'),customer:clean(obj.customer||'Stripe customer',100),amount:Number(obj.amount_received??obj.amount??0)/100,currency:'INR',status:payload.type.endsWith('succeeded')?'success':'failed',reason:clean(obj.last_payment_error?.message||'',200),region:'Stripe',channel:'Stripe',createdAt:new Date((obj.created||Date.now()/1000)*1000).toISOString(),risk:'low'};const existing=db.transactions.findIndex(x=>x.id===tx.id);if(existing>=0)db.transactions[existing]=tx;else db.transactions.unshift(tx); }
    event('integration','Stripe webhook received',clean(payload.type,100));await saveDB();return json(res,200,{received:true,type:payload.type});
  }
  if(p==='/api/webhooks/shopify'&&req.method==='POST'){
    if(!process.env.SHOPIFY_WEBHOOK_SECRET||!process.env.WEBHOOK_TENANT_ID)return json(res,503,{error:'Shopify webhook is not configured.'});
    const raw=await rawBody(req);const expected=createHmac('sha256',process.env.SHOPIFY_WEBHOOK_SECRET).update(raw).digest('base64');const received=Buffer.from(String(req.headers['x-shopify-hmac-sha256']||''));const wanted=Buffer.from(expected);if(received.length!==wanted.length||!timingSafeEqual(received,wanted))return json(res,401,{error:'Invalid Shopify signature.'});
    const payload=JSON.parse(raw);const user=await findUserById(process.env.WEBHOOK_TENANT_ID);if(!user)return json(res,503,{error:'Webhook tenant does not exist.'});setRequestUser(user);setRequestDB(await loadTenant(user.id,seedDB));db.transactions=Array.isArray(db.transactions)?db.transactions:[];db.events=Array.isArray(db.events)?db.events:[];
    const amount=Number(payload.total_price);if(Number.isFinite(amount)&&amount>=0&&String(payload.currency||'').toUpperCase()==='INR'){const tx={id:clean(payload.id,80)||id('SHOPIFY'),customer:clean(payload.email||payload.customer?.email||'Shopify customer',100),amount,currency:'INR',status:payload.cancelled_at?'failed':'success',reason:payload.cancelled_at?'Shopify order cancelled':'',region:clean(payload.shipping_address?.country||'Shopify',80),channel:'Shopify',createdAt:payload.created_at&&Number.isFinite(Date.parse(payload.created_at))?new Date(payload.created_at).toISOString():now(),risk:'low'};const existing=db.transactions.findIndex(x=>x.id===tx.id);if(existing>=0)db.transactions[existing]=tx;else db.transactions.unshift(tx);}
    event('integration','Shopify webhook received',clean(req.headers['x-shopify-topic']||'shopify event',100));await saveDB();return json(res,200,{received:true});
  }
  if(p.startsWith('/api/')&&!['/api/health','/api/auth/register','/api/auth/login','/api/auth/me','/api/auth/logout','/api/auth/mfa/verify','/api/auth/verify-email','/api/auth/email-verification/resend','/api/auth/password-reset/request','/api/auth/password-reset/complete','/api/webhooks/stripe','/api/webhooks/shopify'].includes(p)){
    const session=readSession(req);const user=session?await findUserById(session.uid):null;if(!user||Number(user.sessionVersion||0)!==session.version)return json(res,401,{error:'Please sign in to continue.',code:'AUTH_REQUIRED'});
    setRequestUser(user);setRequestDB(await loadTenant(user.id,seedDB));
    db.transactions=Array.isArray(db.transactions)?db.transactions:[];db.workspaces=Array.isArray(db.workspaces)?db.workspaces:[];db.feedback=Array.isArray(db.feedback)?db.feedback:[];db.events=Array.isArray(db.events)?db.events:[];db.audit=Array.isArray(db.audit)?db.audit:[];db.integrations=Array.isArray(db.integrations)?db.integrations:[];db.actionPlans=Array.isArray(db.actionPlans)?db.actionPlans:[];db.scenarios=Array.isArray(db.scenarios)?db.scenarios:[];db.watchtower=db.watchtower&&typeof db.watchtower==='object'?db.watchtower:{rules:structuredClone(DEFAULT_WATCHTOWER_RULES),alerts:[]};db.watchtower.rules=Array.isArray(db.watchtower.rules)?db.watchtower.rules:structuredClone(DEFAULT_WATCHTOWER_RULES);db.watchtower.alerts=Array.isArray(db.watchtower.alerts)?db.watchtower.alerts:[];db.settings={density:'comfortable',highContrast:false,largeText:false,reducedMotion:false,autoAdapt:true,...(db.settings||{})};db.datasetMeta=db.datasetMeta||{source:'empty'};
  }
  if(p==='/api/state'&&req.method==='GET')return json(res,200,{user:safeUser(currentUser()),metrics:metrics(),transactions:db.transactions,workspaces:db.workspaces,feedback:db.feedback.slice(0,20),settings:db.settings,events:db.events.slice(0,30),datasetMeta:db.datasetMeta});
  if(p==='/api/auth/mfa/setup'&&req.method==='POST') { if(currentUser().mfaEnabled)return json(res,409,{error:'Disable the existing authenticator before rotating its secret.'});const secret=createTotpSecret();await updateUser(currentUserId(),{mfaSecret:encryptMfaSecret(secret),mfaEnabled:false});const issuer='Orivanta';const account=encodeURIComponent(currentUser().email);return json(res,200,{secret,otpauth:`otpauth://totp/${encodeURIComponent(issuer)}:${account}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`,message:'Add this secret to an authenticator app, then confirm with /api/auth/mfa/enable.'}); }
  if(p==='/api/auth/mfa/enable'&&req.method==='POST'){const b=await body(req);if(!currentUser().mfaSecret||!verifyTotp(decryptMfaSecret(currentUser().mfaSecret),b.code))return json(res,400,{error:'Authenticator code is invalid.'});await updateUser(currentUserId(),{mfaEnabled:true});return json(res,200,{ok:true,mfaEnabled:true});}
  if(p==='/api/auth/mfa/disable'&&req.method==='POST'){const b=await body(req);if(!verifyPassword(String(b.password||''),currentUser().passwordHash)||!verifyTotp(currentUser().mfaSecret?decryptMfaSecret(currentUser().mfaSecret):'',b.code))return json(res,401,{error:'Password or authenticator code is incorrect.'});await updateUser(currentUserId(),{mfaEnabled:false,mfaSecret:null});return json(res,200,{ok:true,mfaEnabled:false});}
  if(p==='/api/auth/email-verification/request'&&req.method==='POST'){const token=randomBytes(32).toString('hex');await updateUser(currentUserId(),{emailVerifyHash:tokenHash(token),emailVerifyExpires:new Date(Date.now()+24*60*60_000).toISOString()});const link=`${process.env.APP_URL||`http://localhost:${PORT}`}/?verify=${encodeURIComponent(token)}&email=${encodeURIComponent(currentUser().email)}`;let sent=false;try{sent=await sendEmail(currentUser().email,'Verify your Orivanta email',`<p>Verify your email address:</p><p><a href="${link}">Verify email</a></p>`);}catch(e){console.error('Verification email failed:',e.message);}return json(res,200,{ok:true,emailSent:sent,message:sent?'Verification email sent.':'Configure RESEND_API_KEY and EMAIL_FROM to enable email delivery.'});}
  if(p==='/api/organizations'&&req.method==='GET')return json(res,200,{items:await listOrganizations(currentUserId())});
  if(p==='/api/organizations'&&req.method==='POST'){const b=await body(req);const name=clean(b.name,100);if(!name)return json(res,400,{error:'Organization name is required.'});const orgId=randomUUID();await createOrganization(orgId,name,currentUserId());return json(res,201,{id:orgId,name,role:'owner'});}
  const memberMatch=p.match(/^\/api\/organizations\/([^/]+)\/members$/);
  if(memberMatch&&req.method==='POST'){const b=await body(req);const role=String(b.role||'viewer');if(!['admin','analyst','viewer'].includes(role))return json(res,400,{error:'Role must be admin, analyst or viewer.'});await addOrganizationMember(decodeURIComponent(memberMatch[1]),currentUserId(),clean(b.email,254).toLowerCase(),role);return json(res,200,{ok:true});}
  if(p==='/api/objective/plan'&&req.method==='POST'){const b=await body(req);if(!clean(b.query,1500))return json(res,400,{error:'Enter an objective.'});return json(res,200,planObjective(b.query));}
  if(p==='/api/customer-lifecycle'&&req.method==='GET')return json(res,200,customerLifecycle(db.transactions));
  if(p==='/api/forecast/validated'&&req.method==='GET')return json(res,200,validatedForecast(db.transactions,Number(url.searchParams.get('days')||7)));
  if(p==='/api/integrations/status'&&req.method==='GET'){const configured={stripe:Boolean(process.env.STRIPE_WEBHOOK_SECRET&&process.env.WEBHOOK_TENANT_ID),shopify:Boolean(process.env.SHOPIFY_WEBHOOK_SECRET&&process.env.WEBHOOK_TENANT_ID),googleAnalytics:Boolean(process.env.GA4_PROPERTY_ID&&process.env.GOOGLE_APPLICATION_CREDENTIALS)};return json(res,200,{configured,providers:[{id:'stripe',capability:'Payment-intent events via signed webhook',ready:configured.stripe},{id:'shopify',capability:'Order events via signed webhook',ready:configured.shopify},{id:'googleAnalytics',capability:'GA4 Data API via service-account credentials',ready:configured.googleAnalytics}],note:'Stripe and Shopify webhook ingestion are implemented but require signing secrets and a destination tenant. Google Analytics requires a service account with read access to the configured GA4 property.'});}
  if(p==='/api/integrations/ga4/report'&&req.method==='GET'){
    if(!process.env.GA4_PROPERTY_ID)return json(res,503,{error:'Set GA4_PROPERTY_ID to your Analytics property number.'});
    const token=await ga4AccessToken();const requestedDays=Number(url.searchParams.get('days')||30);const days=Number.isFinite(requestedDays)?Math.max(1,Math.min(90,requestedDays)):30;const response=await fetch(`https://analyticsdata.googleapis.com/v1beta/properties/${encodeURIComponent(process.env.GA4_PROPERTY_ID)}:runReport`,{method:'POST',headers:{Authorization:`Bearer ${token}`,'Content-Type':'application/json'},body:JSON.stringify({dateRanges:[{startDate:`${days}daysAgo`,endDate:'today'}],dimensions:[{name:'date'},{name:'sessionDefaultChannelGroup'}],metrics:[{name:'sessions'},{name:'totalUsers'},{name:'conversions'},{name:'totalRevenue'}],limit:10000}),signal:AbortSignal.timeout(15000)});const result=await response.json();if(!response.ok)return json(res,502,{error:result.error?.message||'Google Analytics report request failed.'});return json(res,200,{property:process.env.GA4_PROPERTY_ID,days,dimensionHeaders:result.dimensionHeaders,metricHeaders:result.metricHeaders,rows:result.rows||[],rowCount:result.rowCount||0,metadata:result.metadata||{}});
  }
  if(p==='/api/audit'&&req.method==='GET')return json(res,200,{items:(db.audit||[]).slice(0,100)});
  if(p==='/api/decision-lab'&&req.method==='GET')return json(res,200,{brief:buildDecisionBrief(db.transactions),actionPlans:(db.actionPlans||[]).slice(0,30),scenarios:(db.scenarios||[]).slice(0,20)});
  if(p==='/api/watchtower'&&req.method==='GET'){const result=evaluateWatchtower(db.transactions,db.watchtower.rules,db.watchtower.alerts,now());db.watchtower={rules:result.rules,alerts:result.alerts};await saveDB();return json(res,200,result);}
  const watchRuleMatch=p.match(/^\/api\/watchtower\/rules\/([^/]+)$/);
  if(watchRuleMatch&&req.method==='PATCH'){const b=await body(req);const result=updateWatchtowerRule(db.watchtower.rules,decodeURIComponent(watchRuleMatch[1]),b);if(result.error)return json(res,400,{error:result.error});db.watchtower.rules=result.rules;await saveDB();event('watchtower','Alert rule updated',`${result.rule.name} threshold or enabled state changed.`);return json(res,200,{rule:result.rule});}
  const watchAlertMatch=p.match(/^\/api\/watchtower\/alerts\/([^/]+)$/);
  if(watchAlertMatch&&req.method==='PATCH'){const b=await body(req);if(!['acknowledged','open'].includes(b.status))return json(res,400,{error:'Alert status must be acknowledged or open.'});const alert=db.watchtower.alerts.find(x=>x.id===decodeURIComponent(watchAlertMatch[1]));if(!alert)return json(res,404,{error:'Alert not found.'});alert.status=b.status;alert.updatedAt=now();await saveDB();event('watchtower','Alert status changed',`${alert.title} marked ${b.status}.`);return json(res,200,{alert});}
  if(p==='/api/scenarios'&&req.method==='POST'){
    const b=await body(req);const result=simulateScenario(db.transactions,b);const saved={id:randomUUID(),createdAt:now(),name:clean(b.name||'Untitled scenario',80),...result};db.scenarios=[saved,...(db.scenarios||[])].slice(0,30);await saveDB();event('scenario','Scenario simulated',`${result.inputs.recoveryRate}% recovery and ${result.inputs.volumeUplift}% volume uplift sensitivity analysis completed.`);return json(res,201,saved);
  }
  if(p==='/api/action-plans'&&req.method==='POST'){
    const brief=buildDecisionBrief(db.transactions);const plan=createActionPlan(brief,now());db.actionPlans=[plan,...(db.actionPlans||[])].slice(0,30);await saveDB();event('decision','Action plan created',`${plan.items.length} evidence-linked action(s) generated.`);return json(res,201,plan);
  }
  const actionStepMatch=p.match(/^\/api\/action-plans\/([^/]+)\/steps\/([^/]+)$/);
  if(actionStepMatch&&req.method==='PATCH'){
    const b=await body(req);const plan=(db.actionPlans||[]).find(x=>x.id===decodeURIComponent(actionStepMatch[1]));if(!plan)return json(res,404,{error:'Action plan not found.'});const step=plan.items.find(x=>x.id===decodeURIComponent(actionStepMatch[2]));if(!step)return json(res,404,{error:'Action item not found.'});if(!['todo','doing','done','blocked'].includes(b.status))return json(res,400,{error:'Status must be todo, doing, done or blocked.'});step.status=b.status;step.updatedAt=now();plan.status=plan.items.every(x=>x.status==='done')?'completed':plan.items.some(x=>x.status==='doing')?'in-progress':'open';await saveDB();event('decision','Action item updated',`${step.title}: ${step.status}.`);return json(res,200,{plan});
  }

  if(p==='/api/intelligence'&&req.method==='GET')return json(res,200,buildIntelligence(db.transactions));
  if(p==='/api/analytics'&&req.method==='GET'){
    const tx=db.transactions;const customers=new Map();for(const t of tx){const k=String(t.customer||'Unknown');const v=customers.get(k)||{customer:k,total:0,failed:0,success:0,lastSeen:0};v.total++;if(t.status==='failed')v.failed++;if(t.status==='success')v.success++;v.lastSeen=Math.max(v.lastSeen,Date.parse(t.createdAt)||0);customers.set(k,v);}
    const customerRows=[...customers.values()].map(c=>{const failedRate=c.total?c.failed/c.total:0;return {...c,failedRate,daysSinceActivity:c.lastSeen?Math.floor((Date.now()-c.lastSeen)/86400000):null,risk:c.total>=2&&failedRate>=.5?'high':failedRate>=.34?'medium':'low'};});
    const success=tx.filter(t=>t.status==='success');const failed=tx.filter(t=>t.status==='failed');const totalValue=success.reduce((a,t)=>a+(Number(t.amount)||0),0);
    return json(res,200,{summary:{customers:customers.size,successCount:success.length,failedCount:failed.length,successValue:totalValue,successRate:tx.length?success.length/tx.length:0,failureRate:tx.length?failed.length/tx.length:0},customerSignals:customerRows.sort((a,b)=>b.failedRate-a.failedRate).slice(0,25),method:'transparent-rules',note:'Risk labels are heuristic signals from the available transaction history, not validated churn predictions.'});
  }
  if(p==='/api/analyze'&&req.method==='POST'){const b=await body(req);const result=await analyzeObjective(b.query);event('intent','Workspace reconfigured',`Detected ${result.label} from the submitted objective.`,{intent:result.intent});return json(res,200,result);}
  if(p==='/api/transactions'&&req.method==='GET'){const status=url.searchParams.get('status');const q=(url.searchParams.get('q')||'').toLowerCase();if(status&&!['all','success','failed','pending'].includes(status))return json(res,400,{error:'Invalid status filter.'});const items=db.transactions.filter(x=>(!status||status==='all'||x.status===status)&&(!q||[x.id,x.customer,x.reason,x.region,x.channel].join(' ').toLowerCase().includes(q)));return json(res,200,{items,metrics:metrics()});}
  if(p==='/api/transactions'&&req.method==='POST'){
   const b=await body(req);const customer=clean(b.customer,100);const amount=Number(b.amount);const currency=clean(b.currency||'INR',3).toUpperCase();const status=String(b.status||'pending').toLowerCase();
   if(!customer||b.amount===undefined||b.amount===null||String(b.amount).trim()===''||!Number.isFinite(amount)||amount<0||amount>1_000_000_000_000)return json(res,400,{error:'Enter a customer and a valid amount between 0 and 1,000,000,000,000.'});
   if(currency!=='INR')return json(res,400,{error:'This workspace currently supports INR records only so totals remain comparable.'});
   if(!validStatus(status))return json(res,400,{error:'Status must be success, failed or pending.'});
   const item={id:id('TX'),customer,amount,currency,status,reason:clean(b.reason,200),region:clean(b.region||'Unassigned',80),channel:clean(b.channel||'Web',50),createdAt:now(),risk:status==='failed'?'medium':'low'};
   db.transactions.unshift(item);db.audit.unshift({id:randomUUID(),actor:currentUser().email,action:'transaction.created',target:item.id,at:now()});db.audit=db.audit.slice(0,500);db.datasetMeta={source:'custom',updatedAt:now()};await saveDB();event('transaction','Transaction added',`${item.id} · ${item.customer} · ${item.status}`);return json(res,201,{item,metrics:metrics()});
  }
  const txMatch=p.match(/^\/api\/transactions\/([^/]+)$/);
  if(txMatch&&req.method==='PATCH'){
   const txId=decodeURIComponent(txMatch[1]);const item=db.transactions.find(x=>x.id===txId);if(!item)return json(res,404,{error:'Transaction not found.'});const b=await body(req);
   if(b.status!==undefined){const v=String(b.status).toLowerCase();if(!validStatus(v))return json(res,400,{error:'Status must be success, failed or pending.'});item.status=v;}
   if(b.reason!==undefined)item.reason=clean(b.reason,200);
   if(b.risk!==undefined){const v=String(b.risk).toLowerCase();if(!validRisk(v))return json(res,400,{error:'Risk must be low, medium or high.'});item.risk=v;}
   db.audit.unshift({id:randomUUID(),actor:currentUser().email,action:'transaction.updated',target:item.id,at:now()});db.audit=db.audit.slice(0,500);await saveDB();event('transaction','Transaction updated',`${item.id} updated to ${item.status}.`);return json(res,200,{item,metrics:metrics()});
  }
  if(txMatch&&req.method==='DELETE'){
   const txId=decodeURIComponent(txMatch[1]);const i=db.transactions.findIndex(x=>x.id===txId);if(i<0)return json(res,404,{error:'Transaction not found.'});const [removed]=db.transactions.splice(i,1);db.audit.unshift({id:randomUUID(),actor:currentUser().email,action:'transaction.deleted',target:removed.id,at:now()});db.audit=db.audit.slice(0,500);await saveDB();event('transaction','Transaction removed',`${removed.id} removed from the dataset.`);return json(res,200,{ok:true,metrics:metrics()});
  }
  if(p==='/api/import'&&req.method==='POST'){
   const b=await body(req);const rows=parseCSV(String(b.csv||''));if(!rows.length)return json(res,400,{error:'CSV needs a header row and at least one data row.'});
   const accepted=[];let skipped=0;
   for(const r of rows){const customer=clean(r.customer||r.client||r.account,100);const rawAmount=r.amount??r.value;const amount=Number(rawAmount);const currency=clean(r.currency||'INR',3).toUpperCase();if(!customer||rawAmount===undefined||String(rawAmount).trim()===''||!Number.isFinite(amount)||amount<0||amount>1_000_000_000_000||currency!=='INR'){skipped++;continue;}
    const status=String(r.status||'pending').toLowerCase();const createdAt=r.createdat&&Number.isFinite(Date.parse(r.createdat))?new Date(r.createdat).toISOString():now();
    accepted.push({id:clean(r.id,80)||id('TX'),customer,amount,currency,status:validStatus(status)?status:'pending',reason:clean(r.reason||r.failurereason,200),region:clean(r.region||'Imported',80),channel:clean(r.channel||'CSV',50),createdAt,risk:validRisk(r.risk)?String(r.risk).toLowerCase():'low'});
   }
   if(!accepted.length)return json(res,400,{error:'No valid rows found. Check customer and amount values.'});
   const existing=new Set(db.transactions.map(x=>x.id));for(const item of accepted){if(existing.has(item.id))item.id=id('TX');existing.add(item.id);}
   db.transactions.unshift(...accepted);db.datasetMeta={source:'imported',importedAt:now(),lastImportCount:accepted.length};await saveDB();event('import','Dataset imported',`${accepted.length} records added; ${skipped} invalid rows skipped.`);return json(res,200,{added:accepted.length,skipped,metrics:metrics()});
  }
  if(p==='/api/workspaces'&&req.method==='GET')return json(res,200,{items:db.workspaces});
  if(p==='/api/workspaces'&&req.method==='POST'){
   const b=await body(req);const name=clean(b.name,80);const intent=String(b.intent||'overview');const layout=Array.isArray(b.layout)?[...new Set(b.layout.filter(x=>allowedModules.has(x)))].slice(0,8):[];
   if(!name||!layout.length||!allowedIntents.has(intent))return json(res,400,{error:'Provide a name, valid intent and at least one supported module.'});
   const item={id:randomUUID(),name,intent,layout,createdAt:now(),updatedAt:now()};db.workspaces.unshift(item);await saveDB();event('workspace','Workspace saved',`${item.name} added to Saved canvases.`);return json(res,201,{item});
  }
  const wsMatch=p.match(/^\/api\/workspaces\/([^/]+)$/);
  if(wsMatch&&req.method==='DELETE'){const wsId=decodeURIComponent(wsMatch[1]);const i=db.workspaces.findIndex(x=>x.id===wsId);if(i<0)return json(res,404,{error:'Workspace not found.'});db.workspaces.splice(i,1);await saveDB();event('workspace','Workspace deleted','A saved layout was removed from Saved canvases.');return json(res,200,{ok:true});}
  if(p==='/api/feedback'&&req.method==='POST'){
   const b=await body(req);const intent=String(b.intent||'overview');if(!allowedIntents.has(intent)||!['up','down'].includes(b.rating))return json(res,400,{error:'Feedback needs a valid intent and up/down rating.'});
   const item={id:randomUUID(),intent,rating:b.rating,comment:clean(b.comment,300),at:now()};db.feedback.unshift(item);db.feedback=db.feedback.slice(0,200);await saveDB();event('feedback','Adaptation feedback received',`User marked ${item.intent} workspace ${item.rating==='up'?'helpful':'not helpful'}.`);return json(res,201,{item,preferenceSignal:db.feedback.filter(x=>x.intent===item.intent).length});
  }
  if(p==='/api/settings'&&req.method==='PATCH'){
   const b=await body(req);const allowedSettings=['highContrast','largeText','reducedMotion','autoAdapt'];for(const key of allowedSettings)if(b[key]!==undefined){if(typeof b[key]!=='boolean')return json(res,400,{error:`${key} must be true or false.`});db.settings[key]=b[key];}
   await saveDB();return json(res,200,{settings:db.settings});
  }
  if(p==='/api/events'&&req.method==='GET'){
   res.writeHead(200,{'Content-Type':'text/event-stream; charset=utf-8','Cache-Control':'no-cache, no-transform','Connection':'keep-alive','X-Accel-Buffering':'no'});res.write(`data: ${JSON.stringify({kind:'connected',time:now(),metrics:metrics()})}\n\n`);clients.set(res,currentUserId());const heartbeat=setInterval(()=>{try{res.write(': heartbeat\n\n')}catch{clients.delete(res);}},20000);req.on('close',()=>{clearInterval(heartbeat);clients.delete(res);});return;
  }
  if(p.startsWith('/api/'))return json(res,404,{error:'API route not found.'});
  let file;try{file=p==='/'?'index.html':decodeURIComponent(p.slice(1));}catch{return json(res,400,{error:'Invalid file path.'});}
  const full=path.resolve(PUBLIC,file);if(!full.startsWith(PUBLIC+path.sep))return json(res,403,{error:'Forbidden'});
  try{const data=await readFile(full);res.writeHead(200,{'Content-Type':MIME[path.extname(full)]||'application/octet-stream','Cache-Control':'no-cache'});res.end(data);}catch{return json(res,404,{error:'Page not found.'});}
 }catch(err){console.error(err);if(!res.headersSent)json(res,err.status||500,{error:err.message||'Internal server error.'});else res.end();}
}
const server=http.createServer((req,res)=>{requestContext.run({db:baseDB,userId:null,user:null},()=>{handleRequest(req,res).catch(err=>{console.error(err);if(!res.headersSent)json(res,500,{error:'Internal server error.'});});});});
await initStorage();
subscribeTenantEvents(message=>{if(message?.tenantId&&message.payload)broadcastToTenant(message.tenantId,message.payload);});
await loadDB();
if(process.env.NODE_ENV==='production'&&SESSION_SECRET.length<32){console.error('Refusing production startup: set SESSION_SECRET to a random value of at least 32 characters.');process.exit(1);}
if(process.env.NODE_ENV==='production'&&!process.env.DATABASE_URL){console.error('Refusing production startup: configure DATABASE_URL for PostgreSQL. Local JSON storage is development-only.');process.exit(1);}
server.listen(PORT,HOST,()=>console.log(`\n ORIVANTA / DECISION INTELLIGENCE 1.1\n Local: http://localhost:${PORT}\n API:   http://localhost:${PORT}/api/health\n Host:  ${HOST}\n Storage: ${storageMode()}\n`));
