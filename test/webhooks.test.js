import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const projectDir=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
async function freePort(){const s=net.createServer();await new Promise((r,j)=>{s.once('error',j);s.listen(0,'127.0.0.1',r)});const p=s.address().port;await new Promise(r=>s.close(r));return p;}
test('Stripe and Shopify signed webhooks ingest idempotent INR records',async t=>{
 const dataDir=await mkdtemp(path.join(os.tmpdir(),'wm-webhooks-'));const port=await freePort();const tenantId='tenant-webhook-test';await mkdir(path.join(dataDir,'tenants'),{recursive:true});await writeFile(path.join(dataDir,'users.json'),JSON.stringify([{id:tenantId,email:'hook@example.test',passwordHash:'unused',createdAt:new Date().toISOString(),sessionVersion:0}]));
 const child=spawn(process.execPath,['server.js'],{cwd:projectDir,env:{...process.env,PORT:String(port),HOST:'127.0.0.1',DATA_DIR:dataDir,SESSION_SECRET:'webhook-test-secret-with-at-least-thirty-two-characters',NODE_ENV:'test',WEBHOOK_TENANT_ID:tenantId,STRIPE_WEBHOOK_SECRET:'stripe-secret-test',SHOPIFY_WEBHOOK_SECRET:'shopify-secret-test'},stdio:'ignore'});
 const base=`http://127.0.0.1:${port}`;t.after(async()=>{if(child.exitCode===null){child.kill();await new Promise(r=>child.once('exit',r));}await rm(dataDir,{recursive:true,force:true});});
 let ready=false;for(let i=0;i<80;i++){try{const r=await fetch(base+'/api/health');if(r.ok){ready=true;break;}}catch{}await new Promise(r=>setTimeout(r,100));}assert.equal(ready,true,'server should start');
 const stripeRaw=JSON.stringify({id:'evt_test_1',type:'payment_intent.succeeded',data:{object:{id:'pi_test_1',amount:1299,currency:'inr',customer:'cus_test',created:Math.floor(Date.now()/1000)}}});const timestamp=Math.floor(Date.now()/1000);const stripeSig=createHmac('sha256','stripe-secret-test').update(`${timestamp}.${stripeRaw}`).digest('hex');
 let response=await fetch(base+'/api/webhooks/stripe',{method:'POST',headers:{'content-type':'application/json','stripe-signature':`t=${timestamp},v1=${stripeSig}`},body:stripeRaw});assert.equal(response.status,200);
 response=await fetch(base+'/api/webhooks/stripe',{method:'POST',headers:{'content-type':'application/json','stripe-signature':`t=${timestamp},v1=${stripeSig}`},body:stripeRaw});assert.equal(response.status,200);
 const shopRaw=JSON.stringify({id:987654,total_price:'499.00',currency:'INR',email:'buyer@example.test',created_at:new Date().toISOString()});const shopSig=createHmac('sha256','shopify-secret-test').update(shopRaw).digest('base64');
 response=await fetch(base+'/api/webhooks/shopify',{method:'POST',headers:{'content-type':'application/json','x-shopify-hmac-sha256':shopSig,'x-shopify-topic':'orders/create'},body:shopRaw});assert.equal(response.status,200);
 const tenant=JSON.parse(await readFile(path.join(dataDir,'tenants',`${tenantId}.json`),'utf8'));assert.equal(tenant.transactions.length,2);assert.ok(tenant.transactions.some(x=>x.id==='pi_test_1'&&x.amount===12.99));assert.ok(tenant.transactions.some(x=>x.id==='987654'&&x.amount===499));
 response=await fetch(base+'/api/webhooks/shopify',{method:'POST',headers:{'content-type':'application/json','x-shopify-hmac-sha256':'invalid'},body:shopRaw});assert.equal(response.status,401);
});
