import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export function base32Encode(buffer) {
  let bits = 0, value = 0, out = '';
  for (const byte of buffer) { value = (value << 8) | byte; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(input) {
  let bits = 0, value = 0; const out = [];
  for (const char of String(input).toUpperCase().replace(/=+$/,'')) { const n = B32.indexOf(char); if (n < 0) throw new Error('Invalid authenticator secret.'); value = (value << 5) | n; bits += 5; if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}
export function createTotpSecret() { return base32Encode(randomBytes(20)); }
export function totpCode(secret, at = Date.now()) {
  const counter = Math.floor(at / 30000); const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', base32Decode(secret)).update(msg).digest(); const offset = digest[digest.length - 1] & 15;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff; return String(binary % 1_000_000).padStart(6, '0');
}
export function verifyTotp(secret, token, at = Date.now()) {
  if (!/^\d{6}$/.test(String(token || ''))) return false;
  const supplied = Buffer.from(String(token));
  for (let drift = -1; drift <= 1; drift++) { const expected = Buffer.from(totpCode(secret, at + drift * 30000)); if (timingSafeEqual(supplied, expected)) return true; }
  return false;
}

const DAY = 86400000;
const round = (n, p=2) => Number((Number(n)||0).toFixed(p));
export function customerLifecycle(records = [], now = Date.now()) {
  const map = new Map();
  for (const r of records) {
    const name = String(r.customer || '').trim(); const time = Date.parse(r.createdAt); if (!name || !Number.isFinite(time)) continue;
    const c = map.get(name) || { customer:name, firstSeen:time, lastSeen:time, transactions:0, successful:0, failed:0, revenue:0, amounts:[] };
    c.firstSeen=Math.min(c.firstSeen,time); c.lastSeen=Math.max(c.lastSeen,time); c.transactions++;
    if (r.status==='success') { c.successful++; c.revenue += Math.max(0,Number(r.amount)||0); }
    if (r.status==='failed') c.failed++; c.amounts.push(Math.max(0,Number(r.amount)||0)); map.set(name,c);
  }
  const customers = [...map.values()].map(c => {
    const recencyDays=Math.max(0,Math.floor((now-c.lastSeen)/DAY));
    const tenureDays=Math.max(0,Math.floor((c.lastSeen-c.firstSeen)/DAY));
    const repeatRate=c.transactions>1?c.transactions/(Math.max(1,tenureDays/30+1)):0;
    const failureRate=c.transactions?c.failed/c.transactions:0;
    const riskScore=Math.min(100,Math.round(Math.min(55,recencyDays*1.5)+Math.min(25,failureRate*25)+Math.min(20,c.transactions===1?12:0)));
    const lifecycle=recencyDays>90?'dormant':recencyDays>30?'at-risk':c.transactions===1?'new':'active';
    return {...c,amounts:undefined,recencyDays,tenureDays,repeatRate:round(repeatRate),failureRate:round(failureRate*100),averageOrderValue:round(c.revenue/Math.max(1,c.successful)),riskScore,lifecycle,evidence:[`${c.transactions} recorded transaction(s)`,`${recencyDays} day(s) since last activity`,`${round(failureRate*100)}% recorded failure rate`],caveat:'Lifecycle and risk are transparent heuristics, not a validated churn probability.'};
  }).sort((a,b)=>b.riskScore-a.riskScore);
  return { generatedAt:new Date(now).toISOString(), customerCount:customers.length, segments:{new:customers.filter(x=>x.lifecycle==='new').length,active:customers.filter(x=>x.lifecycle==='active').length,atRisk:customers.filter(x=>x.lifecycle==='at-risk').length,dormant:customers.filter(x=>x.lifecycle==='dormant').length}, customers, methodology:'recency-frequency-failure heuristic', limitations:['No CRM engagement, subscription renewal, support, or marketing-touch data is included.','Risk score is not a calibrated probability and must not be treated as a trained churn model.'] };
}

function linearFit(values) {
  const n=values.length; if(n<2)return {intercept:values[0]||0,slope:0};
  const xm=(n-1)/2, ym=values.reduce((a,b)=>a+b,0)/n;
  const den=values.reduce((s,_,i)=>s+(i-xm)**2,0);
  const slope=den?values.reduce((s,y,i)=>s+(i-xm)*(y-ym),0)/den:0;
  return {intercept:ym-slope*xm,slope};
}
export function validatedForecast(records=[], horizon=7) {
  const days=new Map();
  for(const r of records){const t=Date.parse(r.createdAt);if(!Number.isFinite(t)||r.status!=='success')continue;const k=new Date(t).toISOString().slice(0,10);days.set(k,(days.get(k)||0)+Math.max(0,Number(r.amount)||0));}
  const dates=[...days.keys()].sort(); const values=dates.map(k=>days.get(k));
  if(values.length<8)return {status:'insufficient-data',observations:values.length,required:8,forecast:[],backtest:null,model:'none',message:'At least eight populated daily observations are required for a basic rolling-origin comparison.'};
  const errors={naive:[],linear:[]};
  for(let i=5;i<values.length;i++){
    const train=values.slice(0,i); const fit=linearFit(train);
    errors.naive.push(Math.abs(values[i]-train.at(-1)));
    errors.linear.push(Math.abs(values[i]-(fit.intercept+fit.slope*i)));
  }
  const mae=a=>a.reduce((s,x)=>s+x,0)/Math.max(1,a.length);
  const naiveMAE=mae(errors.naive), linearMAE=mae(errors.linear); const model=linearMAE<naiveMAE?'linear-trend':'naive-last-value';
  const fit=linearFit(values); const residuals=model==='linear-trend'?values.map((v,i)=>Math.abs(v-(fit.intercept+fit.slope*i))):values.slice(1).map((v,i)=>Math.abs(v-values[i]));
  const sorted=[...residuals].sort((a,b)=>a-b); const q=sorted[Math.min(sorted.length-1,Math.floor(sorted.length*.9))]||0;
  const lastDate=new Date(`${dates.at(-1)}T00:00:00Z`);
  const forecast=Array.from({length:Math.max(1,Math.min(30,horizon))},(_,i)=>{const value=model==='linear-trend'?Math.max(0,fit.intercept+fit.slope*(values.length+i)):values.at(-1);const date=new Date(lastDate.getTime()+(i+1)*DAY).toISOString().slice(0,10);return {date,estimate:round(value,0),lower:round(Math.max(0,value-q),0),upper:round(value+q,0)};});
  return {status:'ok',model,observations:values.length,backtest:{method:'rolling-origin one-step-ahead',folds:errors.naive.length,naiveMAE:round(naiveMAE),linearMAE:round(linearMAE),selectedMAE:round(model==='linear-trend'?linearMAE:naiveMAE)},forecast,limitations:['Backtest uses populated days only and may be biased when dates are missing.','Prediction bands use an empirical residual quantile, not a calibrated probabilistic interval.','This is a transparent baseline model, not a trained ML model or financial advice.']};
}

export function planObjective(query) {
  const text=String(query||'').trim(); const lower=text.toLowerCase();
  const tasks=[]; const add=(id,title,why)=>tasks.push({id,title,why});
  if(/revenue|sales|profit|income|financial/.test(lower))add('revenue','Measure revenue movement','Compare successful value across time, regions and channels.');
  if(/customer|churn|retention|loyalty/.test(lower))add('customers','Inspect customer lifecycle','Segment customers using observed recency, frequency and transaction outcomes.');
  if(/fail|payment|incident|declin|error|outage/.test(lower))add('operations','Investigate operational failures','Group failed records by reason, region and channel.');
  if(/security|login|access|fraud|suspicious/.test(lower))add('security','Review available security signals','Check only configured identity and audit sources; transaction data alone cannot prove suspicious access.');
  if(/report|executive|monthly|summary|overview/.test(lower))add('report','Prepare an evidence summary','Summarize KPIs, data quality, trends and limitations.');
  if(!tasks.length)add('discover','Clarify the objective and available data','Start with a dataset inventory and identify the metrics needed.');
  return {objective:text,steps:tasks,assumptions:['Only connected or imported data is analyzed.','Recommendations distinguish observed facts from hypotheses.'],requiresUserData:tasks.some(t=>['customers','security'].includes(t.id)),generatedAt:new Date().toISOString()};
}
