/** Explainable analytics derived only from the tenant's transaction records. */
const DAY = 86_400_000;
const validDate = value => { const n = Date.parse(value); return Number.isFinite(n) ? n : null; };
const round = (n, places=2) => Number(Number(n || 0).toFixed(places));

export function buildIntelligence(transactions = [], now = Date.now()) {
  const tx = Array.isArray(transactions) ? transactions : [];
  const valid = tx.map(t => ({...t, _time: validDate(t.createdAt), _amount: Number(t.amount) || 0}))
    .filter(t => t._time !== null && t._amount >= 0);
  const successful = valid.filter(t => t.status === 'success');
  const failed = valid.filter(t => t.status === 'failed');
  const pending = valid.filter(t => t.status === 'pending');
  const total = valid.length;
  const successValue = successful.reduce((s,t)=>s+t._amount,0);

  // A fixed trailing 30-day series makes sparse datasets comparable and exposes gaps.
  const start = new Date(now); start.setUTCHours(0,0,0,0); start.setTime(start.getTime()-29*DAY);
  const daily = Array.from({length:30},(_,i)=>({
    date:new Date(start.getTime()+i*DAY).toISOString().slice(0,10),
    transactions:0, failures:0, successfulValue:0, success:0
  }));
  const byDate = new Map(daily.map(d=>[d.date,d]));
  for (const t of valid) {
    const key = new Date(t._time).toISOString().slice(0,10), bucket=byDate.get(key);
    if (!bucket) continue;
    bucket.transactions++;
    if (t.status==='failed') bucket.failures++;
    if (t.status==='success') { bucket.success++; bucket.successfulValue+=t._amount; }
  }
  const populated = daily.filter(d=>d.transactions>0);
  const mean = daily.reduce((s,d)=>s+d.failures,0)/daily.length;
  const variance = daily.reduce((s,d)=>s+(d.failures-mean)**2,0)/daily.length;
  const deviation = Math.sqrt(variance);
  const anomalies = populated.filter(d=>d.failures>=2 && d.failures>mean+2*deviation)
    .map(d=>({date:d.date,failures:d.failures,transactions:d.transactions,signal:'Unusually high daily failure count',severity:d.failures>=Math.max(4,mean+3*deviation)?'high':'medium'}));

  // Ordinary least-squares trend on daily successful transaction value; forecast is
  // explicitly a directional estimate, not a trained predictive model.
  const series = daily.map((d,i)=>({x:i,y:d.successfulValue}));
  const xMean=14.5, yMean=series.reduce((s,p)=>s+p.y,0)/30;
  const denom=series.reduce((s,p)=>s+(p.x-xMean)**2,0);
  const slope=denom?series.reduce((s,p)=>s+(p.x-xMean)*(p.y-yMean),0)/denom:0;
  const intercept=yMean-slope*xMean;
  const forecast=Array.from({length:7},(_,i)=>({date:new Date(start.getTime()+(30+i)*DAY).toISOString().slice(0,10),estimatedValue:round(Math.max(0,intercept+slope*(30+i)),0)}));

  const groups = field => {
    const map=new Map();
    for(const t of valid){const key=String(t[field]||'Unassigned');const v=map.get(key)||{name:key,transactions:0,failures:0,successfulValue:0};v.transactions++;if(t.status==='failed')v.failures++;if(t.status==='success')v.successfulValue+=t._amount;map.set(key,v);}
    return [...map.values()].map(v=>({...v,failureRate:v.transactions?round(v.failures/v.transactions*100):0,successfulValue:round(v.successfulValue,0)})).sort((a,b)=>b.transactions-a.transactions).slice(0,8);
  };
  const customers=new Map();
  for(const t of tx){const key=String(t.customer||'Unknown');const c=customers.get(key)||{customer:key,transactions:0,failures:0,successfulValue:0,lastSeen:0};c.transactions++;if(t.status==='failed')c.failures++;if(t.status==='success')c.successfulValue+=Number(t.amount)||0;c.lastSeen=Math.max(c.lastSeen,validDate(t.createdAt)||0);customers.set(key,c);}
  const customerSignals=[...customers.values()].map(c=>({...c,failureRate:c.transactions?round(c.failures/c.transactions*100):0,daysSinceActivity:Math.floor((now-c.lastSeen)/DAY),signal:c.transactions>=2&&c.failures/c.transactions>=.5?'Repeated payment failures':Math.floor((now-c.lastSeen)/DAY)>30?'No recent activity':'Insufficient evidence'})).sort((a,b)=>b.failureRate-a.failureRate).slice(0,10);
  const recommendations=[];
  if(failed.length) recommendations.push({priority:'high',title:'Review failed transactions',detail:`${failed.length} of ${total} timestamped records are marked failed. Review failure reasons and affected channels.`,basis:'Observed failed transaction count'});
  const worstRegion=groups('region').filter(x=>x.transactions>=3).sort((a,b)=>b.failureRate-a.failureRate)[0];
  if(worstRegion?.failureRate>0) recommendations.push({priority:'medium',title:`Investigate ${worstRegion.name}`,detail:`This region has a ${worstRegion.failureRate}% failure rate across ${worstRegion.transactions} records.`,basis:'Region-level failure rate'});
  if(pending.length) recommendations.push({priority:'medium',title:'Reconcile pending records',detail:`${pending.length} transactions remain pending; confirm whether they have settled.`,basis:'Observed pending transaction count'});
  if(!recommendations.length) recommendations.push({priority:'low',title:'Continue monitoring',detail:'No immediate action is indicated by the available transaction records.',basis:'No failed or pending records observed'});
  return {
    generatedAt:new Date(now).toISOString(),method:'explainable-heuristics',dataQuality:{records:tx.length,datedRecords:valid.length,undatedRecords:tx.length-valid.length,windowDays:30},
    summary:{customers:customers.size,successCount:successful.length,failedCount:failed.length,pendingCount:pending.length,successRate:total?round(successful.length/total*100):0,failureRate:total?round(failed.length/total*100):0,successfulValue:round(successValue,0)},
    daily,forecast,anomalies,regions:groups('region'),channels:groups('channel'),customerSignals,recommendations,
    limitations:['Forecast is a linear trend estimate from the trailing 30 calendar days, not a trained prediction model.','Anomaly flags use a simple daily failure-count threshold and require enough dated records.','Signals describe this dataset only; they do not establish customer intent or causation.']
  };
}
