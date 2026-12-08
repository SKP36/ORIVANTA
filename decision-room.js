import { randomUUID } from 'node:crypto';
const round=(n,d=2)=>Number((Number(n)||0).toFixed(d));
const money=n=>Math.round(Number(n)||0);
const validDate=x=>Number.isFinite(Date.parse(x||''));

export function profileDataset(records=[]){
  const rows=Array.isArray(records)?records:[];
  const seen=new Set(); const problematicRows=new Set(); let duplicateIds=0, missingCustomer=0, invalidAmount=0, invalidDate=0, unknownStatus=0;
  const statuses={success:0,failed:0,pending:0};
  for(let index=0;index<rows.length;index++){const r=rows[index];let bad=false;
    const id=String(r.id||'').trim(); if(id){if(seen.has(id)){duplicateIds++;bad=true;}seen.add(id);}
    if(!String(r.customer||'').trim()){missingCustomer++;bad=true;}
    if(!Number.isFinite(Number(r.amount))||Number(r.amount)<0){invalidAmount++;bad=true;}
    if(!validDate(r.createdAt)){invalidDate++;bad=true;}
    if(Object.hasOwn(statuses,r.status))statuses[r.status]++;else{unknownStatus++;bad=true;}
    if(bad)problematicRows.add(index);
  }
  const issues=duplicateIds+missingCustomer+invalidAmount+invalidDate+unknownStatus;
  const score=rows.length?Math.max(0,Math.round(100-(problematicRows.size/rows.length)*100)):0;
  const issueList=[
    {id:'duplicateIds',label:'Duplicate transaction IDs',count:duplicateIds,severity:duplicateIds?'high':'clear'},
    {id:'missingCustomer',label:'Missing customer identity',count:missingCustomer,severity:missingCustomer?'medium':'clear'},
    {id:'invalidAmount',label:'Invalid or negative amounts',count:invalidAmount,severity:invalidAmount?'high':'clear'},
    {id:'invalidDate',label:'Missing or invalid timestamps',count:invalidDate,severity:invalidDate?'medium':'clear'},
    {id:'unknownStatus',label:'Unknown transaction statuses',count:unknownStatus,severity:unknownStatus?'medium':'clear'}
  ];
  return {rowCount:rows.length,qualityScore:score,grade:!rows.length?'NO DATA':score>=98?'A':score>=90?'B':score>=75?'C':'D',statuses,issues:issueList,cleanRows:Math.max(0,rows.length-problematicRows.size),generatedAt:new Date().toISOString(),limitations:['Quality checks cover the current transaction schema only.','A high score does not prove that imported records are factually correct.']};
}

export function diagnoseFailures(records=[]){
  const failed=records.filter(r=>r.status==='failed');
  const group=(key)=>{const map=new Map();for(const r of failed){const label=String(r[key]||'Unspecified').trim()||'Unspecified';const x=map.get(label)||{label,count:0,amount:0};x.count++;x.amount+=Math.max(0,Number(r.amount)||0);map.set(label,x);}return [...map.values()].map(x=>({...x,amount:money(x.amount),share:round(x.count/Math.max(1,failed.length)*100)})).sort((a,b)=>b.count-a.count);};
  const reasons=group('reason'),regions=group('region'),channels=group('channel');
  const total=records.length;const failedRate=round(failed.length/Math.max(1,total)*100);
  const topReason=reasons[0]||null;
  const evidence=[];
  if(topReason)evidence.push({kind:'concentration',title:`${topReason.label} is the largest recorded failure category`,detail:`${topReason.count} of ${failed.length} failed records (${topReason.share}%) are grouped under this reason.`,strength:failed.length>=30?'moderate':'limited'});
  if(channels[0]&&channels[0].count>=2)evidence.push({kind:'channel',title:`Failures are most frequent in ${channels[0].label}`,detail:`${channels[0].count} failed records (${channels[0].share}% of failures) use this channel.`,strength:failed.length>=30?'moderate':'limited'});
  if(regions[0]&&regions[0].count>=2)evidence.push({kind:'region',title:`Failures are most frequent in ${regions[0].label}`,detail:`${regions[0].count} failed records (${regions[0].share}% of failures) are tagged to this region.`,strength:failed.length>=30?'moderate':'limited'});
  return {totalRecords:total,failedRecords:failed.length,failedRate,reasons,regions,channels,evidence,confidence:failed.length>=50?'moderate':failed.length>=10?'limited':'very limited',caveat:'These are descriptive associations in the imported records, not proof of root cause or causation.'};
}

export function simulateScenario(records=[],input={}){
  const recoveryRate=Math.max(0,Math.min(100,Number(input.recoveryRate)||0));
  const volumeUplift=Math.max(0,Math.min(100,Number(input.volumeUplift)||0));
  const success=records.filter(r=>r.status==='success');const failed=records.filter(r=>r.status==='failed');
  const baseRevenue=success.reduce((s,r)=>s+Math.max(0,Number(r.amount)||0),0);
  const failedValue=failed.reduce((s,r)=>s+Math.max(0,Number(r.amount)||0),0);
  const recoveredValue=failedValue*(recoveryRate/100);
  const volumeValue=baseRevenue*(volumeUplift/100);
  const projected=baseRevenue+recoveredValue+volumeValue;
  const incremental=recoveredValue+volumeValue;
  return {inputs:{recoveryRate,volumeUplift},baseline:{successfulTransactions:success.length,failedTransactions:failed.length,successfulValue:money(baseRevenue),failedValue:money(failedValue),totalRecords:records.length},scenario:{recoveredValue:money(recoveredValue),volumeUpliftValue:money(volumeValue),incrementalValue:money(incremental),projectedValue:money(projected),upliftPercent:round(baseRevenue?incremental/baseRevenue*100:0)},assumptions:[`Recovery applies to ${recoveryRate}% of the currently failed transaction value.`,`Volume uplift applies to current successful transaction value at ${volumeUplift}%.`,'The scenario assumes independent effects and no additional costs, refunds, fees, seasonality or capacity constraints.','This is a sensitivity calculation, not a forecast or guaranteed outcome.']};
}

export function buildDecisionBrief(records=[]){
  const quality=profileDataset(records),diagnosis=diagnoseFailures(records);
  const successful=records.filter(r=>r.status==='success');const revenue=successful.reduce((s,r)=>s+Math.max(0,Number(r.amount)||0),0);
  const recommendations=[];
  if(!records.length)recommendations.push({priority:'high',title:'Connect or import a dataset',why:'There are no transaction records to analyze.',action:'Import a CSV with customer, amount, status and createdAt fields.'});
  if(quality.qualityScore<95&&records.length)recommendations.push({priority:'high',title:'Improve source data quality',why:`Dataset quality score is ${quality.qualityScore}/100.`,action:'Resolve duplicate IDs, invalid amounts and missing timestamps before relying on comparisons.'});
  if(diagnosis.failedRecords)recommendations.push({priority:'high',title:'Investigate the largest failure category',why:diagnosis.evidence[0]?.detail||`${diagnosis.failedRecords} failed records were found.`,action:'Compare the category across gateway, region and time before assigning a root cause.'});
  if(successful.length)recommendations.push({priority:'medium',title:'Review revenue concentration',why:`${successful.length} successful records contribute ${money(revenue)} in recorded value.`,action:'Compare top customers, regions and channels to identify concentration risk.'});
  return {generatedAt:new Date().toISOString(),headline:!records.length?'No business dataset connected':`${records.length} records analyzed · ${money(revenue)} successful value`,quality,diagnosis,metrics:{successfulTransactions:successful.length,successfulValue:money(revenue),failedTransactions:diagnosis.failedRecords,failedRate:diagnosis.failedRate},recommendations,decisionNote:'Orivanta separates observed data, descriptive patterns and scenario assumptions. Confirm source data and investigate hypotheses before taking operational action.'};
}

export function createActionPlan(brief,now=new Date().toISOString()){
  return {id:`plan-${randomUUID()}`,title:'Decision Lab action plan',createdAt:now,status:'open',items:brief.recommendations.map((r,i)=>({id:`step-${i+1}`,title:r.title,priority:r.priority,why:r.why,action:r.action,status:'todo'}))};
}
