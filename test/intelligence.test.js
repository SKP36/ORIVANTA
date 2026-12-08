import test from 'node:test';
import assert from 'node:assert/strict';
import { buildIntelligence } from '../intelligence.js';

test('empty dataset returns safe empty intelligence',()=>{
 const result=buildIntelligence([],Date.UTC(2026,11,5));
 assert.equal(result.summary.customers,0);
 assert.equal(result.forecast.length,7);
 assert.equal(result.daily.length,30);
 assert.equal(result.anomalies.length,0);
});

test('summarizes outcomes and groups without leaking input objects',()=>{
 const now=Date.UTC(2026,11,5,12);
 const records=[
  {customer:'A',amount:100,status:'success',region:'South',channel:'Web',createdAt:new Date(now).toISOString()},
  {customer:'A',amount:50,status:'failed',region:'South',channel:'Web',createdAt:new Date(now).toISOString()},
  {customer:'B',amount:200,status:'pending',region:'North',channel:'App',createdAt:new Date(now-86400000).toISOString()},
  {customer:'C',amount:25,status:'success',region:'North',channel:'App',createdAt:'invalid'}
 ];
 const result=buildIntelligence(records,now);
 assert.equal(result.dataQuality.records,4);
 assert.equal(result.dataQuality.datedRecords,3);
 assert.equal(result.dataQuality.undatedRecords,1);
 assert.equal(result.summary.successCount,1);
 assert.equal(result.summary.failedCount,1);
 assert.equal(result.summary.pendingCount,1);
 assert.equal(result.summary.customers,3);
 assert.equal(result.regions.length,2);
 assert.ok(result.recommendations.length>0);
 assert.equal(records[0]._time,undefined);
});

test('flags a sufficiently unusual daily failure count',()=>{
 const now=Date.UTC(2026,11,5,12), records=[];
 for(let day=0;day<30;day++){
  const count=day===29?8:0;
  for(let i=0;i<count;i++)records.push({customer:'A',amount:10,status:'failed',createdAt:new Date(now-(29-day)*86400000).toISOString()});
 }
 const result=buildIntelligence(records,now);
 assert.equal(result.anomalies.length,1);
 assert.equal(result.anomalies[0].failures,8);
});
