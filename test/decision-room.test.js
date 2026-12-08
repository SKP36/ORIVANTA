import test from 'node:test';
import assert from 'node:assert/strict';
import { profileDataset, diagnoseFailures, simulateScenario, buildDecisionBrief, createActionPlan } from '../decision-room.js';

const rows=[
 {id:'1',customer:'A',amount:100,status:'success',createdAt:'2026-12-01T00:00:00Z',region:'South',channel:'web'},
 {id:'2',customer:'B',amount:100,status:'success',createdAt:'2026-12-02T00:00:00Z',region:'North',channel:'app'},
 {id:'3',customer:'C',amount:50,status:'failed',reason:'timeout',createdAt:'2026-12-03T00:00:00Z',region:'South',channel:'web'},
 {id:'4',customer:'D',amount:50,status:'failed',reason:'timeout',createdAt:'2026-12-04T00:00:00Z',region:'South',channel:'web'}
];

test('dataset profiler detects schema quality issues without overstating clean rows',()=>{
 const result=profileDataset([...rows,{id:'4',customer:'',amount:-1,status:'unknown',createdAt:'bad'}]);
 assert.equal(result.rowCount,5);assert.equal(result.issues.find(x=>x.id==='duplicateIds').count,1);assert.equal(result.issues.find(x=>x.id==='invalidAmount').count,1);assert.equal(result.cleanRows,4);assert.ok(result.qualityScore<100);
});

test('failure diagnosis groups reason, region and channel with caveats',()=>{
 const result=diagnoseFailures(rows);assert.equal(result.failedRecords,2);assert.equal(result.reasons[0].label,'timeout');assert.equal(result.reasons[0].share,100);assert.match(result.caveat,/not proof/i);
});

test('scenario simulation applies explicit recovery and volume assumptions',()=>{
 const result=simulateScenario(rows,{recoveryRate:50,volumeUplift:10});assert.equal(result.baseline.successfulValue,200);assert.equal(result.scenario.recoveredValue,50);assert.equal(result.scenario.volumeUpliftValue,20);assert.equal(result.scenario.projectedValue,270);assert.ok(result.assumptions.length>=3);
});

test('executive brief creates evidence-linked action recommendations',()=>{
 const brief=buildDecisionBrief(rows);assert.equal(brief.metrics.failedTransactions,2);assert.ok(brief.recommendations.length>=2);const plan=createActionPlan(brief);assert.equal(plan.status,'open');assert.ok(plan.items.every(x=>x.status==='todo'));
});
