import test from "node:test";
import assert from "node:assert/strict";
import {coverage,coveragePercent} from "../lib/assessment.ts";
import {GET} from "../app/api/dashboard/assessment/route.ts";
import {assessmentLabel} from "../lib/software-coverage.ts";

const rev="sha256:"+"a".repeat(64);
const at="2026-12-14T00:00:00Z";
const stats={assessed:1,unassessed:0,failed:0,unsupported:0,excluded:0};
const detail={component_id:"one",source_id:"git",outcome:"assessed",reason:"evaluated-current-revision",
  attempt_reason:"no-candidate",evidence:["component:one","revision:"+rev,"run:r1"]};
const report={schema_version:"oaw.vulnerability-coverage.v1",site_id:"alpha",components:1,fully_assessed_components:1,
  eligible_components:1,eligible_pairs:1,unknown_scope_pairs:0,totals:stats,pair_count:1,assessment_rate:1,
  source_state:"active",by_source:[{source_id:"git",revision_checksum:rev,catalog_version:"v1",freshness:"stale",outcomes:stats}],
  source_recovery:{pending:0,exhausted:0},staleness:{observations:{fresh:0,aging:0,stale:1,unknown:0}},
  generated_at:at,details:[detail],next_cursor:null};
const read=r=>coverage(r,"alpha",null);
test("coverage never rounds a partial result to full or zero",()=>{
  assert.equal(coveragePercent(1999,2000),"<100%");
  assert.equal(coveragePercent(1,10000),"<0.1%");
  assert.equal(coveragePercent(2000,2000),"100.0%");
  assert.equal(coveragePercent(0,0),"Unavailable");
  assert.equal(coveragePercent(0,100),"0.0%");
  assert.equal(coveragePercent(3,4),"75.0%");
});
test("a completed negative search never establishes safety",()=>{
  const p=read(report);
  assert.equal(p.stale,1);
  assert.equal(p.details[0].freshness,"stale");
  assert.match(p.details[0].state,/no candidate/);
  assert.doesNotMatch(p.details[0].state,/unaffected|safe|not affected/i);
  const m={component_freshness:"fresh",advisory_current:true,advisory_evidence_state:"verified"};
  assert.equal(assessmentLabel({...m,match_status:"affected"}),"Affected");
  assert.equal(assessmentLabel({...m,match_status:"not-affected"}),"Not affected by this advisory");
  assert.doesNotMatch(assessmentLabel({...m,component_freshness:"stale",match_status:"not-affected"}),/Not affected/);
});
test("missing intelligence, unknown applicability, outstanding and failed are distinct",()=>{
  const states=new Set();
  for(const reason of ["no-current-advisories","source-scope-unknown","insufficient-evidence","not-evaluated","evaluation-failed"]){
    const failed=reason==="evaluation-failed", unknown=["source-scope-unknown","no-current-advisories"].includes(reason);
    const totals={...stats,assessed:0,unassessed:+!failed,failed:+failed};
    const p=read({...report,fully_assessed_components:0,totals,eligible_pairs:+!unknown,eligible_components:+!unknown,
      assessment_rate:unknown?null:0,unknown_scope_pairs:+unknown,by_source:[{...report.by_source[0],outcomes:totals}],
      details:[{...detail,attempt_reason:null,reason,outcome:failed?"failed":"unassessed"}]});
    states.add(p.details[0].state);
  }
  assert.equal(states.size,5);
  assert.equal(read({...report,by_source:[],source_state:"no-active-source",pair_count:0,details:[],
    eligible_components:0,eligible_pairs:0,assessment_rate:null,fully_assessed_components:0,totals:{...stats,assessed:0}}).eligible,0);
});
test("reject foreign, incomplete and inconsistent proof",()=>{
  for(const changes of [{site_id:"beta"},{schema_version:"old"},{details:[]},{assessment_rate:0},
    {details:[{...detail,evidence:[]}]},{details:[{...detail,source_id:"other"}]},{next_cursor:"bad"}]){
    assert.throws(()=>read({...report,...changes}));
  }
});
test("site totals stay fixed across cursor pages",()=>{
  const totals={...stats,assessed:51}, cursor="b".repeat(64)+".50";
  const large={...report,totals,components:51,eligible_components:51,fully_assessed_components:51,eligible_pairs:51,
    pair_count:51,by_source:[{...report.by_source[0],outcomes:totals}],staleness:{observations:{fresh:50,stale:1,aging:0,unknown:0}}};
  const first=read({...large,details:Array.from({length:50},(_,i)=>({...detail,component_id:String(i),
    evidence:["component:"+i,"revision:"+rev,"run:r"]})),next_cursor:cursor});
  assert.equal(first.fully,51);
  assert.equal(coverage(large,"alpha",first.next).fully,51);
  assert.throws(()=>coverage(large,"alpha","b".repeat(64)+".51"));
});
test("bridge forwards only operator session and bounded site, suppresses upstream errors",async t=>{
  let hits=0, status=200, body=report;
  t.mock.method(globalThis,"fetch",async (url,init)=>{
    hits++;
    assert.equal(url.pathname,"/api/v1/vulnerabilities/coverage");
    assert.equal(url.search,"?site_id=alpha&limit=50");
    assert.equal(init.headers.Cookie,"__Host-oaw_session=test");
    assert.equal(init.redirect,"error");
    return Response.json(body,{status});
  });
  function get(q,cookie="noise=1; __Host-oaw_session=test"){
    return GET(new Request("http://localhost/api/dashboard/assessment?"+q,{headers:{cookie}}));
  }
  for(const q of ["","site=alpha&site=b","site=alpha&offset=1","site=alpha&cursor=bad","site=alpha&limit=99"])
    assert.equal((await get(q)).status,400);
  assert.equal((await get("site=alpha","")).status,401);
  assert.equal(hits,0);
  const res=await get("site=alpha");
  assert.equal(res.status,200);
  assert.match(res.headers.get("cache-control"),/no-store/);
  body={...report,site_id:"beta"};
  assert.equal((await get("site=alpha")).status,502);
  for(status of [400,401,403,404,503]){
    const err=await get("site=alpha");
    assert.equal(err.status,status);
    assert.doesNotMatch(await err.text(),/beta/);
  }
});
