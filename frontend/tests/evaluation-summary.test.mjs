import test from "node:test";
import assert from "node:assert/strict";
import { evaluationSummary } from "../lib/software-coverage.ts";
import { GET } from "../app/api/dashboard/[source]/route.ts";

const body = {
  site_id: "north", coverage: {state:"complete", reason:"newest-obligation-settled"},
  outstanding_total: 0, outstanding: {pending:0, running:0, failed:0, stopped:0, exhausted:0},
  items:[{unit_id:"hidden"}],
};
const read = query => GET(new Request("https://localhost/api/dashboard/evaluation-summary?" + query),
  {params:Promise.resolve({source:"evaluation-summary"})});

test("settlement requires positive proof and cannot imply all products were assessed", () => {
  assert.match(evaluationSummary(body,"north").label,/does not establish advisory coverage/);
  assert.match(evaluationSummary({...body,coverage:{state:"complete"}},"north").label,/unknown/);
  assert.throws(() => evaluationSummary({...body,outstanding_total:1},"north"));
  const pending={...body,outstanding_total:2,outstanding:{...body.outstanding,pending:1,failed:1}};
  assert.match(evaluationSummary(pending,"north").label,/unknown/);
  assert.match(evaluationSummary({...pending,coverage:{state:"incomplete"}},"north").label,/Outstanding units 2.*exhausted 1/);
});
test("proxy enforces single site, strips individual work units and rejects foreign results",async t=>{
  const f=t.mock.method(globalThis,"fetch",async()=>Response.json(body));
  for(const query of ["","site=north&site=south","site=north&cursor=x"]) assert.equal((await read(query)).status,400);
  assert.equal(f.mock.callCount(),0);
  const r=await read("site=north");
  assert.equal(r.status,200);
  assert.deepEqual(await r.json(),evaluationSummary(body,"north"));
  assert.match(String(f.mock.calls[0].arguments[0]),/evaluation-obligations\?site_id=north$/);
  assert.equal((await read("site=south")).status,502);
});
test("anonymous and denied reads never become a clean result",async t=>{
  for(const status of [401,403,404]){
    const mock=t.mock.method(globalThis,"fetch",async()=>new Response(null,{status}));
    assert.equal((await read("site=north")).status,status);
    mock.mock.restore();
  }
});

test("verification requires the exact finding and site and only returns guidance",async t=>{
  const finding="fnd_"+"a".repeat(32);
  const query="site=north&finding="+finding;
  const get=q=>GET(new Request("https://localhost/api/dashboard/finding-verification?"+q),
    {params:Promise.resolve({source:"finding-verification"})});
  const data={schema_version:"oaw.verification.v1",site_id:"north",finding_id:finding,
    verification_state:"still-present",verified:false,finding_evidence_freshness:"aging",
    collection_completeness:"unknown",guidance:{recommendation:"Review",comparable_evidence:"Same source"},
    internal:"private"};
  const f=t.mock.method(globalThis,"fetch",async()=>Response.json(data));
  for(const q of ["finding="+finding,query+"&site=north",query+"&x=1",query+"/other"])
    assert.equal((await get(q)).status,400);
  assert.equal(f.mock.callCount(),0);
  const result=await get(query);
  assert.equal(result.status,200);
  assert.deepEqual(await result.json(),{site:"north",finding,state:"still-present",freshness:"aging",
    completeness:"unknown",recommendation:"Review",evidence:"Same source"});
  assert.equal((await get(query.replace("north","south"))).status,404);
  assert.equal((await get(query.slice(0,-1)+"b")).status,404);
  data.verified=true;
  assert.equal((await get(query)).status,502);
  for(const status of [401,403]){
    f.mock.mockImplementation(async()=>new Response(null,{status}));
    assert.equal((await get(query)).status,status);
  }
});
