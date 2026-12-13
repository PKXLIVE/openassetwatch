import test from "node:test";
import assert from "node:assert/strict";
import { inventoryPage, workspacePages } from "../lib/workspaces.ts";
import { GET } from "../app/api/dashboard/[source]/route.ts";

const page = workspacePages("inventory").find(p => p.id === "collectors");
const now = Date.parse("2026-01-01T01:00:00Z");
const agent = {agent_id:"one", site_id:"north", agent_type:"endpoint-agent"};
test("health uses check-in time at refresh, never enrollment or inventory", () => {
  for (const [age, status] of [[900000,"reporting"],[900001,"stale"],[-1,"unknown"],[null,"unknown"]]) {
    const last_seen_at = age === null ? null : new Date(now-age).toISOString();
    const {rows} = inventoryPage({agents:[{...agent,last_seen_at,identity_status:"active"}]},page,"north",now);
    assert.equal(rows[0].cells.reporting,status);
    assert.equal(rows[0].cells.checked_at,new Date(now).toISOString());
  }
});
test("collector detail retains previous success after partial inventory and excludes foreign sources and raw metadata",async t=>{
  const source={last_successful_complete_at:"2025-01-01T00:00:00Z",status:"partial",truncated:true,asset_id:"private"};
  t.mock.method(globalThis,"fetch",async()=>Response.json({agents:[
    {...agent,software_sources:[source,null,{...source,status:"complete",truncated:false,last_successful_complete_at:"2025-03-01T00:00:00Z"}]},
    {...agent,agent_id:"two",software_sources:[]},
    {...agent,site_id:"south",agent_id:"foreign"},
  ]}));
  const response=await GET(new Request("https://localhost/api/dashboard/workspace-collectors?site=north"),
    {params:Promise.resolve({source:"workspace-collectors"})});
  const result=await response.json();
  assert.equal(response.status,200);
  assert.doesNotMatch(JSON.stringify(result),/private|foreign|software_sources/);
  const {rows}=inventoryPage(result,page,"north",now);
  assert.equal(rows[0].cells.oldest_complete,"2025-01-01T00:00:00.000Z");
  assert.equal(rows[0].cells.inventory_check,"2 of 3 incomplete or uncertain");
  assert.equal(rows[1].cells.inventory_check,"No source evidence");
});
