import test from "node:test";
import assert from "node:assert/strict";
import { coverageCounts, workflowSummary, scopedPage, assessments, assessmentLabel, findingLinks } from "../lib/software-coverage.ts";
import { inventoryPage, workspacePages } from "../lib/workspaces.ts";
const row = inventoryPage({ total: 1, items: [{ component_id: "c", site_id: "a", asset_id: "ws", version: "1", freshness: "aging", vendor: "Publisher" }] },
  workspacePages("inventory").find(p => p.id === "software"), "a").rows[0];
const m = { site_id: "a", asset_id: "ws", component_id: "c", installed_version: "1", component_active: true,
  match_id: "m", advisory_id: "a1", match_status: "affected", component_freshness: "aging", advisory_current: true, advisory_evidence_state: "verified" };
const page = { total: 2, offset: 0, truncated: true, items: [m] };
test("pages preserve partial coverage and fail closed on mismatched or duplicate identities", () => {
  assert.equal(scopedPage(page,"a","match_id").partial,true);
  assert.throws(() => scopedPage(page,"b","match_id"));
  assert.throws(() => scopedPage({...page,items:[m,m]},"a","match_id"));
  assert.throws(() => scopedPage({...page,offset:50},"a","match_id"));
});
test("identity joins require active exact installation and site", () => {
  assert.equal(row.cells.vendor,"Publisher");
  assert.equal(row.cells.freshness,"aging");
  assert.deepEqual(assessments(row,[m]),[m]);
  for (const change of [{component_active:false},{installed_version:"2"},{site_id:"b"},{asset_id:"ws2"},{component_id:"d"}])
    assert.deepEqual(assessments(row,[{...m,...change}]),[]);
});
test("uncertain or outdated evidence never counts as a negative decision", () => {
  assert.equal(assessmentLabel(m),"Affected");
  for (const change of [{advisory_current:false},{component_freshness:"stale"},{advisory_evidence_state:"pending-reevaluation"}])
    assert.doesNotMatch(assessmentLabel({...m,match_status:"not-affected",...change}),/Not affected/);
  assert.equal(assessmentLabel({...m,match_status:"identity-uncertain"}),"Ambiguous identity");
});
test("only exact vulnerability evidence opens a finding", () => {
  const f={site_id:"a",asset_id:"ws",finding_id:"f",evidence:[{evidence_type:"vulnerability-match",evidence_ref:"m"}]};
  assert.equal(findingLinks(m,[f])[0].id,"f");
  for(const change of [{site_id:"b"},{asset_id:"ws2"},{evidence:[]},{evidence:[{evidence_type:"component",evidence_ref:"m"}]}])
    assert.deepEqual(findingLinks(m,[{...f,...change}]),[]);
});
test("risk and remediation stay on this exact finding, site and status", () => {
  const decision = {site_id:"a", asset_id:"ws", finding_id:"f", finding_status:"active", decision_state:"current", action_band:"act", urgency:"today"};
  const item = {site_id:"a", finding_id:"f", work_item_id:"w", finding_status:"active", work_status:"assigned"};
  const summary = (patch={}) => workflowSummary("a","ws","f","active",[{...decision,...patch}],[{...item,...patch}]);
  assert.deepEqual(summary(),{action:"act / today",remediation:["assigned"]});
  for (const change of [{site_id:"b"},{finding_id:"x"},{finding_status:"resolved"}])
    assert.deepEqual(summary(change),{action:undefined,remediation:[]});
  for (const change of [{asset_id:"other"},{decision_state:"historical"}])
    assert.equal(summary(change).action,undefined);
});

test("coverage separates current decisions, inconclusive results and missing evidence", () => {
  const other = {...row, key:"other"};
  const stale = {...row, key:"old", cells:{...row.cells,freshness:"stale"}};
  assert.deepEqual(coverageCounts([row,other,stale],[m,{...m,component_id:"old"}]),
    {assessed:1,inconclusive:1,missing:1,stale:1});
  for (const patch of [{match_status:"identity-uncertain"},{match_status:"unsupported-comparison"},
    {match_status:"version-unknown"},{match_status:"insufficient-evidence"},{advisory_current:false},
    {advisory_evidence_state:"pending-reevaluation"},{component_freshness:"stale"}]) {
    assert.equal(coverageCounts([row],[{...m,...patch}]).inconclusive,1);
  }
  assert.equal(coverageCounts([row],[m,m]).assessed,1);
  assert.equal(coverageCounts([row],[{...m,site_id:"other"}]).missing,1);
  assert.equal(assessmentLabel({...m,match_status:"unsupported-comparison"}),"Unsupported version comparison");
});
