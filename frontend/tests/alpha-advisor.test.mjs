import test from "node:test";
import assert from "node:assert/strict";
import { h, renderToStaticMarkup, scope, HeaderControls, AdvisorLauncher } from "./panel-fixture.mjs";
test("persistent Advisor opens only on demand, without pre-rendering protected content", () => {
  for (const site of ["", "lab-a","lab-b"]) {
    const html = renderToStaticMarkup(h(HeaderControls, {source:{scope:{...scope,site,finding:"private-id"}},overviewUrl:"/"}));
    assert.match(html,/aria-haspopup="dialog" aria-expanded="false">Advisor<\/button>/);
    assert.doesNotMatch(html,/private-id|<textarea|<dialog[^>]*open/);
  }
});
test("finding launcher offers contextual access without leaking record IDs", () => {
  const html=renderToStaticMarkup(h(AdvisorLauncher,{scope:{...scope,site:"lab-a",finding:"private-id"}}));
  assert.match(html,/Ask Advisor about this finding/);
  assert.doesNotMatch(html,/private-id|<textarea/);
});

test("header uses a selected finding returned for this site and clears it on a site switch", () => {
  const advisorFinding = { site_id: "lab-a", finding_id: "private-id" };
  for (const [site, selected] of [["lab-a", true], ["lab-b", false], ["", true]]) {
    const html = renderToStaticMarkup(h(HeaderControls, { source: {scope: {...scope, site}}, overviewUrl: "/", advisorFinding }));
    assert.equal(html.includes("Ask Advisor about this finding"), selected);
    assert.doesNotMatch(html, /private-id/);
  }
});
