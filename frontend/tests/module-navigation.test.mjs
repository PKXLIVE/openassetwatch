import test from "node:test";
import assert from "node:assert/strict";
import { moduleLinks } from "../lib/operator-entry.ts";
import { duplicateSites } from "../lib/asset-duplicates.ts";

const user = {account: {must_change_password: false}, administrator: false, sites: [
  {site_id: "a", permissions: ["work.read"]},
  {site_id: "b", permissions: ["inventory.read"]},
  {site_id: "c", permissions: ["inventory.read", "work.read"]},
]};
test("navigation never combines permissions across sites", () => {
  const hrefs = site => moduleLinks(site, user).map(link => link.href);
  assert.deepEqual(hrefs("a"), ["/remediation/retests?site=a", "/remediation/notifications?site=a"]);
  assert.deepEqual(hrefs("b"), ["/asset-duplicates?site=b"]);
  assert.equal(hrefs("c").length, 3);
  for (const site of ["", "d", "b&site=a"]) assert.deepEqual(hrefs(site), []);
});
test("duplicate review honors the requested site and never substitutes a denied site", () => {
  assert.deepEqual(duplicateSites(user, "c"), { sites: ["b", "c"], selected: "c" });
  assert.equal(duplicateSites(user, "a").selected, undefined);
  assert.equal(duplicateSites(user, null).selected, "b");
  assert.equal(duplicateSites(user, "").selected, undefined);
  assert.equal(duplicateSites({...user, sites: []}, null).selected, undefined);
});
