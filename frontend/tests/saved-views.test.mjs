import assert from "node:assert/strict";
import test from "node:test";
import { viewName, viewStorageKey, readSavedViews, supportsSavedViews } from "../lib/saved-views.ts";
import { workspaceViewHref } from "../lib/workspace-filters.ts";

test("saved Inventory views are partitioned by site and source", () => {
  const keys = [["north", "software"], ["south", "software"], ["", "software"], ["north", "sensors"]]
    .map(([site, source]) => viewStorageKey(site, source));
  assert.equal(new Set(keys).size, keys.length);
  assert.equal(viewStorageKey("north", "software"), 'openassetwatch:inventory-views:v1:["north","software"]');
  assert.notEqual(viewStorageKey("north", "findings-list"), viewStorageKey("north", "vulnerabilities"));
});

test("saved Inventory views reject stale or scope-changing filters and project only allowed fields", () => {
  const views = readSavedViews(JSON.stringify([
    { name: " Apps ", filters: "component_type=application", records: ["private"], session: "private" },
    { name: "apps", filters: "component_type=library" },
    { name: "Injected", filters: "component_type=application&site=south" },
    { name: "Duplicate filter", filters: "component_type=library&component_type=application" },
    { name: "Obsolete", filters: "component_type=legacy" },
    { name: "All components", filters: "" },
    null,
  ]), "software");
  assert.deepEqual(views, [
    { name: "Apps", filters: "component_type=application" },
    { name: "All components", filters: "" },
  ]);
  const current = "/workspaces/inventory?site=north&tab=software&range=7d&asOf=2026-11-30T12%3A00%3A00Z";
  assert.equal(workspaceViewHref(current, views[0].filters), current + "&component_type=application");
  assert.deepEqual(readSavedViews("{", "software"), []);
  assert.deepEqual(readSavedViews('{"name":"wrong shape"}', "software"), []);
  assert.equal(viewName("a\nb"), "");
  assert.equal(viewName("a".repeat(81)), "");
});

test("findings and vulnerabilities retain only their respective URL filters", () => {
  const findings = { name: "To review", filters: "severity=high&status=active" };
  const vulnerabilities = { name: "To review", filters: "match_status=affected&known_exploited=true" };
  const injected = { name: "Bad", filters: "severity=high&q=private&site=other" };
  const input = JSON.stringify([findings, vulnerabilities, injected]);
  assert.deepEqual(readSavedViews(input, "findings-list"), [findings]);
  assert.deepEqual(readSavedViews(input, "vulnerabilities"), [vulnerabilities]);
  assert.deepEqual(readSavedViews(input, "unverified"), []);
  assert.equal(supportsSavedViews("unverified"), false);
});
