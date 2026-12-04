import assert from "node:assert/strict";
import test from "node:test";
import { inventoryViewName, inventoryViewStorageKey, readInventoryViews } from "../lib/inventory-views.ts";
import { workspaceViewHref } from "../lib/workspace-filters.ts";

test("saved Inventory views are partitioned by site and source", () => {
  const keys = [["north", "software"], ["south", "software"], ["", "software"], ["north", "sensors"]]
    .map(([site, source]) => inventoryViewStorageKey(site, source));
  assert.equal(new Set(keys).size, keys.length);
});

test("saved Inventory views reject stale or scope-changing filters and project only allowed fields", () => {
  const views = readInventoryViews(JSON.stringify([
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
  assert.deepEqual(readInventoryViews("{", "software"), []);
  assert.deepEqual(readInventoryViews('{"name":"wrong shape"}', "software"), []);
  assert.equal(inventoryViewName("a\nb"), "");
  assert.equal(inventoryViewName("a".repeat(81)), "");
});
