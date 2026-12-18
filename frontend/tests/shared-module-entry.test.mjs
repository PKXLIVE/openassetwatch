import assert from "node:assert/strict";
import test from "node:test";
import { operatorEntryTarget, authorizedOperatorTarget } from "../lib/operator-entry.ts";

const session = (...sites) => ({ administrator: false, sites });
const grant = (site_id, permission) => ({ site_id, permissions: [permission] });

test("module entry allows only exact routes and relevant site permissions", () => {
  const modules = [
    ["/asset-duplicates", "inventory.read"],
    ["/remediation/retests", "work.read"],
    ["/remediation/notifications", "work.read"],
  ];
  for (const [route, permission] of modules) {
    const good = session(grant("a", permission), grant("b", "audit.read"));
    const denied = session(grant("a", "audit.read"), grant("b", permission));
    assert.equal(operatorEntryTarget(route, "?site=a"), route + "?site=a");
    assert.equal(authorizedOperatorTarget(route, good), route);
    assert.equal(authorizedOperatorTarget(route + "?site=a", good), route + "?site=a");
    assert.equal(authorizedOperatorTarget(route + "?site=b", good), "/");
    assert.equal(authorizedOperatorTarget(route + "?site=a", denied), "/");
    assert.equal(authorizedOperatorTarget(route + "?site=a&site=b", good), "/");
    assert.equal(authorizedOperatorTarget(route + "/api", good), "/");
    assert.equal(authorizedOperatorTarget(route, session()), "/");
    assert.equal(authorizedOperatorTarget(route + "?site=a", { administrator: true, sites: [] }), route + "?site=a");
  }
});
