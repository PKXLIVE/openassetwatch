import assert from "node:assert/strict";
import test from "node:test";

test("operator sign-in saves only a confirmed expired session's internal route", async () => {
  const { operatorSignInHref, operatorReturnFromSearch } = await import("../lib/workspaces.ts");
  const account = "/workspaces/settings?site=north&tab=account";
  const route = "/workspaces/inventory?site=north&tab=software&range=7d&asOf=2026-12-03T12%3A00%3A00.000Z&search=nginx#results";
  assert.equal(operatorSignInHref(account, route, false), account);
  const signIn = operatorSignInHref(account, route, true);
  assert.equal(operatorReturnFromSearch(new URL(signIn, "https://frontend.example").search), route);
  assert.equal(operatorReturnFromSearch("?returnTo=%2F%3Fsite%3Dnorth"), "/?site=north");
  assert.equal(operatorReturnFromSearch("?returnTo=%2F&returnTo=%2Fworkspaces%2Finventory"), undefined);
  for (const external of ["https://external.example", "//external.example", "/\\external.example",
    "/%2f%2fexternal.example", "/workspaces/../inventory", "/workspaces/settings?tab=account", "/api/operator/session"]) {
    assert.equal(operatorSignInHref(account, external, true), account);
    assert.equal(operatorReturnFromSearch("?" + new URLSearchParams({ returnTo: external })), undefined);
  }
});

test("operator login forwards only accepted headers and preserves both session cookies", async (t) => {
  const { POST } = await import("../app/api/operator/[operation]/route.ts");
  const cookies = ["__Host-oaw_session=fixture; Secure; HttpOnly; SameSite=Strict; Path=/",
    "__Host-oaw_login=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"];
  const fetch = t.mock.method(globalThis, "fetch", async () => {
    const response = Response.json({ account: { display_name: "Fixture operator" } });
    for (const cookie of cookies) response.headers.append("Set-Cookie", cookie);
    return response;
  });
  const request = new Request("http://localhost/api/operator/login", {
    method: "POST", body: JSON.stringify({ username: "fixture", password: "fixture-password" }),
    headers: { Origin: "https://frontend.example", Cookie: "__Host-oaw_login=fixture", Authorization: "discard", "X-OpenAssetWatch-Admin-Token": "discard",
      "X-OpenAssetWatch-CSRF": "fixture-token", "Content-Type": "application/json" },
  });
  const response = await POST(request, { params: Promise.resolve({ operation: "login" }) });
  const [url, options] = fetch.mock.calls[0].arguments;
  assert.equal(url.pathname, "/api/v1/auth/login");
  assert.deepEqual([...new Headers(options.headers)], [["accept", "application/json"], ["content-type", "application/json"],
    ["cookie", "__Host-oaw_login=fixture"], ["origin", "https://frontend.example"], ["x-openassetwatch-csrf", "fixture-token"]]);
  assert.equal(options.redirect, "error");
  assert.equal(options.cache, "no-store");
  assert.deepEqual(response.headers.getSetCookie(), cookies);
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("operator bridge rejects unlisted routes, methods, query strings and oversized bodies", async (t) => {
  const { GET, POST } = await import("../app/api/operator/[operation]/route.ts");
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({}));
  const params = operation => ({ params: Promise.resolve({ operation }) });
  assert.equal((await GET(new Request("http://localhost/api/operator/unknown"), params("unknown"))).status, 404);
  assert.equal((await GET(new Request("http://localhost/api/operator/login"), params("login"))).status, 404);
  assert.equal((await GET(new Request("http://localhost/api/operator/session?redirect=/admin"), params("session"))).status, 400);
  const oversized = new Request("http://localhost/api/operator/password", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current_password: "a".repeat(5000) }),
  });
  assert.equal((await POST(oversized, params("password"))).status, 413);
  assert.equal(fetch.mock.callCount(), 0);
});

test("operator logout accepts an empty request stream without forwarding a body", async (t) => {
  const { POST } = await import("../app/api/operator/[operation]/route.ts");
  const fetch = t.mock.method(globalThis, "fetch", async () => new Response(null, { status: 204 }));
  const result = await POST(new Request("http://localhost/api/operator/logout", {
    method: "POST", body: new Uint8Array(), headers: { "X-OpenAssetWatch-CSRF": "fixture-token" },
  }), { params: Promise.resolve({ operation: "logout" }) });
  assert.equal(result.status, 204);
  assert.equal(fetch.mock.calls[0].arguments[1].body, undefined);
});

test("session parsing uses the accepted payload and rejects ambiguous or incomplete grants", async () => {
  const { readOperatorSession, operatorSessionExpiry } = await import("../lib/operator-access.ts");
  const fixture = {
    account: { operator_id: `opr_${"3".repeat(32)}`, username: "operator", display_name: "Fixture operator", must_change_password: true },
    administrator: false, global_permissions: [], sites: [{ site_id: "north", name: "North", role: "reviewer", permissions: ["scope.read"] }],
    csrf_token: "fixture-token", authenticated_at: "2026-12-03T10:00:00Z", idle_expires_at: "2026-12-03T10:30:00Z", expires_at: "2026-12-03T18:00:00Z",
  };
  assert.deepEqual(readOperatorSession(fixture), fixture);
  assert.equal(operatorSessionExpiry(fixture), Date.parse(fixture.idle_expires_at));
  assert.equal(readOperatorSession({ ...fixture, sites: [...fixture.sites, ...fixture.sites] }), undefined);
  assert.equal(readOperatorSession({ ...fixture, idle_expires_at: "2026-12-03T10:30:00" }), undefined);
  assert.equal(readOperatorSession({ ...fixture, csrf_token: "" }), undefined);
});
