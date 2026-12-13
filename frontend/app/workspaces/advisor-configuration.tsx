"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { readSession } from "./operator-settings";
import { advisorAuthorityKey } from "../../lib/advisor";

type Policy = { provider: "demo" | "openai-compatible"; model: string | null; revision: number };
const endpoint = "/api/operator/advisor-configuration";

export function AdvisorConfiguration() {
  const [policy, setPolicy] = useState<Policy>();
  const [message, setMessage] = useState("Checking administrator access...");
  const [saving, setSaving] = useState(false);
  const authority = useRef("");
  const pending = useRef(false);

  useEffect(() => {
    const abort = new AbortController();
    const { signal } = abort;
    async function load() {
      const session = await readSession(signal);
      if (signal.aborted) return;
      if (session?.kind !== "active" || !session.session.administrator ||
          !session.session.global_permissions.includes("operators.manage")) {
        setMessage("Administrator access required.");
        return;
      }
      authority.current = advisorAuthorityKey(session.session);
      const response = await fetch(endpoint, { signal, cache: "no-store", redirect: "error" });
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (!signal.aborted) {
        setPolicy(data);
        setMessage("");
      }
    }
    load().catch(() => { if (!signal.aborted) setMessage("Unable to load Advisor settings. Reload to retry."); });
    return () => abort.abort();
  }, []);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!policy || pending.current) return;
    pending.current = true;
    setSaving(true);
    setMessage("Saving...");
    try {
      const state = await readSession();
      if (state?.kind !== "active" || !state.session.administrator ||
          authority.current !== advisorAuthorityKey(state.session)) {
        setPolicy(undefined);
        setMessage("Your session changed. Reload to check administrator access.");
        return;
      }
      const response = await fetch(endpoint, {
        method: "POST", redirect: "error", cache: "no-store",
        headers: { "Content-Type": "application/json", "X-OpenAssetWatch-CSRF": state.session.csrf_token },
        body: JSON.stringify(policy),
      });
      if (response.ok) {
        setPolicy(await response.json());
        setMessage("Advisor configuration saved for all sites.");
      } else if (response.status === 409) {
        setMessage("Settings changed in another session. Reload before saving.");
      } else if ([401, 403].includes(response.status)) {
        setPolicy(undefined);
        setMessage("Sign in again with an administrator account to save changes.");
      } else {
        setMessage("Unable to save. Check the local endpoint and model qualification.");
      }
    } catch {
      setMessage("Save status unknown. Reload to check the current configuration.");
    } finally {
      pending.current = false;
      setSaving(false);
    }
  }

  return <section className="panel panel-pad" aria-labelledby="advisor-configuration">
    <h2 id="advisor-configuration">Advisor Configuration</h2>
    {policy && <form className="workspace-draft-form" onSubmit={save}>
      <label>Provider
        <select disabled={saving} value={policy.provider} onChange={event => {
          const local = event.currentTarget.value === "openai-compatible";
          setPolicy({ ...policy, provider: local ? "openai-compatible" : "demo", model: local ? "" : null });
          setMessage("");
        }}>
          <option value="demo">Deterministic local</option>
          <option value="openai-compatible">Qualified local model</option>
        </select>
      </label>
      {policy.provider === "openai-compatible" && <label>Model
        <input required maxLength={128} disabled={saving} value={policy.model ?? ""}
          onChange={event => { setPolicy({ ...policy, model: event.currentTarget.value }); setMessage(""); }} />
      </label>}
      <p>Applies to all sites. The server verifies the local model and manages credentials. Hosted access is disabled.</p>
      <button className="shell-control" disabled={saving}>Save configuration</button>
    </form>}
    <p role="status">{message}</p>
  </section>;
}
