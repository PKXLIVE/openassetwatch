import Link from "next/link";
import { useId } from "react";
import { advisorEvidenceHref, confirmAdvisorReading, type AdvisorEvidenceItem, type AdvisorReading, type AdvisorResponse } from "../lib/advisor.ts";
import type { Scope } from "../lib/dashboard.ts";

// Presentation for one validated Advisor answer. It renders only a reading that readAdvisorResponse accepted for
// the site selected now, keeps recorded evidence apart from the generated interpretation, and performs no actions.

const utc = (value: string) => {
  const date = new Date(value);
  return <time dateTime={date.toISOString()}>{date.toISOString().slice(0, 16).replace("T", " ")} UTC</time>;
};
const dataStates: Record<AdvisorResponse["data_state"], string> = { live: "Live data", cached: "Cached data", demonstration: "Demonstration data" };
const authorities: Record<NonNullable<AdvisorEvidenceItem["authority"]>, string> = { "deterministic-engine": "Deterministic engine", "normalized-evidence": "Normalized evidence" };
const sourceAuthorities: Record<NonNullable<AdvisorEvidenceItem["source_authority"]>, string> = { "authenticated-endpoint": "authenticated endpoint", "untrusted-legacy": "untrusted legacy source" };

export function providerLabel({ mode, provider }: AdvisorResponse) {
  if (mode === "demo") return "Deterministic demo mode · no language model";
  if (mode === "local") return `Local model · ${provider}`;
  return `External provider · ${provider} · evidence left this deployment`;
}

function EvidenceEntry({ item, scope }: { item: AdvisorEvidenceItem; scope: Scope }) {
  const href = advisorEvidenceHref(scope, item);
  const authority = authorities[item.authority ?? "normalized-evidence"] + (item.source_authority ? ` · ${sourceAuthorities[item.source_authority]}` : "");
  return <li>
    <p className="advisor-evidence-head"><strong>{item.evidence_type.replace(/[-_]/g, " ")}</strong><span className="workspace-status">{authority}</span></p>
    <p>{item.summary}</p>
    <p className="muted">{item.source} · {item.freshness} · {item.observed_at ? <>Observed {utc(item.observed_at)}</> : "Observation time unknown"}{item.site_id ? ` · Site ${item.site_id}` : ""}</p>
    {href && <Link className="text-link" href={href} prefetch={false}>{item.finding_id ? `Open finding ${item.finding_id}` : `Open asset ${item.asset_id}`}</Link>}
  </li>;
}

const rejections: Record<Extract<AdvisorReading, { kind: "rejected" }>["reason"], string> = {
  "no-site": "The Advisor answer was not shown because no single site is selected.",
  "out-of-scope": "The Advisor answer was not shown because it referenced evidence outside the selected site scope.",
  "unbound-evidence": "The Advisor answer was not shown because it referenced evidence that is not bound to the selected site.",
  invalid: "The Advisor answer was not shown because it did not match the Advisor response contract.",
};

export function AdvisorAnswer({ reading, scope }: { reading: AdvisorReading; scope: Scope }) {
  const heading = useId();
  // The view does not trust its caller: the reading is checked again against the scope selected now.
  const confirmed = confirmAdvisorReading(reading, scope);
  if (confirmed.kind === "rejected") {
    return <div className="message advisor-rejected" role="status">{rejections[confirmed.reason] ?? rejections.invalid}</div>;
  }
  const { response } = confirmed;
  return <section className="panel panel-pad advisor-answer" aria-labelledby={heading}>
    <div className="panel-head">
      <div>
        <p className="eyebrow">OpenAssetWatch Advisor</p>
        <h2 id={heading}>Advisory answer</h2>
        <p>{response.data_as_of ? <>Data as of {utc(response.data_as_of)}</> : "Data time unknown"} · Run {response.run_id}</p>
      </div>
      <p className="advisor-badges"><span className="status-pill">{dataStates[response.data_state]}</span><span className="status-pill">{providerLabel(response)}</span></p>
    </div>
    <section className="advisor-part">
      <h3>Deterministic facts</h3>
      <p className="muted">Recorded evidence. Findings, scores and decisions come from the deterministic findings and risk engine.</p>
      {response.evidence.length ? <ul className="advisor-evidence">{response.evidence.map(item => <EvidenceEntry key={item.evidence_id} item={item} scope={scope} />)}</ul>
        : <p>No supporting evidence was returned.</p>}
    </section>
    <section className="advisor-part advisor-interpretation">
      <h3>Advisor interpretation</h3>
      <p className="muted">Advisory only. This explanation is generated from the evidence above and is not authoritative.</p>
      <p>{response.answer}</p>
      <p className="muted">Confidence {Math.round(response.confidence * 100)}%</p>
    </section>
    <section className="advisor-part">
      <h3>For human review</h3>
      <p className="muted">Recommendations are not applied automatically. An operator decides and approves any action.</p>
      {response.recommended_actions.length ? <ol>{response.recommended_actions.map((action, index) => <li key={index}>{action}</li>)}</ol> : <p>No recommendations were returned.</p>}
    </section>
    {response.warnings.length > 0 && <section className="advisor-part"><h3>Warnings</h3><ul>{response.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul></section>}
    {response.limitations.length > 0 && <section className="advisor-part"><h3>Limitations</h3><ul>{response.limitations.map((limit, index) => <li key={index}>{limit}</li>)}</ul></section>}
    <p className="muted advisor-meta">Tools used: {response.tools_used.length ? response.tools_used.join(", ") : "none"}</p>
  </section>;
}
