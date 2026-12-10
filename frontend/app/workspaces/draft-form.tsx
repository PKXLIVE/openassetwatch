"use client";

import { useId, useState } from "react";
import type { WorkspacePage } from "../../lib/workspaces";
import { checkWorkflowDraft, type WorkflowDraft } from "../../lib/workflow-drafts";

export function DraftForm({ draft, operation }: {
  draft: WorkflowDraft; operation: NonNullable<WorkspacePage["blocked"]>;
}) {
  const reason = useId();
  const [values, setValues] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ error?: string }>();
  const edited = Object.values(values).some(Boolean);

  return <details className="workspace-draft">
    <summary>Prepare a draft</summary>
    <p className="muted">Draft input stays on this page.</p>
    <form className="workspace-draft-form" noValidate onSubmit={event => {
      event.preventDefault();
      setFeedback({ error: checkWorkflowDraft(draft, values) });
    }}>
      {draft.fields.map(field => {
        const binding = {
          name: field.key,
          value: values[field.key] ?? "",
          required: !field.optional,
          onChange: (event: { currentTarget: { value: string } }) => {
            const value = event.currentTarget.value;
            setValues(previous => ({ ...previous, [field.key]: value }));
            setFeedback(undefined);
          },
        };
        return <label key={field.key}>
          <span>{field.label}{field.optional ? " (optional)" : ""}</span>
          {field.control === "select" ? <select {...binding}>
            <option value="">Choose</option>
            {field.options?.map(value => <option key={value} value={value}>{value.replaceAll("_", " ").replaceAll("-", " ")}</option>)}
          </select> : field.control === "textarea" ? <textarea {...binding} rows={3} maxLength={field.maximum} />
            : <input {...binding} type={field.control === "date" ? "date" : "text"}
              inputMode={field.control === "port" ? "numeric" : undefined} maxLength={field.maximum} />}
        </label>;
      })}
      <div className="workspace-controls">
        <button type="submit" className="shell-control workspace-button">Check draft</button>
        <button type="button" className="shell-control workspace-button" disabled={!edited && !feedback}
          onClick={() => { setValues({}); setFeedback(undefined); }}>Reset draft</button>
      </div>
      {feedback && <p role={feedback.error ? "alert" : "status"}>{feedback.error ?? "Draft fields are complete."}</p>}
      <div className="workspace-unavailable">
        <button disabled type="button" className="shell-control workspace-button" aria-describedby={reason}>{operation.action}</button>
        <p id={reason} className="muted">{operation.reason}</p>
      </div>
    </form>
  </details>;
}
