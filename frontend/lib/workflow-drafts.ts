type Field = {
  key: string;
  label: string;
  control: "text" | "textarea" | "select" | "date" | "port";
  options?: readonly string[];
  minimum?: number;
  maximum?: number;
  optional?: true;
};

export type WorkflowDraft = { fields: Field[]; record?: true };

export const workflowDrafts: Readonly<Record<string, WorkflowDraft>> = {
  scope: { fields: [
    { key: "scope_type", label: "Scope type", control: "select", options: ["root-domain", "fqdn", "public-ip", "cidr", "asn"] },
    { key: "scope_value", label: "Scope value", control: "text", maximum: 300 },
    { key: "reason", label: "Reason", control: "textarea", maximum: 500 },
  ] },
  exposure: { fields: [
    { key: "asset_id", label: "Asset ID", control: "text", maximum: 160 },
    { key: "protocol", label: "Protocol", control: "select", options: ["tcp", "udp", "sctp"] },
    { key: "port", label: "Port", control: "port" },
  ] },
  findings: { record: true, fields: [
    { key: "reason", label: "Review note", control: "textarea", maximum: 500 },
  ] },
  "work-items": { record: true, fields: [
    { key: "status", label: "Work status", control: "select", options: ["open", "in_progress", "blocked", "done", "cancelled"] },
    { key: "note", label: "Change note", control: "textarea", maximum: 500, optional: true },
  ] },
  verification: { record: true, fields: [
    { key: "baseline_evidence_id", label: "Baseline evidence ID", control: "text", maximum: 160 },
    { key: "followup_evidence_id", label: "Follow-up evidence ID", control: "text", maximum: 160 },
    { key: "note", label: "Verification note", control: "textarea", maximum: 500 },
  ] },
  reports: { fields: [
    { key: "start", label: "Start date", control: "date" },
    { key: "end", label: "End date", control: "date" },
    { key: "format", label: "Format", control: "select", options: ["csv"] },
  ] },
  advisor: { fields: [
    { key: "question", label: "Question", control: "textarea", minimum: 3, maximum: 500 },
  ] },
};

export function checkWorkflowDraft(draft: WorkflowDraft, values: Record<string, string | undefined>) {
  for (const field of draft.fields) {
    const value = values[field.key]?.trim() ?? "";
    if (!value) {
      if (field.optional) continue;
      return `Enter ${field.label}.`;
    }
    if (field.minimum && value.length < field.minimum) return `Enter at least ${field.minimum} characters for ${field.label}.`;
    if (field.maximum && value.length > field.maximum) return `${field.label} must be at most ${field.maximum} characters.`;
    if (field.options && !field.options.includes(value)) return `Choose a valid ${field.label}.`;
    if (field.control === "port" && (!/^[1-9]\d{0,4}$/.test(value) || Number(value) > 65_535)) {
      return "Enter a port from 1 to 65535.";
    }
    if (field.control === "date") {
      const date = new Date(value + "T00:00:00.000Z");
      if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || !Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
        return `Enter a valid ${field.label}.`;
      }
    }
  }
  if (values.start && values.end && values.start > values.end) return "End date must be on or after start date.";
}
