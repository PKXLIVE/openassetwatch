"use client";

import { useEffect, useId, useMemo, useState, type KeyboardEvent } from "react";
import {
  completionLabel, maxPrefix, moveActive, readValuesReply, readValuesRequest, valuesFieldsFor, valuesProxyPath, type ValueOption, type ValuesRequest,
} from "../../lib/scoped-query-values.ts";
import { operatorAuthority } from "../../lib/session-monitor.ts";
import { workspaceFilterAccepts } from "../../lib/workspace-filters.ts";
import { readSession } from "../workspaces/operator-settings";

// Filter box with value suggestions (EXPERIMENTAL). The workbench findings and inventory asset lists place one beside
// each typed filter through WorkspaceValueFilters below. For a free-text filter only an offered stored value is chosen.
// Suggestions and counts come from the same-origin proxy for every change: nothing is kept between requests, so a
// revoked grant shows on the next request. Values are rendered as text only.
type State = { kind: "idle" | "ready" | "denied" | "unavailable"; options: ValueOption[]; counted: boolean; truncated: boolean; active: number };
const idle: State = { kind: "idle", options: [], counted: true, truncated: false, active: -1 };

export function FilterCompletion({ authorityKey, entity, field, label, filters, onSelect }: {
  // Caller changes this opaque key when the active site or session authority changes.
  authorityKey: string;
  entity: string;
  field: string;
  label: string;
  filters: Record<string, string>;
  onSelect: (value: string) => void;
}) {
  const listId = useId();
  const filterKey = JSON.stringify(Object.entries(filters).sort());
  const scope = useMemo(() => ({ entity, field, authorityKey, filterKey }), [entity, field, authorityKey, filterKey]);
  const [input, setInput] = useState({ scope, text: "" });
  const text = input.scope === scope ? input.text : "";
  const [opening, setOpening] = useState<object | null>(null);
  const [result, setResult] = useState<{ request: ValuesRequest; state: State }>();
  const request = useMemo(() => {
    if (!opening) return null;
    const params = new URLSearchParams(JSON.parse(scope.filterKey) as [string, string][]);
    params.set("entity", scope.entity);
    params.set("field", scope.field);
    params.set("prefix", text.normalize("NFC").trim().slice(0, maxPrefix));
    params.delete("limit");
    return readValuesRequest(params) ?? null;
  }, [scope, opening, text]);
  const state = result?.request === request ? result.state : idle;
  const { active } = state;
  const open = opening !== null;

  useEffect(() => {
    if (!request) return;
    const controller = new AbortController();
    const show = (next: State) => {
      if (!controller.signal.aborted) setResult({ request, state: next });
    };
    const timer = window.setTimeout(async () => {
      try {
        const response = await fetch(valuesProxyPath(request), { cache: "no-store", credentials: "same-origin", signal: controller.signal });
        if (response.status === 401 || response.status === 403 || response.status === 404) {
          show({ ...idle, kind: "denied" });
          return;
        }
        const answer = response.ok ? readValuesReply(await response.json(), request) : undefined;
        show(answer ? { kind: "ready", options: answer.values, counted: answer.counted, truncated: answer.truncated, active: -1 }
          : { ...idle, kind: "unavailable" });
      } catch {
        show({ ...idle, kind: "unavailable" });
      }
    }, 200);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [request]);

  function choose(option: ValueOption) {
    if (state.kind !== "ready" || !state.options.includes(option)) return;
    setInput({ scope, text: option.value });
    setOpening(null);
    onSelect(option.value);
  }

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "Escape") {
      setOpening(null);
      return;
    }
    if (event.key === "Enter" && open && active >= 0 && state.options[active]) {
      event.preventDefault();
      choose(state.options[active]);
      return;
    }
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key) && open) {
      event.preventDefault();
      setResult(current => current && current.request === request ? {
        request: current.request, state: { ...current.state, active: moveActive(current.state.active, current.state.options.length, event.key) },
      } : current);
    } else if (event.key === "ArrowDown") {
      setOpening({});
    }
  }

  const expanded = open && state.kind === "ready" && state.options.length > 0;
  return <div className="workspace-filter-completion">
    <label htmlFor={`${listId}-input`}>{label}</label>
    <input id={`${listId}-input`} type="text" role="combobox" autoComplete="off" spellCheck={false} maxLength={maxPrefix}
      aria-autocomplete="list" aria-expanded={expanded} aria-controls={listId}
      aria-activedescendant={expanded && active >= 0 ? `${listId}-${active}` : undefined}
      value={text} onChange={event => { setInput({ scope, text: event.target.value }); setOpening({}); }}
      onFocus={() => setOpening({})} onBlur={() => setOpening(null)} onKeyDown={onKeyDown} />
    <ul id={listId} role="listbox" aria-label={`${label} values`} hidden={!expanded}>
      {state.options.map((option, index) => <li key={option.value} id={`${listId}-${index}`} role="option" aria-selected={index === active}
        onMouseDown={event => { event.preventDefault(); choose(option); }} aria-label={completionLabel(option)}>
        <bdi>{option.value}</bdi>{option.count === null ? null : <span> ({option.count})</span>}</li>)}
    </ul>
    <p className="muted" aria-live="polite">
      {state.kind === "denied" ? "You cannot see values for this filter."
        : state.kind === "unavailable" ? "Filter values are unavailable."
        : state.kind === "ready" && !state.counted ? (state.options.length
          ? "Counts took too long; showing the allowed values without counts." : "Counts took too long; type more to narrow.")
        : state.kind === "ready" && !state.options.length ? "No matching values in the sites you can read."
        : state.kind === "ready" && state.truncated ? "More values exist; type to narrow them." : ""}
    </p>
  </div>;
}

// Workspace lists whose typed filters the value read counts exactly as the list filters them, and the entity it reads.
// Inventory: GET /api/v1/control-tower/assets applies the value read's own inventory filters, sites and verified-site rule.
const completedLists = new Map<string, string>([["findings-list", "findings"], ["workspace-assets", "inventory"]]);

type TypedFilter = { key: string; label: string; values: readonly string[]; text?: true };
type ValueFilter = { entity: string; field: string; label: string; typed: TypedFilter; filters: Record<string, string> };

// One completion per typed filter the value read can count, filtered by the list's other canonical filters and site.
// While a typed filter the value read cannot apply is set, every count would be unfounded, so nothing is offered.
export function valueFilterPlan(source: string, typed: readonly TypedFilter[], current: URLSearchParams, site: string): ValueFilter[] {
  const entity = completedLists.get(source);
  if (!entity) return [];
  const readable = new Set(valuesFieldsFor(entity).map(spec => spec.key));
  const set = typed.filter(filter => workspaceFilterAccepts(filter, current.get(filter.key) ?? ""));
  if (set.some(filter => !readable.has(filter.key))) return [];
  return typed.filter(filter => readable.has(filter.key)).map(filter => {
    const filters: Record<string, string> = site ? { site_id: site } : {};
    for (const other of set) if (other.key !== filter.key) filters[other.key] = current.get(other.key) ?? "";
    return { entity, field: filter.key, label: filter.label, typed: filter, filters };
  });
}

// Value completion for a workspace list's typed filters. It renders only for an active session, keyed by the same
// authority the session guard admits, and a selection reaches the list only as one of the filter's typed values.
export function WorkspaceValueFilters({ source, typed, current, site, onSelect }: {
  source: string;
  typed: readonly TypedFilter[];
  current: URLSearchParams;
  site: string;
  onSelect: (key: string, value: string) => void;
}) {
  const [authority, setAuthority] = useState<string | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    readSession(controller.signal).then(state => {
      if (!controller.signal.aborted) setAuthority(state.kind === "active" ? operatorAuthority(state.session) : null);
    }, () => undefined);
    return () => controller.abort();
  }, []);
  const plan = valueFilterPlan(source, typed, current, site);
  if (authority === null || !plan.length) return null;
  return <div className="workspace-value-filters" style={{ display: "contents" }}>
    {plan.map(filter => <FilterCompletion key={filter.field} authorityKey={authority} entity={filter.entity} field={filter.field}
      label={`Find ${filter.label.toLowerCase()}`} filters={filter.filters}
      onSelect={value => { if (workspaceFilterAccepts(filter.typed, value)) onSelect(filter.field, value); }} />)}
  </div>;
}
