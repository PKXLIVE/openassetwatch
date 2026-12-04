"use client";

import { useEffect, useState } from "react";
import { inventoryViewLimit, inventoryViewName, inventoryViewNameLimit, inventoryViewStorageKey, readInventoryViews, type InventoryView } from "../../lib/inventory-views";
import { workspaceFilterQuery } from "../../lib/workspace-filters";

export function InventoryViews({ site, source, filterQuery, restore }: {
  site: string;
  source: string;
  filterQuery: string;
  restore: (filters: string) => void;
}) {
  const storageKey = inventoryViewStorageKey(site, source);
  const [views, setViews] = useState<InventoryView[]>();
  const [storageUnavailable, setStorageUnavailable] = useState(false);
  const [selected, setSelected] = useState("");
  const [name, setName] = useState("");
  const [feedback, setFeedback] = useState("");
  const selectedView = views?.find(view => view.name === selected);

  useEffect(() => {
    const load = () => {
      try {
        setViews(readInventoryViews(window.localStorage.getItem(storageKey), source));
        setStorageUnavailable(false);
      } catch {
        setViews([]);
        setStorageUnavailable(true);
      }
    };
    const onStorage = (event: StorageEvent) => {
      if (event.key === null || event.key === storageKey) load();
    };
    load();
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [source, storageKey]);

  function updateView(action: "save" | "rename" | "remove") {
    const nextName = inventoryViewName(name);
    if (action !== "remove" && !nextName) {
      setFeedback("Enter a view name.");
      return;
    }
    try {
      // Read again before writing so changes already made in another tab are kept.
      const current = readInventoryViews(window.localStorage.getItem(storageKey), source);
      const existing = current.find(view => view.name === selected);
      if (action !== "save" && !existing) {
        setViews(current);
        setFeedback("This view is no longer available.");
        return;
      }
      if (action !== "remove" && current.some(view =>
        (action === "save" || view !== existing) && view.name.toLowerCase() === nextName.toLowerCase())) {
        setFeedback("A view with that name already exists.");
        return;
      }
      if (action === "save" && current.length >= inventoryViewLimit) {
        setFeedback("Remove a saved view before adding another.");
        return;
      }
      const next = action === "save" ? [...current, {
        name: nextName, filters: workspaceFilterQuery(source, new URLSearchParams(filterQuery)),
      }] : action === "rename"
        ? current.map(view => view === existing ? { ...view, name: nextName } : view)
        : current.filter(view => view !== existing);
      window.localStorage.setItem(storageKey, JSON.stringify(next));
      setViews(next);
      setSelected(action === "remove" ? "" : nextName);
      setName(action === "remove" ? "" : nextName);
      setFeedback({ save: "View saved.", rename: "View renamed.", remove: "View removed." }[action]);
    } catch {
      setFeedback("Could not update saved views in this browser.");
    }
  }

  return <details className="workspace-inventory-views">
    <summary>Saved views</summary>
    {storageUnavailable ? <p className="muted" role="status">Saved views are unavailable in this browser.</p> : <>
      {views?.length === 0 && <p className="muted">No saved views for this site scope.</p>}
      <div className="workspace-controls">
        <label><span>Saved view</span>
          <select disabled={!views?.length} value={selectedView?.name ?? ""} onChange={event => {
            setSelected(event.currentTarget.value);
            setName(event.currentTarget.value);
            setFeedback("");
          }}>
            <option value="">Select a view</option>
            {views?.map(view => <option key={view.name}>{view.name}</option>)}
          </select>
        </label>
        <button className="shell-control workspace-button" type="button" disabled={!selectedView} onClick={() => {
          if (selectedView) restore(selectedView.filters);
          setFeedback("View restored.");
        }}>Restore view</button>
        <button className="shell-control workspace-button" type="button" disabled={!selectedView}
          onClick={() => updateView("remove")}>Remove view</button>
      </div>
      <form className="workspace-controls" onSubmit={event => { event.preventDefault(); updateView("save"); }}>
        <label><span>View name</span>
          <input maxLength={inventoryViewNameLimit} value={name} onChange={event => setName(event.currentTarget.value)} />
        </label>
        <button className="shell-control workspace-button" type="submit" disabled={!views}>Save current filters</button>
        <button className="shell-control workspace-button" type="button" disabled={!selectedView}
          onClick={() => updateView("rename")}>Rename view</button>
      </form>
      <p className="muted" role="status">{feedback}</p>
    </>}
  </details>;
}
