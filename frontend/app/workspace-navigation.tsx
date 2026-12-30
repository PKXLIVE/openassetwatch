"use client";

import Link from "next/link";
import { ModuleLinks } from "./session-guard";
import { useContext, useId, useState } from "react";
import { dashboardUrl, type Scope } from "../lib/dashboard";
import { licensePolicyHref } from "../lib/license-policy";
import { myWorkHref } from "../lib/my-work";
import { suppressionReviewHref } from "../lib/suppression-review";
import { webMonitoringHref } from "../lib/web-monitoring";
import { routerConnectorsHref } from "../lib/router-connectors";
import { sectionRoutes, sourceRetirementHref, workspaceHref, workspaceSections } from "../lib/workspaces";

const sectionIcons: Record<string, string> = {
  inventory: "◇", findings: "⚑", exposure: "◎", work: "☷", insights: "▥", operations: "⌁", settings: "⚙",
};

const dashboardLinks: Record<string, readonly { label: string; view: Scope["view"] }[]> = {
  inventory: [{ label: "Asset overview", view: "assets" }, { label: "Sites", view: "sites" }, { label: "Collector health", view: "collectors" }],
  findings: [{ label: "Finding overview", view: "findings" }],
};

// Protected pages outside the workspace sections. My Work is the signed-in operator's own assigned work.
const pageLinks: Record<string, readonly { label: string; href: (scope: Scope) => string }[]> = {
  work: [{ label: "My Work", href: scope => myWorkHref(scope.site) }],
};

export function WorkspaceNavigation({ scope, view, active, findingTotal, className, onNavigate }: {
  scope: Scope;
  view: Scope["view"];
  active?: { section: string; tab: string };
  findingTotal?: number;
  className: string;
  onNavigate?: () => void;
}) {
  const id = useId();
  const links = useContext(ModuleLinks);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  // Source retirement acts on one exact site, so its entry appears only once a site is selected.
  const retirementHref = sourceRetirementHref(scope.site);
  // Suppression review is reviewed per site, so it is offered only once one site is selected.
  const reviewHref = scope.site ? suppressionReviewHref(scope.site) : undefined;

  return <div className={`workspace-navigation-tree ${className}`}>
    {workspaceSections.map(section => {
      const shortcuts = dashboardLinks[section.id] ?? [];
      const activeShortcut = active ? undefined : shortcuts.find(link => link.view === view)?.view;
      const currentSection = section.id === active?.section || activeShortcut !== undefined;
      const open = expanded[section.id] ?? currentSection;
      const sectionId = `${id}-${section.id}`;
      return <div className="workspace-navigation-section" key={section.id}>
        <button type="button" title={section.label} className="workspace-navigation-toggle" aria-controls={sectionId}
          aria-expanded={open} data-current-section={currentSection || undefined}
          onClick={() => setExpanded(previous => ({ ...previous, [section.id]: !open }))}>
          <span className="nav-icon" aria-hidden="true">{sectionIcons[section.id]}</span>
          <span>{section.label}</span>
          {section.id === "findings" && findingTotal !== undefined && <span className="nav-count">{findingTotal.toLocaleString()}</span>}
          <span className="workspace-navigation-chevron" aria-hidden="true">›</span>
        </button>
        <ul className="workspace-navigation-links" id={sectionId} hidden={!open}>
          {section.pages.map(page => <li key={page.id}>
            <Link href={workspaceHref(scope, section.id, page.id)} prefetch={false} title={page.label}
              aria-current={currentSection && active?.tab === page.id ? "page" : undefined} onNavigate={onNavigate}>
              {page.label}
            </Link>
          </li>)}
          {(pageLinks[section.id] ?? []).map(link => <li key={link.label}>
            <Link href={link.href(scope)} prefetch={false} title={link.label} onNavigate={onNavigate}>{link.label}</Link>
          </li>)}
          {links.filter(link => link.section === section.id).map(link => <li key={link.href}>
            <Link href={link.href} prefetch={false} onNavigate={onNavigate}>{link.label}</Link>
          </li>)}
          {sectionRoutes(section.id, scope).map(route => <li key={route.id}>
            <Link href={route.href} prefetch={false} title={route.label} onNavigate={onNavigate}>{route.label}</Link>
          </li>)}
          {shortcuts.map(link => <li key={link.view}>
            <Link href={dashboardUrl(scope, { view: link.view })} prefetch={false} title={link.label}
              aria-current={activeShortcut === link.view ? "page" : undefined} onNavigate={onNavigate}>{link.label}</Link>
          </li>)}
          {section.id === "operations" && retirementHref && <li>
            <Link href={retirementHref} prefetch={false} title="Source retirement" onNavigate={onNavigate}>Source retirement</Link>
          </li>}
          {section.id === "findings" && reviewHref && <li>
            <Link href={reviewHref} prefetch={false} title="Suppression review" onNavigate={onNavigate}>Suppression review</Link>
          </li>}
          {/* EXPERIMENTAL. Keeps the selected site; the page's entry gate refuses a site the session was not granted. */}
          {section.id === "findings" && <li>
            <Link href={licensePolicyHref(scope.site)} prefetch={false} title="License policy" onNavigate={onNavigate}>
              License policy
            </Link>
          </li>}
          {section.id === "inventory" && <li>
            <Link href={routerConnectorsHref(scope.site)} prefetch={false} title="Router connectors (experimental)"
              onNavigate={onNavigate}>Router connectors (experimental)</Link>
          </li>}
          {section.id === "exposure" && <li>
            <Link href={webMonitoringHref(scope.site)} prefetch={false} title="Web monitoring (experimental)"
              onNavigate={onNavigate}>Web monitoring (experimental)</Link>
          </li>}
        </ul>
      </div>;
    })}
  </div>;
}
