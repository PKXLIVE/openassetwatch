"use client";

import Image from "next/image";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { dashboardUrl, type Scope } from "../lib/dashboard";
import type { SearchSource } from "../lib/search";
import { HeaderControls } from "./header-controls";
import { DetailDrawer } from "./detail-drawer";
import { WorkspaceNavigation } from "./workspace-navigation";

const navigation = [
  { view: "overview", label: "Overview", icon: "▦", quick: true },
  { view: "findings", label: "Findings", icon: "⚑" },
  { view: "assets", label: "Assets", icon: "◇" },
  { view: "sites", label: "Sites", icon: "◎" },
  { view: "collectors", label: "Collectors", icon: "⌁" },
  { view: "evidence", label: "Evidence", icon: "▤", quick: true },
] as const;

export function viewLabel(view: Scope["view"]) {
  return navigation.find((item) => item.view === view)?.label ?? "Overview";
}

export function AppShell({ view, site, snapshot, findingTotal, search, workspace, advisorFinding, children }: {
  view: Scope["view"];
  site: string;
  snapshot: string;
  findingTotal?: number;
  search: SearchSource;
  advisorFinding?: { site_id: string; finding_id: string };
  workspace?: { section: string; tab: string; title: string };
  children: ReactNode;
}) {
  const [compact, setCompact] = useState(false);
  const [navigationOpen, setNavigationOpen] = useState(false);
  const overview = dashboardUrl(search.scope, { view: "overview" });
  return <div className={compact ? "app-shell shell-compact" : "app-shell"}>
    <a className="skip-link" href="#main-content">Skip to content</a>
    <aside className="sidebar" aria-label="Workspace sidebar">
      <Link href={overview} prefetch={false} aria-label="OpenAssetWatch overview">
        <div className="brand">
          <Image src="/brand/openassetwatch-icon.png" alt="" width={36} height={36} />
          <span>OpenAssetWatch<small>Asset intelligence</small></span>
        </div>
      </Link>
      <nav id="workspace-navigation" className="nav" aria-label="Workspace">
        <div className="nav-group">
          <div className="nav-label">Workspace</div>
          {navigation.map(item => <Link key={item.view} className={"quick" in item ? undefined : "nav-rail-shortcut"}
            href={dashboardUrl(search.scope, { view: item.view })} prefetch={false}
            aria-current={!workspace && view === item.view ? "page" : undefined} aria-label={item.label} title={item.label}>
            <span className="nav-icon" aria-hidden="true">{item.icon}</span><span className="nav-text">{item.label}</span>
            {item.view === "findings" && findingTotal !== undefined && <span className="nav-count">{findingTotal.toLocaleString()}</span>}
          </Link>)}
        </div>
        <WorkspaceNavigation scope={search.scope} view={view} active={workspace} findingTotal={findingTotal} className="workspace-navigation-desktop" />
        <button className="workspace-navigation-trigger" type="button" aria-label="Open navigation" title="Open navigation"
          aria-haspopup="dialog" aria-expanded={navigationOpen} onClick={() => setNavigationOpen(true)}>
          <span className="nav-icon" aria-hidden="true">☰</span><span className="nav-text">Sections</span>
        </button>
      </nav>
      <div className="side-bottom"><span>Environment</span><strong>{site}</strong></div>
    </aside>
    <div className="shell-content">
      <header className="topbar" aria-label="Dashboard utilities">
        <div className="header-context">
          <button className="shell-control sidebar-size" type="button" aria-label="Compact sidebar" aria-pressed={compact}
            aria-controls="workspace-navigation" onClick={() => setCompact(!compact)}>☰</button>
          <div className="crumb">{site} <span aria-hidden="true">/</span> <strong>{workspace?.title ?? viewLabel(view)}</strong><span className="snapshot">{snapshot}</span></div>
        </div>
        <HeaderControls source={search} overviewUrl={overview} advisorFinding={advisorFinding} />
      </header>
      <main id="main-content" tabIndex={-1}>{children}</main>
    </div>
    {navigationOpen && <DetailDrawer title="Workspace sections" subtitle={site} eyebrow="Navigation" placement="start"
      closeLabel="Close navigation" close={() => setNavigationOpen(false)}>
      <nav aria-label="Workspace sections" className="nav workspace-navigation-drawer">
        <WorkspaceNavigation scope={search.scope} view={view} active={workspace} findingTotal={findingTotal} className="workspace-navigation-mobile"
          onNavigate={() => setNavigationOpen(false)} />
      </nav>
    </DetailDrawer>}
  </div>;
}
