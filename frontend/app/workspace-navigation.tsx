"use client";

import Link from "next/link";
import { useId, useState } from "react";
import type { Scope } from "../lib/dashboard";
import { workspaceHref, workspaceSections } from "../lib/workspaces";

const sectionIcons: Record<string, string> = {
  inventory: "◇", findings: "⚑", exposure: "◎", work: "☷", insights: "▥", operations: "⌁", settings: "⚙",
};

export function WorkspaceNavigation({ scope, active, className, onNavigate }: {
  scope: Scope;
  active?: { section: string; tab: string };
  className: string;
  onNavigate?: () => void;
}) {
  const id = useId();
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  return <div className={`workspace-navigation-tree ${className}`}>
    {workspaceSections.map(section => {
      const currentSection = section.id === active?.section;
      const open = expanded[section.id] ?? currentSection;
      const sectionId = `${id}-${section.id}`;
      return <div className="workspace-navigation-section" key={section.id}>
        <button type="button" title={section.label} className="workspace-navigation-toggle" aria-controls={sectionId}
          aria-expanded={open} data-current-section={currentSection || undefined}
          onClick={() => setExpanded(previous => ({ ...previous, [section.id]: !open }))}>
          <span className="nav-icon" aria-hidden="true">{sectionIcons[section.id]}</span>
          <span>{section.label}</span><span className="workspace-navigation-chevron" aria-hidden="true">›</span>
        </button>
        <ul className="workspace-navigation-links" id={sectionId} hidden={!open}>
          {section.pages.map(page => <li key={page.id}>
            <Link href={workspaceHref(scope, section.id, page.id)} prefetch={false} title={page.label}
              aria-current={currentSection && active?.tab === page.id ? "page" : undefined} onClick={onNavigate}>
              {page.label}
            </Link>
          </li>)}
        </ul>
      </div>;
    })}
  </div>;
}
