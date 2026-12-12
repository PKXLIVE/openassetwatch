"use client";

import { useRef, useState } from "react";
import type { Scope } from "../lib/dashboard";
import { DetailDrawer } from "./detail-drawer";
import { AdvisorQuery, type Conversation } from "./workspaces/advisor-query";

export function AdvisorLauncher({ scope }: { scope: Scope }) {
  const memory = useRef<Conversation | undefined>(undefined);
  const [open, setOpen] = useState(false);
  return <>
    <button type="button" className="shell-control" aria-haspopup="dialog"
      aria-expanded={open} onClick={() => setOpen(true)}>
      {scope.finding ? "Advisor for this finding" : "Advisor"}
    </button>
    {open && <DetailDrawer title="Advisor" eyebrow="Evidence review" closeLabel="Close Advisor"
      subtitle={scope.site ? "Site " + scope.site : "Select one site first"} close={() => setOpen(false)}>
      <AdvisorQuery memory={memory} scope={scope} />
    </DetailDrawer>}
  </>;
}
