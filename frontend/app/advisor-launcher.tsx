"use client";

import { useState } from "react";
import type { Scope } from "../lib/dashboard";
import { DetailDrawer } from "./detail-drawer";
import { AdvisorQuery } from "./workspaces/advisor-query";

export function AdvisorLauncher({ scope }: { scope: Scope }) {
  const [open, setOpen] = useState(false);
  return <>
    <button type="button" className="shell-control" aria-haspopup="dialog"
      aria-expanded={open} onClick={() => setOpen(true)}>
      {scope.finding ? "Ask Advisor about this finding" : "Advisor"}
    </button>
    {open && <DetailDrawer title="Advisor" eyebrow="Evidence review" closeLabel="Close Advisor"
      subtitle={scope.site ? "Site " + scope.site : "Select one site first"} close={() => setOpen(false)}>
      <AdvisorQuery scope={scope} />
    </DetailDrawer>}
  </>;
}
