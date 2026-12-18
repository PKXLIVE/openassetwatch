"use client";

import type { ModuleLink } from "../lib/operator-entry.ts";
import { createContext, useEffect, useState, type ReactNode } from "react";
import { createSessionMonitor } from "../lib/session-monitor.ts";
import { concealedAttribute, concealOperatorWorkspace, currentOperatorRoute, leaveOperatorSession, onOperatorSessionChange } from "./operator-session.ts";
import { readSession } from "./workspaces/operator-settings";

export const ModuleLinks = createContext<ModuleLink[]>([]);

// Keeps a rendered workspace bound to the authority the server entry gate admitted. Expiry, revocation, sign-out or
// sign-in in another tab, a changed grant and a page restored from the back-forward cache all conceal the workspace
// and end in a full reload through the gate. Reading the session does not extend its idle expiry.
export function SessionGuard({ authority, expiresIn, links = [], children }: { links?: ModuleLink[]; authority: string; expiresIn: number; children: ReactNode }) {
  const [leaving, setLeaving] = useState(false);

  useEffect(() => {
    const root = document.documentElement;
    let focused: HTMLElement | null = null;
    const monitor = createSessionMonitor({
      authority, expiresIn,
      read: signal => readSession(AbortSignal.any([signal, AbortSignal.timeout(5_000)])),
      route: currentOperatorRoute,
      now: () => Date.now(),
      setTimeout: (callback, ms) => window.setTimeout(callback, ms),
      clearTimeout: handle => window.clearTimeout(handle as number),
      // The attribute hides the document in the same task and the workspace stays mounted, so a confirmed check keeps
      // drafts and focus. Leaving removes the workspace markup and its in-flight reads before the document is replaced.
      conceal: () => {
        // A hidden document drops focus; remember it so a confirmed check returns the operator to the same control.
        if (!root.hasAttribute(concealedAttribute)) focused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        concealOperatorWorkspace();
      },
      reveal: () => {
        root.removeAttribute(concealedAttribute);
        if (focused?.isConnected && (document.activeElement === document.body || document.activeElement === null)) focused.focus({ preventScroll: true });
        focused = null;
      },
      leave: destination => { leaveOperatorSession(destination); setLeaving(true); },
    });
    const onPageHide = () => monitor.pageHide();
    const onPageShow = (event: PageTransitionEvent) => monitor.pageShow(event.persisted);
    // Returning to the foreground or a session change in another tab conceals first and reveals only on confirmation.
    const onVisible = () => { if (document.visibilityState === "visible") void monitor.check({ conceal: true }); };
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);
    document.addEventListener("visibilitychange", onVisible);
    const stopListening = onOperatorSessionChange(() => { void monitor.check({ conceal: true }); });
    return () => {
      monitor.stop();
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
      document.removeEventListener("visibilitychange", onVisible);
      stopListening();
    };
  }, [authority, expiresIn]);

  return leaving ? null : <ModuleLinks.Provider value={links}>{children}</ModuleLinks.Provider>;
}
