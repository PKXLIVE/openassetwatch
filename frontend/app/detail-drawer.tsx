"use client";

import { useEffect, useId, useRef, type ReactNode } from "react";

export function DetailDrawer({ title, subtitle, children, close, headingId, eyebrow = "Overview details", placement, closeLabel = "Close details" }: {
  title: string; subtitle: string; children: ReactNode; close: () => void; headingId?: string; eyebrow?: string; placement?: "start"; closeLabel?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const generatedId = useId();
  const titleId = headingId ?? generatedId;
  useEffect(() => {
    const dialog = ref.current;
    // Let showModal focus its first control after remembering the launch point.
    const trigger = document.activeElement;
    if (dialog && !dialog.open) dialog.showModal();
    return () => {
      dialog?.close();
      if (trigger instanceof HTMLElement && trigger.isConnected) trigger.focus({ preventScroll: true });
    };
  }, []);

  return <dialog ref={ref} className={placement === "start" ? "drawer drawer-start" : "drawer"} aria-labelledby={titleId} onCancel={(event) => { event.preventDefault(); close(); }}
    onClick={(event) => { if (event.target === event.currentTarget) close(); }}>
    <div className="drawer-content">
      <div className="drawer-top"><span>{eyebrow}</span><button type="button" className="quiet-button" aria-label={closeLabel} onClick={close}>×</button></div>
      <h2 id={titleId}>{title}</h2><p className="muted">{subtitle}</p>
      {children}
    </div>
  </dialog>;
}
