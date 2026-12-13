"use client";

import { operatorDeparture, purgeOperatorStorage } from "../lib/operator-entry.ts";

const channelName = "openassetwatch.operator-session";
export const concealedAttribute = "data-operator-concealed";

export async function postOperator(operation: "login" | "logout" | "password", csrf: string, fields?: Record<string, string>) {
  const headers = new Headers({ "X-OpenAssetWatch-CSRF": csrf });
  if (fields) headers.set("Content-Type", "application/json");
  return fetch(`/api/operator/${operation}`, { method: "POST", headers, body: fields ? JSON.stringify(fields) : undefined,
    cache: "no-store", redirect: "error" });
}

// Hides the whole document in the same task; nothing of the workspace paints again on this document.
export function concealOperatorWorkspace() {
  document.documentElement.setAttribute(concealedAttribute, "");
}

// Leaves the workspace by a full document navigation: React state, the client router cache and any in-flight reads
// are discarded with the page, and the server entry gate decides what the next document shows.
// The first departure wins: this document's own announcement, or a later check, never redirects a page already leaving.
let leaving = false;
if (typeof window !== "undefined") window.addEventListener("pageshow", event => { if (event.persisted) leaving = false; });

export function leaveOperatorSession(destination: string) {
  concealOperatorWorkspace();
  if (leaving) return;
  leaving = true;
  try { purgeOperatorStorage(window.localStorage); } catch { /* storage may be unavailable */ }
  try { purgeOperatorStorage(window.sessionStorage); } catch { /* storage may be unavailable */ }
  announceOperatorSessionChange();
  const departure = operatorDeparture(window.location.href, destination);
  if (departure.kind === "replace") window.location.replace(departure.url);
  else {
    window.history.replaceState(null, "", departure.url);
    window.location.reload();
  }
}

export function announceOperatorSessionChange() {
  try {
    const channel = new BroadcastChannel(channelName);
    channel.postMessage("changed");
    channel.close();
  } catch { /* other tabs fall back to their own checks */ }
}

export function onOperatorSessionChange(listener: () => void) {
  try {
    const channel = new BroadcastChannel(channelName);
    channel.onmessage = () => { if (!leaving) listener(); };
    return () => channel.close();
  } catch {
    return () => undefined;
  }
}

export function currentOperatorRoute() {
  const { pathname, search, hash } = window.location;
  return pathname + search + hash;
}
