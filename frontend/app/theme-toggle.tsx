"use client";

import { useId, useSyncExternalStore } from "react";
import { darkThemeQuery, readThemePreference, resolveTheme, themeStorageKey, type ThemePreference } from "../lib/theme";

// The document element is the single source of truth. The head script sets both
// attributes before first paint, so the selector state never depends on storage.
function subscribeToPreference(onChange: () => void) {
  const root = document.documentElement;
  const system = window.matchMedia(darkThemeQuery);
  const observer = new MutationObserver(onChange);
  observer.observe(root, { attributes: true, attributeFilter: ["data-theme", "data-theme-preference"] });

  function followSystem() {
    if (currentPreference() === "system") root.dataset.theme = system.matches ? "dark" : "light";
  }

  system.addEventListener("change", followSystem);
  return () => {
    observer.disconnect();
    system.removeEventListener("change", followSystem);
  };
}

function currentPreference(): ThemePreference {
  return readThemePreference(document.documentElement.dataset.themePreference);
}

function choosePreference(preference: ThemePreference) {
  const root = document.documentElement;
  root.dataset.themePreference = preference;
  root.dataset.theme = resolveTheme(preference, window.matchMedia(darkThemeQuery).matches);
  try {
    localStorage.setItem(themeStorageKey, preference);
  } catch {
    // The choice still applies to the open dashboard.
  }
}

function Sun() {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2.5v3m0 13v3M2.5 12h3m13 0h3M5.3 5.3l2.1 2.1m9.2 9.2 2.1 2.1m0-13.4-2.1 2.1m-9.2 9.2-2.1 2.1" />
  </svg>;
}

function Moon() {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12.6 3.2A8.7 8.7 0 1 0 20.8 16a8.1 8.1 0 0 1-8.2-12.8Z" />
    <path d="M18.4 4.5v4m-2-2h4" />
  </svg>;
}

function Display() {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <rect x="3" y="4.5" width="18" height="12" rx="2" />
    <path d="M8.5 20h7M12 16.5V20" />
  </svg>;
}

const options = [
  { value: "light", label: "Light", icon: <Sun /> },
  { value: "dark", label: "Dark", icon: <Moon /> },
  { value: "system", label: "System", icon: <Display /> },
] as const;

export function ThemeSelector() {
  const name = useId();
  // The server cannot know the stored choice, so no option is checked until hydration.
  // The visual selection comes from the root attribute and is correct from first paint.
  const preference = useSyncExternalStore(subscribeToPreference, currentPreference, () => undefined);
  return <div className="theme-selector" role="radiogroup" aria-label="Color theme">
    {options.map(({ value, label, icon }) => <label className="theme-option" data-preference={value} key={value} title={`${label} theme`}>
      <input className="visually-hidden" type="radio" name={name} value={value} checked={preference === value}
        onChange={() => choosePreference(value)} />
      {icon}<span className="visually-hidden">{label}</span>
    </label>)}
  </div>;
}
