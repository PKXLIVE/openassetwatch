export type Theme = "light" | "dark";
export type ThemePreference = Theme | "system";

export const themeStorageKey = "openassetwatch.theme";
export const darkThemeQuery = "(prefers-color-scheme: dark)";

// Earlier releases stored only "light" or "dark"; both remain explicit choices.
export function readThemePreference(saved: string | null | undefined): ThemePreference {
  return saved === "light" || saved === "dark" || saved === "system" ? saved : "system";
}

export function resolveTheme(preference: ThemePreference, systemDark: boolean): Theme {
  return preference === "system" ? (systemDark ? "dark" : "light") : preference;
}

// This runs in the document head before the dashboard paints or hydrates. The
// preference attribute lets the theme selector show its state before hydration.
export const themeBootstrap = `(() => {
  let saved;
  try { saved = localStorage.getItem(${JSON.stringify(themeStorageKey)}); } catch {}
  const preference = saved === "light" || saved === "dark" || saved === "system" ? saved : "system";
  const root = document.documentElement;
  root.dataset.themePreference = preference;
  root.dataset.theme = preference === "system"
    ? matchMedia(${JSON.stringify(darkThemeQuery)}).matches ? "dark" : "light" : preference;
})();`;
