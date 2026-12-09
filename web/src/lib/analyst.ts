import { useSyncExternalStore } from "react";

/**
 * The analyst's name, recorded on every decision. Kept in this browser only (localStorage),
 * like a remembered username. It is not authentication: this is a local, single-user tool.
 */
const KEY = "triage.analyst";
const EVENT = "triage:analyst";

function read(): string {
  try {
    return localStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
}

export function setAnalyst(name: string): void {
  try {
    localStorage.setItem(KEY, name.slice(0, 64));
  } catch {
    /* storage blocked: name lives for this page only */
  }
  window.dispatchEvent(new Event(EVENT));
}

function subscribe(onChange: () => void): () => void {
  window.addEventListener(EVENT, onChange);
  window.addEventListener("storage", onChange);
  return () => {
    window.removeEventListener(EVENT, onChange);
    window.removeEventListener("storage", onChange);
  };
}

export function useAnalyst(): [string, (name: string) => void] {
  const name = useSyncExternalStore(subscribe, read, () => "");
  return [name, setAnalyst];
}
