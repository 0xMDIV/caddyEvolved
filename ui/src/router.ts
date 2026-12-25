import { useEffect, useState } from "react";

// Minimal history router: the Go SPA handler serves index.html for any
// extension-less path, so real URLs survive a reload.
const listeners = new Set<() => void>();

export function navigate(path: string) {
  if (path === window.location.pathname + window.location.search + window.location.hash) return;
  window.history.pushState(null, "", path);
  listeners.forEach((fn) => fn());
}

export function usePath() {
  return useLocation().split("#")[0];
}

export function useHash() {
  return useLocation().split("#")[1] ?? "";
}

function useLocation() {
  const [path, setPath] = useState(window.location.pathname + window.location.hash);
  useEffect(() => {
    const update = () => setPath(window.location.pathname + window.location.hash);
    listeners.add(update);
    window.addEventListener("popstate", update);
    window.addEventListener("hashchange", update);
    return () => {
      listeners.delete(update);
      window.removeEventListener("popstate", update);
      window.removeEventListener("hashchange", update);
    };
  }, []);
  return path;
}
