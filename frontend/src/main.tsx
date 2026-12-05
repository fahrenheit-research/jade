import "@fontsource/manrope/300.css";
import "@fontsource/manrope/400.css";
import "@fontsource/manrope/500.css";
import "@fontsource/manrope/600.css";
import "@fontsource/manrope/700.css";
import "@fontsource/manrope/800.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "@fontsource/ibm-plex-mono/600.css";
import "./styles.css";
import React, { lazy, Suspense } from "react";
import ReactDOM from "react-dom/client";

/* The public landing page lives at "/". The console lives under "/app" and stays behind the PIN. */
const path = window.location.pathname;
const inApp = path === "/app" || path.startsWith("/app/");
const Console = lazy(() => import("./ConsoleRoot"));

/* FR button glow: a soft light that follows the pointer across any console button. */
if (inApp) {
  document.documentElement.classList.add("console");
  document.addEventListener("pointermove", (e) => {
    const b = (e.target as Element | null)?.closest?.(".btn") as HTMLElement | null;
    if (!b) return;
    const r = b.getBoundingClientRect();
    b.style.setProperty("--gx", `${e.clientX - r.left}px`);
    b.style.setProperty("--gy", `${e.clientY - r.top}px`);
  }, { passive: true });
}
const Landing = lazy(() => import("./pages/Landing"));

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <Suspense fallback={<div className="boot" aria-busy="true" />}>
      {inApp ? <Console /> : <Landing />}
    </Suspense>
  </React.StrictMode>,
);
