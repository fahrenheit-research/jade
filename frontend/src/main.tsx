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
const Landing = lazy(() => import("./pages/Landing"));

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <Suspense fallback={<div className="boot" aria-busy="true" />}>
      {inApp ? <Console /> : <Landing />}
    </Suspense>
  </React.StrictMode>,
);
