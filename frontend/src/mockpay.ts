/// <reference types="vite/client" />
/**
 * TEMPORARY: a local stand-in for the Stripe checkout, so the unlock flow can be seen on the dev server
 * without Stripe keys. It only exists under `vite` dev (import.meta.env.DEV is false in every build, so
 * this is dropped from production), and only while the backend says payments are off.
 * Turn it off for the tab with ?mockpay=0, back on with ?mockpay=1. Delete this file and its three call
 * sites (store.tsx, App.tsx, Locked.tsx) once real Stripe test keys are set.
 */
import type { CheckoutPrice } from "./api";

const KEY = "jade_mockpay_off";

export const MOCK_PAY_ALLOWED: boolean = import.meta.env.DEV && (() => {
  const q = new URLSearchParams(window.location.search);
  if (q.get("mockpay") === "0") sessionStorage.setItem(KEY, "1");
  if (q.get("mockpay") === "1") sessionStorage.removeItem(KEY);
  return sessionStorage.getItem(KEY) !== "1";
})();

/** Set once the backend has answered: true only when the mock is allowed and real payments are off. */
export let mockPayActive = false;
export const setMockPayActive = (on: boolean) => { mockPayActive = MOCK_PAY_ALLOWED && on; };

export const MOCK_PRICE: CheckoutPrice = { amount: 459900, currency: "inr", display: "₹4,599.00", currencies: ["inr"] };
export const MOCK_SESSION_PREFIX = "cs_mock_";
export const sleep = (ms: number) => new Promise((r) => window.setTimeout(r, ms));
