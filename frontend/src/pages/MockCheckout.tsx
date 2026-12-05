import { useState } from "react";
import { Lockup } from "../components/brand";
import { I } from "../components/kit";
import { MOCK_PRICE, MOCK_SESSION_PREFIX, sleep } from "../mockpay";

/**
 * TEMPORARY: stands in for Stripe's hosted checkout on the dev server only (see mockpay.ts).
 * It takes no card details. "Simulate payment" returns to the console the same way Stripe does.
 */
export default function MockCheckout() {
  const [busy, setBusy] = useState<"" | "pay" | "cancel">("");
  const price = MOCK_PRICE.display;
  const back = (q: string) => window.location.assign(`/app/overview?jade_pay=${q}`);
  const pay = async () => { setBusy("pay"); await sleep(1400); back(`${MOCK_SESSION_PREFIX}${Date.now()}`); };
  const cancel = () => { setBusy("cancel"); back("cancelled"); };

  return (
    <div className="mco">
      <section className="mco-l">
        <div className="mco-in">
          <div className="mco-top">
            <button type="button" className="mco-back" aria-label="Back to Jade" onClick={cancel} disabled={!!busy}><I.back /></button>
            <Lockup size={24} />
          </div>
          <p className="mco-k">Jade full report</p>
          <p className="mco-price">{price}</p>
          <div className="mco-item">
            <div><b>Jade full report</b><small>One scan · unlocks in the console straight away</small></div>
            <b>{price}</b>
          </div>
          <ul className="mco-list">
            {["Every finding, with its location and suggested fix", "Cryptographic bill of materials (CycloneDX 1.6)", "Library upgrade paths and a phased migration plan", "Board and engineering reports as PDF"].map((t) => (
              <li key={t}><I.check />{t}</li>
            ))}
          </ul>
          <dl className="mco-sum">
            <div><dt>Subtotal</dt><dd>{price}</dd></div>
            <div className="tot"><dt>Total due today</dt><dd>{price}</dd></div>
          </dl>
        </div>
      </section>

      <section className="mco-r">
        <div className="mco-in">
          <span className="dk-bdg b-warn mco-badge"><i />Test checkout · local mock</span>
          <h1>Payment happens on Stripe</h1>
          <p>In the real flow this side is Stripe's own checkout page, where the buyer enters their card. This local mock takes no card details: choose an outcome to see how Jade handles the return.</p>
          <button type="button" className="btn dark mco-pay" onClick={pay} disabled={!!busy}>
            {busy === "pay" ? <><span className="u-spin" aria-hidden />Processing payment</> : <>Simulate payment of {price}</>}
          </button>
          <button type="button" className="btn mco-cancel" onClick={cancel} disabled={!!busy}>Cancel and go back</button>
          <p className="mco-note"><I.lock />Your full report unlocks as soon as payment clears. Jade gives readiness assessment and guidance only.</p>
        </div>
      </section>
    </div>
  );
}
