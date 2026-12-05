import React, { KeyboardEvent, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

export interface SelectOption { value: string; label: string }

/** A dropdown in the console's own style, in place of the browser's native menu.
 *  The menu opens in a layer on the page body so table cells and cards that clip their content cannot cut it off. */
export function Select({ value, onChange, options, ariaLabel, className = "", size = "md", prefix, icon }: {
  value: string; onChange: (v: string) => void; options: SelectOption[]; ariaLabel: string; className?: string; size?: "md" | "sm"; prefix?: string; icon?: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [pos, setPos] = useState<{ left: number; top: number; minWidth: number; up: boolean; maxH: number } | null>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const typed = useRef({ s: "", t: 0 });
  const id = useId();
  const cur = options.find((o) => o.value === value) ?? options[0];

  const place = () => {
    const r = btn.current?.getBoundingClientRect();
    if (!r) return;
    const below = window.innerHeight - r.bottom - 12, above = r.top - 12;
    const want = Math.min(360, options.length * 38 + 12);
    const up = below < want && above > below;
    setPos({ left: Math.min(r.left, window.innerWidth - Math.max(r.width, 200) - 8), top: up ? r.top - 6 : r.bottom + 6, minWidth: r.width, up, maxH: Math.max(160, Math.min(360, up ? above : below)) });
  };
  const show = () => { setActive(Math.max(0, options.findIndex((o) => o.value === value))); place(); setOpen(true); };
  const close = (focus = true) => { setOpen(false); if (focus) btn.current?.focus(); };
  const pick = (i: number) => { const o = options[i]; if (o) { if (o.value !== value) onChange(o.value); close(); } };

  useLayoutEffect(() => { if (open) list.current?.focus(); }, [open]);
  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => { const t = e.target as Node; if (!btn.current?.contains(t) && !list.current?.contains(t)) close(false); };
    const off = () => close(false);
    document.addEventListener("mousedown", away);
    window.addEventListener("resize", off);
    window.addEventListener("scroll", off, true);
    return () => { document.removeEventListener("mousedown", away); window.removeEventListener("resize", off); window.removeEventListener("scroll", off, true); };
  }, [open]);
  useEffect(() => { if (open) list.current?.querySelector<HTMLElement>(`[data-i="${active}"]`)?.scrollIntoView({ block: "nearest" }); }, [open, active]);

  const onBtnKey = (e: KeyboardEvent) => {
    if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) { e.preventDefault(); show(); }
  };
  const onListKey = (e: KeyboardEvent) => {
    const n = options.length;
    if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(n - 1, a + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
    else if (e.key === "Home") { e.preventDefault(); setActive(0); }
    else if (e.key === "End") { e.preventDefault(); setActive(n - 1); }
    else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(active); }
    else if (e.key === "Escape") { e.preventDefault(); close(); }
    else if (e.key === "Tab") close(false);
    else if (e.key.length === 1) {
      const now = Date.now(), t = typed.current;
      t.s = (now - t.t < 600 ? t.s : "") + e.key.toLowerCase(); t.t = now;
      const i = options.findIndex((o) => o.label.toLowerCase().startsWith(t.s));
      if (i >= 0) setActive(i);
    }
  };

  return (
    <>
      <button ref={btn} type="button" className={`jsel jsel-${size} ${open ? "open" : ""} ${className}`} aria-label={ariaLabel}
        aria-haspopup="listbox" aria-expanded={open} aria-controls={open ? id : undefined}
        onClick={() => (open ? close() : show())} onKeyDown={onBtnKey}>
        {icon}<span className="jsel-v">{prefix && <span className="jsel-p">{prefix}: </span>}{cur?.label}</span>
        <svg className="jsel-cv" viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="m6 9 6 6 6-6" /></svg>
      </button>
      {open && pos && createPortal(
        <ul ref={list} id={id} role="listbox" tabIndex={-1} aria-label={ariaLabel} aria-activedescendant={`${id}-${active}`}
          className={`jsel-menu ${pos.up ? "up" : ""}`} onKeyDown={onListKey}
          style={{ left: pos.left, top: pos.top, minWidth: pos.minWidth, maxHeight: pos.maxH }}>
          {options.map((o, i) => (
            <li key={o.value} id={`${id}-${i}`} data-i={i} role="option" aria-selected={o.value === value}
              className={`${i === active ? "act" : ""} ${o.value === value ? "sel" : ""}`}
              onMouseEnter={() => setActive(i)} onMouseDown={(e) => e.preventDefault()} onClick={() => pick(i)}>
              <span>{o.label}</span>
              {o.value === value && <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d="M5 12.5 10 17.5 19 7" /></svg>}
            </li>
          ))}
        </ul>,
        document.body,
      )}
    </>
  );
}
