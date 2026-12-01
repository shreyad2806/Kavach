import { useRef, useState, useEffect } from "react";
import {
  ArrowRight, BarChart3, Check, ChevronDown, ClipboardList,
  Info, Layers, Play, ShieldCheck, Zap, FlaskConical,
} from "lucide-react";
import HeroVisual from "./HeroVisual.jsx";
import { SCENARIOS } from "./data.js";

const CAPS = [
  { icon: Zap, a: "Simulate", b: "Threats" },
  { icon: Layers, a: "Test", b: "Agents" },
  { icon: ShieldCheck, a: "Enforce", b: "Policies" },
  { icon: BarChart3, a: "Analyze", b: "Results" },
];

export default function HomePage({ runs, navigate, onRun, backend = "offline" }) {
  const [selected, setSelected] = useState(SCENARIOS[0].id);
  const [open, setOpen] = useState(false);
  const [how, setHow] = useState(false);
  const rail = useRef(null);
  const menuRef = useRef(null);
  const current = SCENARIOS.find((s) => s.id === selected);

  useEffect(() => {
    if (!open) return;
    const close = (e) => { if (!menuRef.current?.contains(e.target)) setOpen(false); };
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, [open]);

  const scroll = (dir) => rail.current?.scrollBy({ left: dir * 260, behavior: "smooth" });

  return (
    <div className="kv-home">
      {/* HERO */}
      <section className="kv-hero">
        <div className="kv-hero-copy">
          <div className="kv-eyebrow"><i /> ZERO-TRUST RUNTIME SECURITY</div>
          <h1>KAVACH</h1>
          <h2>Runtime Security <em>Simulator</em></h2>
          <p>
            Simulate real-world attacks, enforce zero-trust policies, and
            analyze autonomous agent behavior in a safe, controlled environment.
          </p>
          <ul className="kv-caps">
            {CAPS.map(({ icon: Icon, a, b }) => (
              <li key={a}>
                <Icon size={30} strokeWidth={1.6} />
                <span>{a}<br />{b}</span>
              </li>
            ))}
          </ul>
        </div>
        <HeroVisual />
      </section>

      <div className="kv-grid">
        {/* LAUNCHER */}
        <section className="kv-card kv-launch">
          <header>
            <span className="kv-play-ring"><Play size={26} fill="currentColor" /></span>
            <div>
              <h3>Start a Security Simulation</h3>
              <p>Select one scenario and run its dedicated security checks.</p>
            </div>
            <button className="kv-how" onClick={() => setHow((v) => !v)} aria-expanded={how}>
              <Info size={18} /> How it works
            </button>
          </header>

          {how && (
            <p className="kv-how-note">
              Pick a scenario, then Kavach runs it in an isolated local sandbox: identity,
              capability, artifact and Cedar policy checks each evaluate the action and the
              resulting trace appears under Audit &amp; Traces. No external system is called.
            </p>
          )}

          <div className="kv-run-row">
            <div className="kv-select" ref={menuRef}>
              <button className="kv-select-btn" onClick={() => setOpen((v) => !v)} aria-haspopup="listbox" aria-expanded={open}>
                <Layers size={26} strokeWidth={1.6} />
                <span><small>Scenario</small><b>{current.launcherLabel}</b></span>
                <ChevronDown size={20} />
              </button>
              {open && (
                <ul className="kv-options" role="listbox">
                  {SCENARIOS.map((s) => (
                    <li key={s.id} role="option" aria-selected={s.id === selected}>
                      <button onClick={() => { setSelected(s.id); setOpen(false); }}>
                        {s.launcherLabel}
                        {s.id === selected && <Check size={15} />}
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <button className="kv-run" onClick={() => onRun(current)}>
              <Play size={18} fill="currentColor" /> Run Simulation
            </button>
          </div>
        </section>

        {/* SYSTEM STATUS */}
        <section className="kv-card kv-status">
          <header>
            <Layers size={26} strokeWidth={1.6} />
            <h3>System Status</h3>
            <em className={"kv-ok " + backend}>{backend === "online" ? "API reachable" : backend === "checking" ? "Checking…" : "Offline"}</em>
          </header>
          <ul>
            <li><i className={backend} />FastAPI control plane</li>
            <li><i className="unknown" />Artifact scanner · AWS worker required</li>
            <li><i className="unknown" />Durable state · persistence pending</li>
          </ul>
          <p className="kv-status-note">Reachability only — this does not imply scanner readiness or production enforcement health.</p>
        </section>

        {/* RECENT */}
        <section className="kv-card kv-recent">
          <header>
            <FlaskConical size={26} strokeWidth={1.6} />
            <h3>Recent Simulations</h3>
            <button className="kv-link" onClick={() => navigate("audit")}>
              View all <ArrowRight size={17} />
            </button>
          </header>
          {runs.length ? (
            <ul className="kv-runs">
              {runs.slice(0, 3).map((r) => (
                <li key={r.id}>
                  <span className="kv-tick"><Check size={13} /></span>
                  <span><b>{r.name}</b><small>{r.time}</small></span>
                  <em className={r.result === "BLOCKED" ? "bad" : "good"}>{r.result}</em>
                </li>
              ))}
            </ul>
          ) : (
            <div className="kv-empty">
              <ClipboardList size={54} strokeWidth={1.2} />
              <b>No simulations yet</b>
              <span>Run a scenario to see activity here.</span>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
