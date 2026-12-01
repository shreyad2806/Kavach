import { useEffect, useRef, useState } from "react";
import {
  Bell, ChevronDown, ChevronRight, Menu, Moon, Play, PlusCircle, Search, Shield, Sun,
} from "lucide-react";
import { NAV_GROUPS, PAGE_TITLES } from "./data.js";

export function Sidebar({ page, onNavigate, expanded, onToggle }) {
  return (
    <aside className={"kv-side" + (expanded ? "" : " is-collapsed")}>
      <div className="kv-brand">
        <span className="kv-brand-mark"><Shield size={28} strokeWidth={1.8} /></span>
        {expanded && (
          <span className="kv-brand-text">
            <b>KAVACH</b>
            <small>Runtime Security</small>
          </span>
        )}
        <button className="kv-side-toggle" onClick={onToggle} aria-label={expanded ? "Collapse sidebar" : "Expand sidebar"}>
          <Menu size={17} />
        </button>
      </div>

      <nav className="kv-nav" aria-label="Primary">
        {NAV_GROUPS.map((group, gi) => (
          <div className="kv-nav-group" key={group.label}>
            {expanded && <small>{group.label}</small>}
            {group.items.map(({ id, label, icon: Icon }) => {
              // The MANAGEMENT shortcuts duplicate WORKSPACE targets; only the first
              // occurrence shows the active highlight so there is never a double-lit row.
              const active = page === id && gi === 0;
              return (
                <button
                  key={group.label + id}
                  className={"kv-nav-item" + (active ? " is-active" : "")}
                  onClick={() => onNavigate(id)}
                  title={!expanded ? label : undefined}
                  aria-current={active ? "page" : undefined}
                >
                  <Icon size={20} strokeWidth={1.7} />
                  {expanded && <span>{label}</span>}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {expanded && (
        <div className="kv-side-foot">
          <div className="kv-local">
            <i />
            <span>
              <b>Local simulator</b>
              <small>Demo environment · Offline</small>
            </span>
          </div>
        </div>
      )}
    </aside>
  );
}

export function TopBar({
  page, env, onEnv, search, onSearch, onSearchSubmit, theme, onTheme, notice, onNotice,
}) {
  const inputRef = useRef(null);
  const [menu, setMenu] = useState(false);

  // Cmd/Ctrl+K focuses the global search, as the ⌘K hint promises.
  useEffect(() => {
    const onKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <header className="kv-top">
      <div className="kv-env" role="tablist" aria-label="Environment">
        <button role="tab" aria-selected={env === "simulator"} className={env === "simulator" ? "is-on" : ""} onClick={() => onEnv("simulator")}>
          <Play size={15} fill="currentColor" /> Simulator
        </button>
        <button role="tab" aria-selected={env === "production"} className={env === "production" ? "is-on" : ""} onClick={() => onEnv("production")}>
          <PlusCircle size={17} strokeWidth={1.6} /> Production
        </button>
      </div>

      <label className="kv-search">
        <Search size={18} />
        <input
          ref={inputRef}
          value={search}
          onChange={(e) => onSearch(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && onSearchSubmit()}
          placeholder="Search simulations, agents, policies..."
          aria-label="Search simulations, agents, policies"
        />
        <kbd>⌘K</kbd>
      </label>

      <button className="kv-icon" onClick={onTheme} aria-label="Toggle theme" title="Toggle theme">
        {theme === "dark" ? <Sun size={18} /> : <Moon size={18} />}
      </button>

      <div className="kv-pop-wrap">
        <button className="kv-icon" onClick={onNotice} aria-label="Notifications">
          <Bell size={20} />
          <i className="kv-dot" />
        </button>
      </div>

      <div className="kv-pop-wrap">
        <button className="kv-profile" onClick={() => setMenu((v) => !v)} aria-haspopup="menu" aria-expanded={menu}>
          <span className="kv-avatar">SL</span>
          <b>Security Lead</b>
          <ChevronDown size={15} />
        </button>
        {menu && (
          <div className="kv-pop" role="menu" onMouseLeave={() => setMenu(false)}>
            <b>Security Lead</b>
            <p>Demo operator · simulator session</p>
            <button onClick={() => setMenu(false)}>Close</button>
          </div>
        )}
      </div>
    </header>
  );
}

export function Crumbs({ page, env }) {
  return (
    <div className="kv-crumbs">
      <b>KAVACH</b>
      <ChevronRight size={15} />
      <span>{PAGE_TITLES[page] || "Home"}</span>
      <em className="kv-chip"><i /> {env === "production" ? "PRODUCTION" : "SIMULATOR"}</em>
    </div>
  );
}
