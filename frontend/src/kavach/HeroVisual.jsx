import { Layers, Network } from "lucide-react";

/**
 * Right-hand side of the Home hero: a holographic sphere with a gradient
 * shield, orbit rings, a glowing platform and three callouts.
 *
 * Everything lives in one 760x281 coordinate space so the SVG art and the
 * absolutely-positioned callout cards stay aligned.
 */
const CALLOUTS = [
  { key: "attack", icon: Layers, title: "Attack Simulation", sub: "Realistic threat scenarios", cls: "c1" },
  { key: "policy", icon: Layers, title: "Policy Enforcement", sub: "Cedar-based authorization", cls: "c2" },
  { key: "agent", icon: Network, title: "Agent Control", sub: "Multi-agent orchestration", cls: "c3" },
];

export default function HeroVisual() {
  return (
    <div className="kv-hero-visual">
      <svg
        className="kv-hero-svg"
        viewBox="0 0 760 281"
        preserveAspectRatio="xMidYMid meet"
        role="img"
        aria-label="A glowing zero-trust shield with a check mark floating above a holographic platform"
      >
        <defs>
          <radialGradient id="kvGlobe" cx="50%" cy="46%" r="55%">
            <stop offset="0" stopColor="#3a8cff" stopOpacity=".55" />
            <stop offset=".55" stopColor="#1c58c8" stopOpacity=".28" />
            <stop offset="1" stopColor="#0a2563" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="kvAura" cx="50%" cy="55%" r="50%">
            <stop offset="0" stopColor="#ff6a5c" stopOpacity=".38" />
            <stop offset=".45" stopColor="#4d7dff" stopOpacity=".2" />
            <stop offset="1" stopColor="#1a3fd0" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="kvFace" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#ff9a82" />
            <stop offset=".34" stopColor="#ff5a64" />
            <stop offset=".62" stopColor="#7a5cff" />
            <stop offset="1" stopColor="#36c2ff" />
          </linearGradient>
          <linearGradient id="kvEdge" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#fff1ea" />
            <stop offset=".3" stopColor="#ff7a6e" />
            <stop offset=".7" stopColor="#8a86ff" />
            <stop offset="1" stopColor="#7be3ff" />
          </linearGradient>
          <linearGradient id="kvCheck" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#ffffff" />
            <stop offset=".5" stopColor="#ffd9d2" />
            <stop offset="1" stopColor="#9be9ff" />
          </linearGradient>
          <linearGradient id="kvRingBlue" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="#2e7bff" stopOpacity="0" />
            <stop offset=".25" stopColor="#3e8bff" />
            <stop offset=".6" stopColor="#7fd6ff" />
            <stop offset="1" stopColor="#2e7bff" stopOpacity="0" />
          </linearGradient>
          <linearGradient id="kvRingCoral" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="#ff5d4d" stopOpacity="0" />
            <stop offset=".25" stopColor="#ff6b5e" />
            <stop offset=".55" stopColor="#ffd3cb" />
            <stop offset="1" stopColor="#ff5d4d" stopOpacity="0" />
          </linearGradient>
          <linearGradient id="kvDotFade" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="#fff" />
            <stop offset=".62" stopColor="#fff" stopOpacity=".55" />
            <stop offset="1" stopColor="#fff" stopOpacity="0" />
          </linearGradient>
          <mask id="kvDotMask">
            <rect x="130" y="10" width="300" height="280" fill="url(#kvDotFade)" />
          </mask>
          <pattern id="kvDots" width="9" height="9" patternUnits="userSpaceOnUse">
            <circle cx="2" cy="2" r="1.05" fill="#7fd0ff" />
          </pattern>
          <filter id="kvBlur" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="14" />
          </filter>
          <filter id="kvGlow" x="-60%" y="-60%" width="220%" height="220%">
            <feGaussianBlur stdDeviation="7" result="b" />
            <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
          <filter id="kvSoft" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="1.6" />
          </filter>
        </defs>

        {/* ambient aura + sphere */}
        <ellipse cx="276" cy="150" rx="220" ry="150" fill="url(#kvAura)" />
        <circle cx="276" cy="146" r="128" fill="url(#kvGlobe)" />
        <circle cx="276" cy="146" r="124" fill="url(#kvDots)" mask="url(#kvDotMask)" opacity=".8" />
        <g fill="none" stroke="#4d9bff" strokeOpacity=".26">
          <circle cx="276" cy="146" r="127" />
          <ellipse cx="276" cy="146" rx="90" ry="127" />
          <ellipse cx="276" cy="146" rx="44" ry="127" />
          <ellipse cx="276" cy="146" rx="127" ry="40" />
          <ellipse cx="276" cy="146" rx="127" ry="84" />
        </g>

        {/* orbit rings */}
        <g fill="none" strokeLinecap="round">
          <ellipse cx="276" cy="210" rx="232" ry="42" stroke="url(#kvRingBlue)" strokeWidth="1.6" opacity=".95" />
          <ellipse cx="276" cy="206" rx="196" ry="33" stroke="#2e86ff" strokeWidth="1.4" opacity=".55" />
          <g filter="url(#kvGlow)" transform="rotate(-9 276 190)">
            <ellipse cx="276" cy="190" rx="156" ry="34" stroke="url(#kvRingCoral)" strokeWidth="2.2" />
          </g>
          <ellipse cx="276" cy="224" rx="132" ry="22" stroke="#ff7266" strokeWidth="2" opacity=".9" filter="url(#kvGlow)" />
          <ellipse cx="276" cy="230" rx="104" ry="15" stroke="#fff0ec" strokeWidth="1.3" opacity=".75" />
        </g>

        {/* platform glow */}
        <g filter="url(#kvBlur)">
          <ellipse cx="276" cy="232" rx="150" ry="22" fill="#ff6a5c" opacity=".38" />
          <ellipse cx="276" cy="238" rx="200" ry="26" fill="#2f77ff" opacity=".3" />
        </g>

        {/* shield */}
        <g filter="url(#kvGlow)">
          <path
            d="M276 40 L352 69 V128 C352 176 322 207 276 230 C230 207 200 176 200 128 V69 Z"
            fill="url(#kvFace)" fillOpacity=".5" stroke="url(#kvEdge)" strokeWidth="5" strokeLinejoin="round"
          />
          <path
            d="M276 56 L337 79 V128 C337 168 312 194 276 213 C240 194 215 168 215 128 V79 Z"
            fill="#071638" fillOpacity=".82" stroke="#ffd1c7" strokeOpacity=".85" strokeWidth="1.8" strokeLinejoin="round"
          />
          <path
            d="M276 68 L326 87 V128 C326 160 306 182 276 198 C246 182 226 160 226 128 V87 Z"
            fill="url(#kvFace)" fillOpacity=".2" stroke="#7fd9ff" strokeOpacity=".8" strokeWidth="1.2"
          />
          <path d="M243 128 L268 154 L314 102" fill="none" stroke="url(#kvCheck)" strokeWidth="12" strokeLinecap="round" strokeLinejoin="round" />
        </g>
        <path d="M276 40 L352 69 V128" fill="none" stroke="#fff4ef" strokeWidth="1.6" opacity=".85" />

        {/* sparks */}
        <g>
          <circle cx="132" cy="142" r="3" fill="#ff7a6e" />
          <circle cx="414" cy="108" r="3" fill="#ff7a6e" />
          <circle cx="398" cy="170" r="2.6" fill="#6fd0ff" />
          <circle cx="170" cy="70" r="2.4" fill="#6fd0ff" />
          <circle cx="226" cy="30" r="1.8" fill="#9fe0ff" opacity=".8" />
        </g>

        {/* connectors to callouts */}
        <g fill="none" stroke="#ff6b5e" strokeWidth="1.2" strokeOpacity=".8" filter="url(#kvSoft)">
          <path d="M392 120 L446 62 L488 54" />
          <path d="M424 160 L466 132 L503 132" />
          <path d="M404 232 L478 207 L526 207" />
        </g>
        <g fill="#ff6b5e">
          <circle cx="488" cy="54" r="3.4" />
          <circle cx="503" cy="132" r="3.4" />
          <circle cx="526" cy="207" r="3.4" />
        </g>
      </svg>

      {CALLOUTS.map(({ key, icon: Icon, title, sub, cls }) => (
        <div key={key} className={"kv-callout " + cls}>
          <Icon size={26} strokeWidth={1.8} />
          <span>
            <b>{title}</b>
            <small>{sub}</small>
          </span>
        </div>
      ))}
    </div>
  );
}
