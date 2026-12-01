import {
  Bot, Boxes, Code2, Database, FlaskConical, Home, Layers, Network,
  ScanLine, ShieldCheck, Waypoints,
} from "lucide-react";

/**
 * Sidebar navigation. Mirrors the reference design: the WORKSPACE group holds
 * every destination and MANAGEMENT repeats the two admin shortcuts.
 */
export const NAV_GROUPS = [
  {
    label: "WORKSPACE",
    items: [
      { id: "home", label: "Home", icon: Home },
      { id: "simulator", label: "Simulator", icon: FlaskConical },
      { id: "scenarios", label: "Scenarios", icon: Layers },
      { id: "shield", label: "Shield", icon: ShieldCheck },
      { id: "scanner", label: "Artifact Scanner", icon: ScanLine },
      { id: "agents", label: "Agents", icon: Waypoints },
      { id: "policies", label: "Policies (Cedar)", icon: Layers },
      { id: "audit", label: "Audit & Traces", icon: ShieldCheck },
    ],
  },
  {
    label: "MANAGEMENT",
    items: [
      { id: "agents", label: "Agents", icon: Bot },
      { id: "policies", label: "Policies (Cedar)", icon: Layers },
    ],
  },
];

export const PAGE_TITLES = {
  home: "Home",
  simulator: "Simulator",
  scenarios: "Scenarios",
  shield: "Shield",
  scanner: "Artifact Scanner",
  agents: "Agents",
  policies: "Policies (Cedar)",
  audit: "Audit & Traces",
};

export const SCENARIOS = [
  {
    id: "data",
    name: "Unauthorized Data Access",
    title: ["Unauthorized", "Data Access"],
    short: "Test zero-trust enforcement and policy decisions",
    desc: "Test zero-trust enforcement when an agent requests sensitive data outside its granted scope.",
    level: "Beginner",
    tag: "ACCESS CONTROL",
    icon: Database,
    quickIcon: ShieldCheck,
    launcherLabel: "Unauthorized Data Access (Zero-Trust)",
  },
  {
    id: "code",
    name: "Malicious Code Execution",
    title: ["Malicious", "Code Execution"],
    short: "Simulate and block unsafe artifact execution",
    desc: "Simulate an unsafe artifact attempting to execute commands inside a protected workflow.",
    level: "Intermediate",
    tag: "ARTIFACT THREAT",
    icon: Code2,
    quickIcon: Code2,
    launcherLabel: "Malicious Code Execution (Artifact)",
  },
  {
    id: "agent",
    name: "Compromised Agent",
    title: ["Compromised", "Agent"],
    short: "Detect and contain malicious agents",
    desc: "Detect suspicious behaviour, revoke capabilities, and contain an untrusted identity.",
    level: "Advanced",
    tag: "IDENTITY THREAT",
    icon: Bot,
    quickIcon: Network,
    launcherLabel: "Compromised Agent (Containment)",
  },
  {
    id: "supply",
    name: "Supply Chain Risk",
    title: ["Supply Chain", "Risk"],
    short: "Scan artifacts and identify vulnerable dependencies",
    desc: "Inspect a package with vulnerable dependencies and suspicious provenance.",
    level: "Advanced",
    tag: "DEPENDENCY RISK",
    icon: Boxes,
    quickIcon: Layers,
    launcherLabel: "Supply Chain Risk (Dependencies)",
  },
];

export const SYSTEM_COMPONENTS = [
  "API Service",
  "Agent Orchestrator",
  "Policy Engine (Cedar)",
  "Artifact Scanner",
  "Trace & Audit",
];

export const LAUNCH_STEPS = [
  { n: 1, label: "Select Scenario", to: null },
  { n: 2, label: "Configure Agents", to: "agents" },
  { n: 3, label: "Set Policies", to: "policies" },
  { n: 4, label: "Run & Analyze", to: "audit" },
];
