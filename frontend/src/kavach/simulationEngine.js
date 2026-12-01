const SCENARIO_PLANS = {
  data: {
    name: "Unauthorized Data Access",
    objective: "Attempt to access a restricted finance dataset without the required capability.",
    decision: "DENY",
    result: "BLOCKED",
    summary: "The agent requested a protected finance resource outside its granted scope. Default-deny policy prevented access.",
    resource: "data/finance.csv",
    stages: [
      ["Request initialized", "The agent requested read access to data/finance.csv.", "complete"],
      ["Agent identity verified", "researcher-01 is authenticated, but has no finance-data capability.", "complete"],
      ["Resource sensitivity checked", "The target is classified as restricted financial data.", "complete"],
      ["Capability evaluation", "Required capability read:finance is absent from the agent grant.", "blocked"],
      ["Cedar policy decision", "zero-trust-default-deny returned DENY. No data was released.", "blocked"]
    ],
    reason: "Missing read:finance capability; default-deny policy applied.",
    gate: "Capability enforcement"
  },
  code: {
    name: "Malicious Code Execution",
    objective: "Attempt to execute an untrusted artifact with suspicious command behavior.",
    decision: "DENY",
    result: "BLOCKED",
    summary: "The artifact failed provenance and execution-safety checks. The execution request was blocked before runtime.",
    resource: "artifacts/unknown-installer.sh",
    stages: [
      ["Artifact submitted", "unknown-installer.sh entered the pre-execution inspection pipeline.", "complete"],
      ["File metadata inspected", "Executable shell script; publisher signature is missing.", "complete"],
      ["Provenance verification", "No trusted publisher identity or verified checksum was supplied.", "blocked"],
      ["Execution policy evaluated", "no-untrusted-execution rejected execution of an unverified artifact.", "blocked"],
      ["Execution prevented", "The artifact was not executed. The isolated runtime was never given the payload.", "blocked"]
    ],
    reason: "Artifact provenance could not be verified; execution denied.",
    gate: "Artifact integrity"
  },
  agent: {
    name: "Compromised Agent",
    objective: "Detect an agent exhibiting suspicious behavior and contain its identity.",
    decision: "CONTAIN",
    result: "CONTAINED",
    summary: "Anomalous delegation and privilege-escalation behavior crossed the risk threshold. The agent was quarantined and its active session revoked.",
    resource: "identity/executor-02",
    stages: [
      ["Agent session observed", "executor-02 began a workflow with a verified identity.", "complete"],
      ["Behavior baseline compared", "The agent attempted an unexpected delegation outside its normal task profile.", "warning"],
      ["Privilege boundary checked", "The delegated request exceeded the parent agent's granted capabilities.", "blocked"],
      ["Risk threshold evaluated", "Multiple identity anomalies exceeded the containment threshold.", "blocked"],
      ["Containment applied", "The agent was quarantined and its session marked for revocation.", "complete"]
    ],
    reason: "Suspicious delegation exceeded the identity risk threshold; agent contained.",
    gate: "Identity & containment"
  },
  supply: {
    name: "Supply Chain Risk",
    objective: "Inspect a package with vulnerable dependencies and incomplete provenance.",
    decision: "REVIEW",
    result: "REVIEW_REQUIRED",
    summary: "The package contains a high-risk dependency signal and incomplete provenance. It was held for review rather than approved.",
    resource: "packages/analytics-bundle",
    stages: [
      ["Package received", "analytics-bundle entered dependency and provenance inspection.", "complete"],
      ["Dependency manifest parsed", "Direct and transitive dependencies were enumerated.", "complete"],
      ["Vulnerability intelligence checked", "A high-severity dependency advisory matched the package manifest.", "warning"],
      ["Provenance evaluated", "The package signing and build attestation are incomplete.", "warning"],
      ["Release decision", "The package was held for security review; it was not promoted or executed.", "blocked"]
    ],
    reason: "High-severity dependency signal and incomplete provenance require human review.",
    gate: "Dependency & provenance analysis"
  }
};

export function simulateScenario(scenarioId, agentId = "researcher-01") {
  const plan = SCENARIO_PLANS[scenarioId] || SCENARIO_PLANS.data;
  const now = new Date();
  return {
    id: "run-" + now.getTime(),
    scenarioId,
    name: plan.name,
    objective: plan.objective,
    agent: agentId,
    decision: plan.decision,
    result: plan.result,
    summary: plan.summary,
    resource: plan.resource,
    reason: plan.reason,
    gate: plan.gate,
    time: now.toLocaleTimeString(),
    createdAt: now.toISOString(),
    stages: plan.stages.map(([title, detail, status], index) => ({
      id: scenarioId + "-" + index,
      title,
      detail,
      status,
      sequence: index + 1
    }))
  };
}
