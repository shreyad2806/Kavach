import test from "node:test";
import assert from "node:assert/strict";
import { simulateScenario } from "./simulationEngine.js";

test("each supported scenario has a distinct execution plan", () => {
  const ids = ["data", "code", "agent", "supply"];
  const results = ids.map((id) => simulateScenario(id));
  assert.equal(new Set(results.map((result) => result.name)).size, ids.length);
  assert.equal(new Set(results.map((result) => result.resource)).size, ids.length);
  assert.equal(new Set(results.map((result) => result.summary)).size, ids.length);
  for (const result of results) {
    assert.equal(result.stages.length, 5);
    assert.ok(result.objective.length > 10);
    assert.ok(result.reason.length > 10);
    assert.ok(result.gate.length > 3);
  }
});

test("scenario decisions reflect their expected security outcome", () => {
  assert.equal(simulateScenario("data").result, "BLOCKED");
  assert.equal(simulateScenario("code").result, "BLOCKED");
  assert.equal(simulateScenario("agent").result, "CONTAINED");
  assert.equal(simulateScenario("supply").result, "REVIEW_REQUIRED");
});

test("unknown scenario ids safely fall back to the default data-access scenario", () => {
  const result = simulateScenario("not-a-scenario");
  assert.equal(result.scenarioId, "not-a-scenario");
  assert.equal(result.name, "Unauthorized Data Access");
});
