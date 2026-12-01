import assert from "node:assert/strict";
import test from "node:test";
import { apiKeyAuth } from "../src/middleware/auth.js";

function responseRecorder() {
  return {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
}

test("missing API_KEY fails closed with 503", () => {
  const previous = process.env.API_KEY;
  delete process.env.API_KEY;
  const res = responseRecorder();
  let called = false;
  apiKeyAuth({ get: () => "secret" }, res, () => { called = true; });
  assert.equal(res.statusCode, 503);
  assert.equal(called, false);
  if (previous !== undefined) process.env.API_KEY = previous;
});

test("incorrect API key is rejected", () => {
  process.env.API_KEY = "expected-secret";
  const res = responseRecorder();
  let called = false;
  apiKeyAuth({ get: () => "wrong-secret" }, res, () => { called = true; });
  assert.equal(res.statusCode, 401);
  assert.equal(called, false);
});

test("correct API key continues to the route", () => {
  process.env.API_KEY = "expected-secret";
  const res = responseRecorder();
  let called = false;
  apiKeyAuth({ get: () => "expected-secret" }, res, () => { called = true; });
  assert.equal(called, true);
  assert.equal(res.statusCode, null);
});
