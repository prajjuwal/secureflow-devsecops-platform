import { strict as assert } from "node:assert";
import { test } from "node:test";
import { validateApiBaseUrl } from "../src/endpoint";

test("allows an empty endpoint until an approved connection workflow exists", () => {
  assert.deepEqual(validateApiBaseUrl("  "), { valid: true, configured: false });
});

test("allows HTTPS and loopback HTTP endpoints", () => {
  assert.deepEqual(validateApiBaseUrl("https://api.example.test/api/v1/"), {
    valid: true,
    configured: true,
    baseUrl: "https://api.example.test/api/v1"
  });
  assert.deepEqual(validateApiBaseUrl("http://127.0.0.1:8000/api/v1"), {
    valid: true,
    configured: true,
    baseUrl: "http://127.0.0.1:8000/api/v1"
  });
});

test("rejects endpoint credentials, query values, and remote HTTP", () => {
  assert.deepEqual(validateApiBaseUrl("https://token@example.test/api/v1"), { valid: false, reason: "credentials" });
  assert.deepEqual(validateApiBaseUrl("https://api.example.test/api/v1?token=secret"), {
    valid: false,
    reason: "credentials"
  });
  assert.deepEqual(validateApiBaseUrl("http://api.example.test/api/v1"), { valid: false, reason: "insecure" });
});
