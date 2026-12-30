import { strict as assert } from "node:assert";
import { test } from "node:test";
import { EphemeralAccessToken } from "../src/session";

test("keeps the access token only in memory and supports clearing it", () => {
  const session = new EphemeralAccessToken();
  session.set(" ephemeral-access-token ");
  assert.equal(session.get(), "ephemeral-access-token");
  session.clear();
  assert.equal(session.get(), undefined);
});

test("rejects blank, oversized, and header-injection token values", () => {
  const session = new EphemeralAccessToken();
  assert.throws(() => session.set("   "));
  assert.throws(() => session.set("token\r\nmalicious-header"));
  assert.throws(() => session.set("x".repeat(8_193)));
});
