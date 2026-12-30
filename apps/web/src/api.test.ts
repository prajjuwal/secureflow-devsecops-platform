import { describe, expect, it } from "vitest";
import { ApiClientError, resolveApiBaseUrl, SecureFlowApiClient } from "./api";

describe("resolveApiBaseUrl", () => {
  it("accepts the same-origin API path", () => {
    expect(resolveApiBaseUrl("/api/v1/")).toBe("/api/v1");
  });

  it("accepts HTTPS and local development loopback addresses", () => {
    expect(resolveApiBaseUrl("https://api.example.test/api/v1/")).toBe("https://api.example.test/api/v1");
    expect(resolveApiBaseUrl("http://127.0.0.1:8000/api/v1")).toBe("http://127.0.0.1:8000/api/v1");
  });

  it("rejects insecure or credential-bearing API addresses", () => {
    expect(() => resolveApiBaseUrl("http://api.example.test/api/v1")).toThrow(ApiClientError);
    expect(() => resolveApiBaseUrl("https://token@example.test/api/v1")).toThrow(ApiClientError);
    expect(() => resolveApiBaseUrl("https://api.example.test/api/v1?token=secret")).toThrow(ApiClientError);
  });

  it("never exchanges a development bearer with an external HTTPS API", async () => {
    const client = new SecureFlowApiClient("https://api.example.test/api/v1");

    await expect(client.startLocalBrowserSession("temporary-development-token")).rejects.toMatchObject({
      kind: "configuration"
    });
  });
});
