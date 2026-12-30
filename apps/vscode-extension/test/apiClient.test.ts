import { strict as assert } from "node:assert";
import { test } from "node:test";
import {
  parseFindingDetail,
  parseRepositoryFindingList,
  SecureFlowApiClient,
  SecureFlowApiError,
  type HttpTransport
} from "../src/apiClient";

const repositoryId = "11111111-1111-4111-8111-111111111111";
const findingId = "22222222-2222-4222-8222-222222222222";

function validList(path = "src/auth/session.py"): object {
  return {
    schema_version: "ide.finding-list.v1",
    repository_id: repositoryId,
    items: [
      {
        id: findingId,
        title: "Session expiry is missing",
        message: "Validate expiry before session use.",
        severity: "high",
        status: "action_required",
        risk_score: 82,
        location: { path, start_line: 8, end_line: 8 }
      }
    ]
  };
}

function validDetail(): object {
  return {
    id: findingId,
    title: "Session expiry is missing",
    message: "Validate expiry before session use.",
    severity: "high",
    status: "action_required",
    risk_score: 82,
    location: { path: "src/auth/session.py", start_line: 8, end_line: 8 },
    description: "A synthetic description.",
    evidence_references: ["mock://finding"]
  };
}

test("parses only findings scoped to the requested repository and safe relative path", () => {
  const findings = parseRepositoryFindingList(validList(), repositoryId);

  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.location.path, "src/auth/session.py");
  assert.throws(
    () => parseRepositoryFindingList(validList("../.env"), repositoryId),
    SecureFlowApiError
  );
  assert.throws(
    () => parseRepositoryFindingList({ ...validList(), repository_id: "wrong" }, repositoryId),
    SecureFlowApiError
  );
});

test("read-only client validates endpoint and sends bearer only to that endpoint", async () => {
  let capturedUrl = "";
  let capturedAuthorization = "";
  let capturedCredentials = "";
  const transport: HttpTransport = async (url, options) => {
    capturedUrl = url;
    capturedAuthorization = options.headers.Authorization ?? "";
    capturedCredentials = options.credentials;
    return {
      ok: true,
      status: 200,
      contentType: "application/json",
      contentLength: null,
      text: async () => JSON.stringify(validList())
    };
  };
  const client = new SecureFlowApiClient(transport);

  const findings = await client.listRepositoryFindings(
    "https://api.example.test/api/v1",
    "ephemeral-access-token",
    repositoryId
  );

  assert.equal(findings.length, 1);
  assert.equal(capturedUrl, `https://api.example.test/api/v1/ide/repositories/${repositoryId}/findings`);
  assert.equal(capturedAuthorization, "Bearer ephemeral-access-token");
  assert.equal(capturedCredentials, "omit");
  await assert.rejects(
    client.listRepositoryFindings("http://api.example.test", "ephemeral-access-token", repositoryId),
    SecureFlowApiError
  );
});

test("finding detail remains bound to the configured repository path", async () => {
  let capturedUrl = "";
  const transport: HttpTransport = async (url) => {
    capturedUrl = url;
    return {
      ok: true,
      status: 200,
      contentType: "application/json",
      contentLength: null,
      text: async () => JSON.stringify(validDetail())
    };
  };
  const client = new SecureFlowApiClient(transport);

  const detail = await client.getFindingDetail(
    "https://api.example.test/api/v1",
    "ephemeral-access-token",
    repositoryId,
    findingId
  );

  assert.equal(detail.id, findingId);
  assert.equal(
    capturedUrl,
    `https://api.example.test/api/v1/ide/repositories/${repositoryId}/findings/${findingId}`
  );
  assert.throws(() => parseFindingDetail(validDetail(), repositoryId, "not-a-finding"), SecureFlowApiError);
});

test("client does not expose error response bodies", async () => {
  const transport: HttpTransport = async () => ({
    ok: false,
    status: 403,
    contentType: "application/json",
    contentLength: null,
    text: async () => '{"secret":"must-not-surface"}'
  });
  const client = new SecureFlowApiClient(transport);

  await assert.rejects(
    client.listRepositoryFindings("https://api.example.test", "ephemeral-access-token", repositoryId),
    (error: unknown) => {
      assert.ok(error instanceof SecureFlowApiError);
      assert.doesNotMatch(error.message, /must-not-surface/);
      return true;
    }
  );
});
