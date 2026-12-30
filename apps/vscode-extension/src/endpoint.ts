export type EndpointValidation =
  | { readonly valid: true; readonly configured: false }
  | { readonly valid: true; readonly configured: true; readonly baseUrl: string }
  | { readonly valid: false; readonly reason: "invalid" | "insecure" | "credentials" };

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1";
}

/**
 * Validate an API endpoint without making a connection. This accepts a secure
 * production endpoint or a loopback HTTP endpoint for local development.
 */
export function validateApiBaseUrl(rawValue: string): EndpointValidation {
  const value = rawValue.trim();
  if (value.length === 0) {
    return { valid: true, configured: false };
  }

  let endpoint: URL;
  try {
    endpoint = new URL(value);
  } catch {
    return { valid: false, reason: "invalid" };
  }

  if (endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    return { valid: false, reason: "credentials" };
  }
  if (endpoint.protocol === "https:" || (endpoint.protocol === "http:" && isLoopbackHost(endpoint.hostname))) {
    return { valid: true, configured: true, baseUrl: endpoint.toString().replace(/\/+$/, "") };
  }
  return { valid: false, reason: "insecure" };
}
