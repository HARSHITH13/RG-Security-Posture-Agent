import type { AreaKey, Finding } from '../api/types';

// Short, generic remediation guidance per ST011 rule; the backend may later supply rule-specific text.
const BY_ST011: Record<string, string> = {
  'ST011-1025': 'Remove the credential from source and configuration. Load it from Key Vault (managed identity) and rotate the exposed secret.',
  'ST011-1040': 'Install dependencies only from the trusted registry. Replace URL/git dependencies with pinned registry versions.',
  'ST011-1045': 'Commit a lockfile, pin exact versions and keep a versioned inventory (SBOM) for the module.',
  'ST011-2025': 'Handle or log the exception (without secrets) instead of swallowing it, so security-relevant failures are visible.',
  'ST011-3010': 'Validate outbound URLs against an allowlist of hosts and schemes before fetching them server-side.',
  'ST011-3020': 'Render untrusted data through the framework\u2019s escaping (text nodes) instead of writing raw HTML.',
  'ST011-4025': 'Use parameterised queries / prepared statements instead of string concatenation.',
  'ST011-5010': 'Set HttpOnly, Secure and SameSite on session cookies.',
  'ST011-8025': 'Keep TLS certificate validation enabled; trust a specific CA bundle if a private CA is needed.',
};

const BY_AREA: Record<AreaKey, string> = {
  APP: 'Fix the flagged code path, add a regression test, and re-scan.',
  DEP: 'Update or pin the dependency from a trusted source, then re-scan.',
  CFG: 'Correct the configuration using secure defaults, then re-scan.',
  THREAT: 'Verify the deployed version and apply the vendor fix or mitigation.',
};

export function remediationFor(f: Finding): string {
  return (f.st011 && BY_ST011[f.st011]) || BY_AREA[f.area];
}
