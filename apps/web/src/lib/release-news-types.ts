export const ALLOWED_WORKFLOWS = [
  "Web and API proxy",
  "Bug bounty and recon",
  "Binary and reverse engineering",
  "CLI and MCP automation",
] as const;
export type TargetWorkflow = (typeof ALLOWED_WORKFLOWS)[number];
