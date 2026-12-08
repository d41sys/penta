import { describe, expect, it } from "vitest";
import {
  buildSiteMap,
  historyQueryForNode,
  nodeUrl,
  type SiteMapNode,
  type SiteMapRow,
  scopeRuleForNode,
  subtreeIds,
} from "./siteMap";

let nextId = 1;
function row(partial: Partial<SiteMapRow>): SiteMapRow {
  const id = partial.id ?? nextId++;
  return {
    id,
    timestamp_ms: id * 1000,
    method: "GET",
    scheme: "https",
    host: "shop.test:443",
    path: "/",
    status_code: 200,
    tool: "proxy",
    in_scope: true,
    findings: 0,
    ...partial,
  };
}

function find(nodes: SiteMapNode[], ...labels: string[]): SiteMapNode {
  let current: SiteMapNode | undefined;
  let level = nodes;
  for (const label of labels) {
    current = level.find((node) => node.label === label);
    if (!current) throw new Error(`missing node ${labels.join(" > ")}`);
    level = current.children;
  }
  if (!current) throw new Error("no labels");
  return current;
}

describe("buildSiteMap", () => {
  const rows = [
    row({ id: 1, path: "/api/users?page=1", status_code: 200 }),
    row({ id: 2, path: "/api/users?page=2", status_code: 500, findings: 2 }),
    row({ id: 3, path: "/api/", method: "POST", status_code: 201 }),
    row({ id: 4, path: "/static/app.js", in_scope: false }),
    row({ id: 5, scheme: "http", host: "shop.test:8080", path: "/" }),
    row({ id: 6, host: "cdn.test:443", path: "/lib.js", in_scope: false, status_code: 404 }),
  ];

  it("groups by origin then path segment, ignoring the query", () => {
    const tree = buildSiteMap(rows);
    expect(tree.map((node) => node.label)).toEqual([
      "http://shop.test:8080",
      "https://cdn.test",
      "https://shop.test",
    ]);
    const shop = find(tree, "https://shop.test");
    expect(shop.children.map((node) => node.label)).toEqual(["api", "static"]);
    const users = find(tree, "https://shop.test", "api", "users");
    expect(users.ownIds).toEqual([2, 1]);
    expect(find(tree, "https://shop.test", "api").ownIds).toEqual([3]);
    expect(find(tree, "http://shop.test:8080").ownIds).toEqual([5]);
  });

  it("rolls up counts, findings, newest status and scope", () => {
    const tree = buildSiteMap(rows);
    const shop = find(tree, "https://shop.test");
    expect(shop.requestCount).toBe(4);
    expect(shop.findings).toBe(2);
    expect(shop.latestStatus).toBe(200);
    expect(shop.inScope).toBe(true);
    const api = find(tree, "https://shop.test", "api");
    expect(api.requestCount).toBe(3);
    expect(api.latestStatus).toBe(201);
    expect(find(tree, "https://shop.test", "static").inScope).toBe(false);
    expect(find(tree, "https://cdn.test").inScope).toBe(false);
    expect(subtreeIds(api)).toEqual([3, 2, 1]);
  });

  it("filters rows by scope and text before counting", () => {
    const inScope = buildSiteMap(rows, { text: "", hideOutOfScope: true });
    expect(inScope.map((node) => node.label)).toEqual([
      "http://shop.test:8080",
      "https://shop.test",
    ]);
    expect(find(inScope, "https://shop.test").children.map((node) => node.label)).toEqual(["api"]);

    const users = buildSiteMap(rows, { text: "USERS", hideOutOfScope: false });
    expect(users).toHaveLength(1);
    expect(find(users, "https://shop.test").requestCount).toBe(2);
    expect(buildSiteMap(rows, { text: "post", hideOutOfScope: false })[0]?.requestCount).toBe(1);
    expect(buildSiteMap(rows, { text: "404", hideOutOfScope: false })[0]?.label).toBe(
      "https://cdn.test",
    );
  });
});

describe("node actions", () => {
  const node = { scheme: "https" as const, hostPort: "shop.test:443", path: "/api/v1.2" };

  it("builds URLs and History queries", () => {
    expect(nodeUrl(node)).toBe("https://shop.test/api/v1.2");
    expect(nodeUrl({ scheme: "http", hostPort: "[::1]:8080", path: "/" })).toBe(
      "http://[::1]:8080/",
    );
    expect(historyQueryForNode(node)).toBe('req.host = "shop.test:443" AND req.path = "/api/v1.2"');
    expect(historyQueryForNode({ ...node, path: "/" })).toBe('req.host = "shop.test:443"');
  });

  it("turns a node into host or path-prefix scope rules", () => {
    expect(scopeRuleForNode(node, "include", false)).toEqual({
      kind: "include",
      enabled: true,
      protocol: "https",
      host: "shop.test",
      host_regex: false,
      port: 443,
      path: "",
    });
    const rule = scopeRuleForNode(node, "exclude", true);
    expect(rule.kind).toBe("exclude");
    const prefix = new RegExp(`^(?:${rule.path})`);
    expect(prefix.test("/api/v1.2")).toBe(true);
    expect(prefix.test("/api/v1.2/users")).toBe(true);
    expect(prefix.test("/api/v1x2")).toBe(false);
    expect(prefix.test("/api/v1.23")).toBe(false);
  });
});
