import { describe, expect, it } from "vitest";

interface NodeFsModule {
  existsSync: (filePath: string) => boolean;
  readFileSync: (filePath: string, encoding: "utf8") => string;
}

interface NodePathModule {
  dirname: (filePath: string) => string;
  resolve: (...segments: string[]) => string;
}

interface NodeUrlModule {
  fileURLToPath: (url: string) => string;
}

type JsonObject = Record<string, unknown>;

function isJsonObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNodeFsModule(value: unknown): value is NodeFsModule {
  return (
    isJsonObject(value) &&
    typeof value.existsSync === "function" &&
    typeof value.readFileSync === "function"
  );
}

function isNodePathModule(value: unknown): value is NodePathModule {
  return (
    isJsonObject(value) &&
    typeof value.dirname === "function" &&
    typeof value.resolve === "function"
  );
}

function isNodeUrlModule(value: unknown): value is NodeUrlModule {
  return isJsonObject(value) && typeof value.fileURLToPath === "function";
}

async function loadNodeModules(): Promise<{
  fs: NodeFsModule;
  path: NodePathModule;
  url: NodeUrlModule;
}> {
  const fsSpecifier: string = "node:fs";
  const pathSpecifier: string = "node:path";
  const urlSpecifier: string = "node:url";

  const [fsRaw, pathRaw, urlRaw]: [unknown, unknown, unknown] = await Promise.all([
    import(fsSpecifier),
    import(pathSpecifier),
    import(urlSpecifier),
  ]);

  if (!isNodeFsModule(fsRaw) || !isNodePathModule(pathRaw) || !isNodeUrlModule(urlRaw)) {
    throw new Error("Node fs/path/url modules are unavailable in test runtime");
  }

  return { fs: fsRaw, path: pathRaw, url: urlRaw };
}

const { fs, path, url } = await loadNodeModules();

const SRC_DIR = path.dirname(url.fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SRC_DIR, "../../..");
const TAURI_CONF_PATH = path.resolve(REPO_ROOT, "apps/desktop/src-tauri/tauri.conf.json");
const CAPABILITY_PATH = path.resolve(REPO_ROOT, "apps/desktop/src-tauri/capabilities/default.json");
const DIAGRAM_FILES = [
  "docs/diagrams/architecture.html",
  "docs/diagrams/jit-plugin-flow.html",
  "docs/diagrams/plugin-security-stack.html",
] as const;

function readJsonObject(filePath: string): JsonObject {
  const parsed: unknown = JSON.parse(fs.readFileSync(filePath, "utf8"));
  if (!isJsonObject(parsed)) {
    throw new Error(`Expected JSON object in ${filePath}`);
  }
  return parsed;
}

function parseCspDirectives(csp: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawEntry of csp.split(";")) {
    const trimmed = rawEntry.trim();
    if (!trimmed) {
      continue;
    }
    const [name, ...sources] = trimmed.split(/\s+/);
    if (name) {
      directives.set(name.toLowerCase(), sources);
    }
  }
  return directives;
}

describe("Tauri v2 security configuration (CSP3 & response headers)", () => {
  const tauriConfig = readJsonObject(TAURI_CONF_PATH);
  const appConfig = tauriConfig.app;
  if (!isJsonObject(appConfig)) {
    throw new Error("Missing app object in tauri.conf.json");
  }
  const securityConfig = appConfig.security;
  if (!isJsonObject(securityConfig)) {
    throw new Error("Missing app.security object in tauri.conf.json");
  }

  it("enforces strict W3C CSP3 directives without weakening runtime compatibility", () => {
    expect(typeof securityConfig.csp).toBe("string");
    const csp = typeof securityConfig.csp === "string" ? securityConfig.csp : "";
    const directives = parseCspDirectives(csp);

    expect(directives.get("default-src")).toEqual(["'self'"]);
    expect(directives.get("script-src")).toEqual(["'self'"]);
    expect(directives.get("style-src")).toEqual(["'self'", "'unsafe-inline'"]);
    expect(directives.get("img-src")).toEqual(["'self'", "data:"]);
    expect(directives.get("font-src")).toEqual(["'self'", "data:"]);
    expect(directives.get("connect-src")).toEqual(["'self'", "ipc:", "http://ipc.localhost"]);
    expect(directives.get("object-src")).toEqual(["'none'"]);
    expect(directives.get("base-uri")).toEqual(["'none'"]);
    expect(directives.get("form-action")).toEqual(["'none'"]);
    expect(directives.get("frame-ancestors")).toEqual(["'none'"]);
    expect(directives.get("frame-src")).toEqual(["'none'"]);
    expect(directives.get("child-src")).toEqual(["'none'"]);
    expect(directives.get("media-src")).toEqual(["'none'"]);
    expect(directives.get("worker-src")).toEqual(["'none'"]);
    expect(directives.get("manifest-src")).toEqual(["'none'"]);

    expect(csp).not.toContain("'unsafe-eval'");
    expect(csp).not.toContain("*");
    expect(securityConfig.freezePrototype).not.toBe(true);
  });

  it("configures defense-in-depth Tauri v2 security response headers", () => {
    const headers = securityConfig.headers;
    expect(isJsonObject(headers)).toBe(true);
    if (!isJsonObject(headers)) {
      return;
    }

    expect(headers["X-Content-Type-Options"]).toBe("nosniff");
    expect(headers["Cross-Origin-Opener-Policy"]).toBe("same-origin");
    expect(headers["Cross-Origin-Resource-Policy"]).toBe("same-origin");
    expect(headers["Permissions-Policy"]).toBe(
      "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
  });
});

describe("Tauri v2 least-privilege capability manifest", () => {
  const capability = readJsonObject(CAPABILITY_PATH);
  const rawPermissions = capability.permissions;
  const permissions = Array.isArray(rawPermissions)
    ? rawPermissions.filter((item): item is string => typeof item === "string")
    : [];

  it("scopes permissions to the main window and omits core:default and dangerous grants", () => {
    expect(capability.windows).toEqual(["main"]);
    expect(permissions).not.toContain("core:default");

    const forbiddenPatterns = [
      /^core:default$/,
      /^core:path(?::|$)/,
      /^core:tray(?::|$)/,
      /^core:menu(?::|$)/,
      /^core:image(?::|$)/,
      /^core:resources(?::|$)/,
      /^core:app(?::|$)/,
      /^core:webview(?::|$)/,
      /devtools/i,
      /^core:event:default$/,
      /^core:event:allow-emit(?:-to)?$/,
      /^core:window:default$/,
    ];

    for (const permission of permissions) {
      for (const pattern of forbiddenPatterns) {
        expect(permission).not.toMatch(pattern);
      }
    }
  });

  it("grants only the minimum event and window permissions used by the desktop frontend", () => {
    expect(permissions).toEqual([
      "core:event:allow-listen",
      "core:event:allow-unlisten",
      "core:window:allow-start-dragging",
      "core:window:allow-toggle-maximize",
      "global-shortcut:allow-register",
      "global-shortcut:allow-unregister",
    ]);
  });
});

describe("Air-gapped offline architecture diagrams", () => {
  for (const relativePath of DIAGRAM_FILES) {
    it(`${relativePath} is offline, CSP-hardened, and preserves SVG accessibility`, () => {
      const fullPath = path.resolve(REPO_ROOT, relativePath);
      if (!fs.existsSync(fullPath)) {
        // docs/ is kept local-only per commit 579f1b8; validate when present locally.
        return;
      }
      const html = fs.readFileSync(fullPath, "utf8");

      expect(html).not.toMatch(/<link\b[^>]*\bhref\s*=\s*["']https?:\/\//i);
      expect(html).not.toMatch(/<script\b[^>]*\bsrc\s*=\s*["']https?:\/\//i);
      expect(html).not.toMatch(/@import\b[^;]*https?:\/\//i);
      expect(html).not.toMatch(/fonts\.googleapis\.com|fonts\.gstatic\.com/i);
      expect(html).not.toMatch(/<script\b/i);

      const cspMatch = html.match(
        /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"\s*\/?>/i,
      );
      expect(cspMatch).not.toBeNull();
      const metaCsp = cspMatch?.[1] ?? "";
      const directives = parseCspDirectives(metaCsp);
      expect(directives.get("default-src")).toEqual(["'none'"]);
      expect(directives.get("style-src")).toEqual(["'unsafe-inline'"]);
      expect(directives.get("img-src")).toEqual(["'self'", "data:"]);
      expect(directives.get("font-src")).toEqual(["'self'"]);
      expect(directives.get("base-uri")).toEqual(["'none'"]);
      expect(directives.get("form-action")).toEqual(["'none'"]);
      expect(directives.has("script-src")).toBe(false);

      expect(html).toContain('role="img"');
      expect(html).toContain("aria-labelledby=");
      expect(html).toMatch(/<title\s+id="/);
      expect(html).toMatch(/<desc\s+id="/);
    });
  }
});
