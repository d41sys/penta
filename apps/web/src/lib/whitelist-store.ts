import { promises as fs } from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  ALLOWED_OS,
  ALLOWED_WORKFLOWS,
  type TargetOs,
  type TargetWorkflow,
} from "@/lib/whitelist-types";

export { ALLOWED_OS, ALLOWED_WORKFLOWS, type TargetOs, type TargetWorkflow };

export interface WhitelistEntry {
  id: string;
  email: string;
  os: TargetOs;
  workflow: TargetWorkflow;
  handle: string;
  wave: "wave-1";
  source: string;
  createdAt: string;
}

interface WhitelistFile {
  wave: "wave-1";
  entries: WhitelistEntry[];
}

const DATA_DIR = path.join(process.cwd(), "data");
const DATA_FILE = path.join(DATA_DIR, "whitelist.json");

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

export function validateWhitelistPayload(input: unknown): {
  ok: true;
  data: {
    email: string;
    os: TargetOs;
    workflow: TargetWorkflow;
    handle: string;
  };
} | {
  ok: false;
  field: "email" | "os" | "workflow" | "handle";
  error: string;
} {
  if (!input || typeof input !== "object") {
    return { ok: false, field: "email", error: "Submit a valid email, OS, and workflow." };
  }

  const record = input as Record<string, unknown>;
  const emailRaw = typeof record.email === "string" ? record.email : "";
  const email = normalizeEmail(emailRaw);
  if (!email || email.length > 254 || !EMAIL_RE.test(email)) {
    return {
      ok: false,
      field: "email",
      error: "That email address looks incomplete. Use name@domain.tld.",
    };
  }

  const osRaw = typeof record.os === "string" ? record.os.trim() : "";
  if (!ALLOWED_OS.includes(osRaw as TargetOs)) {
    return {
      ok: false,
      field: "os",
      error: "Choose macOS, Linux, or Windows.",
    };
  }

  const workflowRaw = typeof record.workflow === "string" ? record.workflow.trim() : "";
  if (!ALLOWED_WORKFLOWS.includes(workflowRaw as TargetWorkflow)) {
    return {
      ok: false,
      field: "workflow",
      error: "Select your primary security workflow.",
    };
  }

  const handleRaw = typeof record.handle === "string" ? record.handle.trim() : "";
  if (handleRaw.length > 120) {
    return {
      ok: false,
      field: "handle",
      error: "Keep your handle or note under 120 characters.",
    };
  }

  return {
    ok: true,
    data: {
      email,
      os: osRaw as TargetOs,
      workflow: workflowRaw as TargetWorkflow,
      handle: handleRaw,
    },
  };
}

async function readStore(): Promise<WhitelistFile> {
  try {
    const raw = await fs.readFile(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw) as Partial<WhitelistFile>;
    return {
      wave: "wave-1",
      entries: Array.isArray(parsed.entries) ? parsed.entries : [],
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return { wave: "wave-1", entries: [] };
    }
    throw err;
  }
}

async function writeStore(store: WhitelistFile): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const tmpPath = `${DATA_FILE}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  await fs.writeFile(tmpPath, `${JSON.stringify(store, null, 2)}\n`, "utf8");
  await fs.rename(tmpPath, DATA_FILE);
}

export async function addWhitelistEntry(params: {
  email: string;
  os: TargetOs;
  workflow: TargetWorkflow;
  handle: string;
  source: string;
}): Promise<{ status: "created" | "existing"; entry: WhitelistEntry }> {
  const store = await readStore();
  const existing = store.entries.find((item) => item.email === params.email);
  if (existing) {
    return { status: "existing", entry: existing };
  }

  const entry: WhitelistEntry = {
    id: `w1_${crypto.randomBytes(4).toString("hex")}`,
    email: params.email,
    os: params.os,
    workflow: params.workflow,
    handle: params.handle,
    wave: "wave-1",
    source: params.source,
    createdAt: new Date().toISOString(),
  };

  store.entries.push(entry);
  await writeStore(store);

  const webhookUrl = process.env.WHITELIST_WEBHOOK_URL;
  if (webhookUrl) {
    try {
      await fetch(webhookUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(entry),
      });
    } catch {
      // Local JSON record already persisted; webhook forwarding retries belong to deployment.
    }
  }

  return { status: "created", entry };
}
