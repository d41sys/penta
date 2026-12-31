import { promises as fs } from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ALLOWED_WORKFLOWS, type TargetWorkflow } from "@/lib/release-news-types";

export { ALLOWED_WORKFLOWS, type TargetWorkflow };

export interface Signup {
  id: string;
  email: string;
  workflow: TargetWorkflow;
  handle: string;
  /** What the person signed up for. "wave-1" entries asked for early access, not for release news. */
  wave: "wave-1" | "releases";
  source: string;
  createdAt: string;
}

interface SignupFile {
  entries: Signup[];
}

const DATA_DIR = path.join(process.cwd(), "data");
// The file and WHITELIST_WEBHOOK_URL keep their early-access names: running sites already use them.
const DATA_FILE = path.join(DATA_DIR, "whitelist.json");

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

export function validateSignup(input: unknown): {
  ok: true;
  data: {
    email: string;
    workflow: TargetWorkflow;
    handle: string;
  };
} | {
  ok: false;
  field: "email" | "workflow" | "handle";
  error: string;
} {
  if (!input || typeof input !== "object") {
    return { ok: false, field: "email", error: "Submit a valid email and workflow." };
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
      workflow: workflowRaw as TargetWorkflow,
      handle: handleRaw,
    },
  };
}

async function readStore(): Promise<SignupFile> {
  try {
    const raw = await fs.readFile(DATA_FILE, "utf8");
    const parsed = JSON.parse(raw) as Partial<SignupFile>;
    return { entries: Array.isArray(parsed.entries) ? parsed.entries : [] };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return { entries: [] };
    }
    throw err;
  }
}

async function writeStore(store: SignupFile): Promise<void> {
  await fs.mkdir(DATA_DIR, { recursive: true });
  const tmpPath = `${DATA_FILE}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  await fs.writeFile(tmpPath, `${JSON.stringify(store, null, 2)}\n`, "utf8");
  await fs.rename(tmpPath, DATA_FILE);
}

export async function addSignup(params: {
  email: string;
  workflow: TargetWorkflow;
  handle: string;
  source: string;
}): Promise<{ status: "created" | "existing"; entry: Signup }> {
  const store = await readStore();
  const existing = store.entries.find(
    (item) => item.wave === "releases" && item.email === params.email
  );
  if (existing) {
    return { status: "existing", entry: existing };
  }

  const entry: Signup = {
    id: `rel_${crypto.randomBytes(4).toString("hex")}`,
    email: params.email,
    workflow: params.workflow,
    handle: params.handle,
    wave: "releases",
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
