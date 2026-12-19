import { NextResponse } from "next/server";
import { addWhitelistEntry, validateWhitelistPayload } from "@/lib/whitelist-store";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { ok: false, field: "email", error: "Request body must be valid JSON." },
      { status: 400 }
    );
  }

  const validated = validateWhitelistPayload(body);
  if (!validated.ok) {
    return NextResponse.json(validated, { status: 400 });
  }

  try {
    const source = request.headers.get("host") || "localhost";
    const result = await addWhitelistEntry({
      ...validated.data,
      source,
    });

    if (result.status === "existing") {
      return NextResponse.json(
        {
          ok: true,
          alreadyRegistered: true,
          id: result.entry.id,
          email: result.entry.email,
          os: result.entry.os,
          workflow: result.entry.workflow,
          message: `Already queued for Wave 1 (${result.entry.id}). We will reach out at ${result.entry.email}.`,
        },
        { status: 200 }
      );
    }

    return NextResponse.json(
      {
        ok: true,
        alreadyRegistered: false,
        id: result.entry.id,
        email: result.entry.email,
        os: result.entry.os,
        workflow: result.entry.workflow,
        message: `Queued for Wave 1 (${result.entry.id}). Invite details will be sent to ${result.entry.email}.`,
      },
      { status: 201 }
    );
  } catch {
    return NextResponse.json(
      {
        ok: false,
        error: "Could not save your request locally. Try again in a moment.",
      },
      { status: 500 }
    );
  }
}

export async function GET() {
  return NextResponse.json({
    ok: true,
    wave: "wave-1",
    status: "open",
    storage: process.env.WHITELIST_WEBHOOK_URL ? "local+webhook" : "local-json",
  });
}
