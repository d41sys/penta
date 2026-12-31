import { NextResponse } from "next/server";
import { addSignup, validateSignup } from "@/lib/release-news-store";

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

  const validated = validateSignup(body);
  if (!validated.ok) {
    return NextResponse.json(validated, { status: 400 });
  }

  try {
    const source = request.headers.get("host") || "localhost";
    const result = await addSignup({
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
          workflow: result.entry.workflow,
          message: `${result.entry.email} is already on the list for new releases.`,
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
        workflow: result.entry.workflow,
        message: `You are on the list. News of new releases goes to ${result.entry.email}.`,
      },
      { status: 201 }
    );
  } catch {
    return NextResponse.json(
      {
        ok: false,
        error: "Could not save your sign-up. Try again in a moment.",
      },
      { status: 500 }
    );
  }
}

export async function GET() {
  return NextResponse.json({
    ok: true,
    wave: "releases",
    status: "open",
    storage: process.env.WHITELIST_WEBHOOK_URL ? "local+webhook" : "local-json",
  });
}
