import { describe, expect, it } from "vitest";
import { parseCurl } from "./curlImport";
import { buildCurlCommand } from "./messageActions";
import { headerValue, type RawRequest } from "./rawHttp";

describe("parseCurl", () => {
  it("imports Chrome 'Copy as cURL (bash)' for a GET with cookies", () => {
    const { request, warnings } =
      parseCurl(`curl 'https://shop.example.com/rest/basket/6?lang=en' \\
  -H 'accept: application/json, text/plain, */*' \\
  -H 'accept-language: en-US,en;q=0.9' \\
  -H 'authorization: Bearer eyJhbGciOiJSUzI1NiJ9.e30.sig' \\
  -b 'language=en; token=eyJhbGciOiJSUzI1NiJ9.e30.sig' \\
  -H 'sec-ch-ua: "Chromium";v="131", "Not_A Brand";v="24"' \\
  -H 'user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' \\
  --compressed`);
    expect(warnings).toEqual([]);
    expect(request).toEqual({
      method: "GET",
      url: "https://shop.example.com/rest/basket/6?lang=en",
      headers: [
        ["accept", "application/json, text/plain, */*"],
        ["accept-language", "en-US,en;q=0.9"],
        ["authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.e30.sig"],
        ["sec-ch-ua", '"Chromium";v="131", "Not_A Brand";v="24"'],
        ["user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"],
        ["Cookie", "language=en; token=eyJhbGciOiJSUzI1NiJ9.e30.sig"],
      ],
      body: "",
    });
  });

  it("imports a Chrome JSON POST and keeps the body byte-exact", () => {
    const { request } = parseCurl(`curl 'https://shop.example.com/rest/user/login' \\
  -H 'content-type: application/json' \\
  -H 'origin: https://shop.example.com' \\
  --data-raw '{"email":"admin@juice-sh.op","password":"x'"'"'y"}'`);
    expect(request.method).toBe("POST");
    expect(request.headers).toEqual([
      ["content-type", "application/json"],
      ["origin", "https://shop.example.com"],
    ]);
    expect(request.body).toBe(`{"email":"admin@juice-sh.op","password":"x'y"}`);
  });

  it("decodes Chrome $'…' ANSI-C quoting", () => {
    const { request } = parseCurl(
      `curl 'https://a.test/api' --data-raw $'{"note":"it\\'s\\nfine \\u00e9 \\x41"}'`,
    );
    expect(request.body).toBe(`{"note":"it's\nfine é A"}`);
  });

  it("imports Chrome 'Copy as cURL (cmd)' with caret escapes", () => {
    const command = [
      'curl ^"https://a.test/search?q=1^&r=^%^2F^" ^',
      '  -H ^"accept: */*^" ^',
      '  -H ^"content-type: application/json^" ^',
      '  --data-raw ^"^{^\\^"name^\\^":^\\^"a b^\\^",^\\^"path^\\^":^\\^"C:^\\^\\^\\^\\x^\\^"^}^"',
    ].join("\n");
    const { request, warnings } = parseCurl(command);
    expect(warnings).toEqual([]);
    expect(request.url).toBe("https://a.test/search?q=1&r=%2F");
    expect(request.headers).toEqual([
      ["accept", "*/*"],
      ["content-type", "application/json"],
    ]);
    expect(request.body).toBe('{"name":"a b","path":"C:\\\\x"}');
    expect(request.method).toBe("POST");
  });

  it("keeps newlines Chrome cmd encodes inside values", () => {
    const { request } = parseCurl('curl ^"https://a.test/^" --data-raw ^"line1^\n\nline2^"');
    expect(request.body).toBe("line1\nline2");
  });

  it("imports Firefox bash output with an explicit -X POST", () => {
    const { request } = parseCurl(
      `curl 'https://a.test/login' -X POST -H 'User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0' -H 'Accept: */*' -H 'Content-Type: application/x-www-form-urlencoded' -H 'Connection: keep-alive' --data-raw 'user=admin&pass=p%40ss'`,
    );
    expect(request.method).toBe("POST");
    expect(headerValue(request.headers, "Content-Type")).toBe("application/x-www-form-urlencoded");
    expect(headerValue(request.headers, "Connection")).toBe("keep-alive");
    expect(request.body).toBe("user=admin&pass=p%40ss");
  });

  it("imports Firefox Windows output with doubled quotes and %-breakouts", () => {
    const { request } = parseCurl(
      'curl.exe "https://a.test/?q=50"%"25" ^\n  -H "X-Note: say ""hi""" ^\n  --compressed',
    );
    expect(request.url).toBe("https://a.test/?q=50%25");
    expect(request.headers).toEqual([["X-Note", 'say "hi"']]);
  });

  it("joins repeated -d values with & and adds curl's form content type", () => {
    const { request } = parseCurl(
      "curl -d a=1 --data b=2 --data-ascii c=3 --data-binary 'd=4' http://a.test/f",
    );
    expect(request).toEqual({
      method: "POST",
      url: "http://a.test/f",
      headers: [["Content-Type", "application/x-www-form-urlencoded"]],
      body: "a=1&b=2&c=3&d=4",
    });
  });

  it("url-encodes --data-urlencode values like curl", () => {
    const { request } = parseCurl(
      "curl https://a.test --data-urlencode 'q=a b&c/d*!' --data-urlencode '=x y' --data-urlencode 'plain text'",
    );
    expect(request.body).toBe("q=a%20b%26c%2Fd%2A%21&x%20y&plain%20text");
  });

  it("moves data into the query with -G", () => {
    const { request } = parseCurl(
      "curl -G https://a.test/s?x=1 -d q=shoes --data-urlencode 'tag=red hot'",
    );
    expect(request).toEqual({
      method: "GET",
      url: "https://a.test/s?x=1&q=shoes&tag=red%20hot",
      headers: [],
      body: "",
    });
  });

  it("maps -u, -A, -e and -b to headers, with -H taking precedence", () => {
    const { request } = parseCurl(
      "curl -u 'admin:s3cr3t' -A 'penta/1.0' -e 'https://ref.test/;auto' -b sid=1 -b 'lang=en' -H 'User-Agent: custom' https://a.test",
    );
    expect(request.headers).toEqual([
      ["User-Agent", "custom"],
      ["Authorization", `Basic ${btoa("admin:s3cr3t")}`],
      ["Referer", "https://ref.test/"],
      ["Cookie", "sid=1; lang=en"],
    ]);
  });

  it("encodes non-ASCII -u credentials as UTF-8 and appends ':' when no password", () => {
    expect(
      headerValue(parseCurl("curl -u bob https://a.test").request.headers, "Authorization"),
    ).toBe(`Basic ${btoa("bob:")}`);
    expect(
      headerValue(parseCurl("curl -u 'ü:é' https://a.test").request.headers, "Authorization"),
    ).toBe("Basic w7w6w6k=");
  });

  it("builds a JSON request from --json", () => {
    const { request } = parseCurl(`curl --json '{"a":1}' https://a.test/api`);
    expect(request).toEqual({
      method: "POST",
      url: "https://a.test/api",
      headers: [
        ["Content-Type", "application/json"],
        ["Accept", "application/json"],
      ],
      body: '{"a":1}',
    });
    expect(
      headerValue(
        parseCurl(`curl -H 'Content-Type: application/vnd+json' --json '{}' https://a.test`).request
          .headers,
        "Content-Type",
      ),
    ).toBe("application/vnd+json");
  });

  it("uses HEAD for -I and lets -X override the inferred method", () => {
    expect(parseCurl("curl -I https://a.test").request.method).toBe("HEAD");
    expect(parseCurl("curl --head https://a.test").request.method).toBe("HEAD");
    expect(parseCurl("curl -X put -d x=1 https://a.test").request.method).toBe("PUT");
    expect(parseCurl("curl -XDELETE https://a.test/1").request.method).toBe("DELETE");
    expect(parseCurl("curl --request PATCH https://a.test/1").request.method).toBe("PATCH");
  });

  it("parses bundled short flags and attached values", () => {
    const { request, warnings } = parseCurl(
      "curl -sSLk -HX-Api-Key:abc -XPUT -dx=1 https://a.test",
    );
    expect(warnings).toEqual([]);
    expect(request.method).toBe("PUT");
    expect(headerValue(request.headers, "X-Api-Key")).toBe("abc");
  });

  it("rejects file bodies but accepts a literal @ in --data-raw", () => {
    for (const cmd of [
      "curl -d @body.json https://a.test",
      "curl --data-binary @payload.bin https://a.test",
      "curl --data-urlencode name@file.txt https://a.test",
      "curl --json @data.json https://a.test",
      "curl -T upload.txt https://a.test",
      "curl -H @headers.txt https://a.test",
    ]) {
      expect(() => parseCurl(cmd), cmd).toThrow("file bodies are not supported");
    }
    expect(parseCurl("curl --data-raw '@handle' https://a.test").request.body).toBe("@handle");
  });

  it("warns about unknown flags without consuming the next token", () => {
    const { request, warnings } = parseCurl(
      "curl --tcp-nodelay -Z -o out.html --max-time 5 --proxy http://127.0.0.1:8080 https://a.test/x",
    );
    expect(request.url).toBe("https://a.test/x");
    expect(warnings).toEqual(["Ignored unknown option --tcp-nodelay", "Ignored unknown option -Z"]);
  });

  it("warns about cookie files, form fields and extra URLs", () => {
    const { request, warnings } = parseCurl(
      "curl -b cookies.txt -F 'file=@a.png' https://a.test/one https://a.test/two",
    );
    expect(request.url).toBe("https://a.test/one");
    expect(warnings).toEqual([
      "Ignored cookie file cookies.txt: cookie files are not supported",
      "Ignored multipart field file=@a.png: --form is not supported",
      "Imported only the first URL; ignored https://a.test/two",
    ]);
  });

  it("handles --url, '--' and a URL without a scheme", () => {
    expect(parseCurl("curl --url https://a.test/u -s").request.url).toBe("https://a.test/u");
    expect(parseCurl("curl -- -weird.test/x").request.url).toBe("http://-weird.test/x");
    expect(parseCurl("curl localhost:3000/api").request.url).toBe("http://localhost:3000/api");
  });

  it("supports empty headers with 'Name;' and removal with 'Name:'", () => {
    const { request } = parseCurl(
      "curl -H 'X-Empty;' -A ua -H 'User-Agent:' -H 'Accept:' https://a.test",
    );
    expect(request.headers).toEqual([["X-Empty", ""]]);
  });

  it("handles bash double quotes and escaped spaces", () => {
    const { request } = parseCurl(
      'curl https://a.test/a\\ b -H "X-Q: \\"q\\" \\$HOME \\n" -d hello\\ world',
    );
    expect(request.url).toBe("https://a.test/a b");
    expect(headerValue(request.headers, "X-Q")).toBe('"q" $HOME \\n');
    expect(request.body).toBe("hello world");
  });

  it("reports unusable input", () => {
    expect(() => parseCurl("   ")).toThrow("paste a curl command");
    expect(() => parseCurl("wget https://a.test")).toThrow("must start with curl");
    expect(() => parseCurl("curl -s")).toThrow("no URL found");
    expect(() => parseCurl("curl 'https://a.test")).toThrow("unterminated single quote");
    expect(() => parseCurl("curl -H")).toThrow("-H needs a value");
    expect(() => parseCurl("curl ftp://a.test/file")).toThrow("unsupported URL scheme");
  });

  it("round-trips buildCurlCommand output", () => {
    const original: RawRequest = {
      method: "PUT",
      url: "https://api.example.test:8443/v2/items/7?expand=owner&x='y'",
      headers: [
        ["Content-Type", "application/json"],
        ["Authorization", "Bearer abc.def"],
        ["X-Quote", `it's "quoted" \\ back`],
        ["Cookie", "a=1; b=2"],
      ],
      body: `{"name":"O'Brien","tags":["a&b","c=d"],"note":"line1\nline2"}`,
    };
    expect(parseCurl(buildCurlCommand(original))).toEqual({ request: original, warnings: [] });
  });
});
