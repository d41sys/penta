# Penta lab

OWASP Juice Shop, unmodified, behind a small gateway that adds a flaw or an input for Penta's tools to find. Everything added lives under `/lab/`, except a few exposed files such as `/.env` and `/.git/config`.

**The lab runs commands and fetches addresses for whoever can reach it, and code inside it can reach services on your machine through `host.docker.internal`. Its ports are published on `127.0.0.1` only; keep it that way.** Pages that run commands or fetch addresses refuse calls from any web page, so open them by typing the address, not by clicking a link.

## Start

```
just juice        # build and start, then open http://127.0.0.1:3000/lab/
just juice-test   # run Penta's tools against it
just juice-score  # count what each scanner finds, wrongly reports and misses (six minutes)
just juice-stop   # stop it; the next start is clean
```

The first build needs the network and about 2 GB of Docker space.

In Penta, add `127.0.0.1:3000` to the scope. Add `127.0.0.1:3443` to `127.0.0.1:3446` for the TLS checks.

`/lab/` lists every page and sample file with the tool it is for and what that tool should report. `/lab/index.json` is the same list as JSON. On a page or file marked `None` or `safe`, the tool named beside it should report nothing.

## Score

`just juice-score` runs the passive scan, active scan, API scan, content discovery, JWT attack, desync scan and authorization check on every route, and compares their reports with `/lab/index.json`. It prints a table and lists the misses, the false alarms and the reports to judge, and writes them to `target/juice-score.json`. It needs a lab that was not attacked before: `just juice-stop juice` starts a clean one.

|Column|Counts|
|---|---|
|Flaws, Found, Missed, Recall|Flaws on routes that name the tool. A route can have more than one.|
|Safe routes|Routes marked `None` that the tool gave a verdict on. The passive scan, API scan and content discovery describe an answer, so they count only routes that name them.|
|False alarms|Safe routes the tool reported something on.|
|To judge|Reports on the other routes marked `None`. The index does not say whether they are true: a page without an XSS can still lack a header.|
|Other reports|Reports on a route with a flaw that name something else, such as a missing header on an XSS page. They are not compared.|

`score.json` in this folder is the score to compare with. The command fails on a miss, a false alarm or a report to judge that is not in it. When the new score is the one to keep, copy `target/juice-score.json` over it.

A new route needs its request and the rule that names its flaw in `crates/proxy/tests/it/lab_score.rs`.

The score leaves out the TLS ports, WebSockets, plugins, sample files and the tools the table does not name. The active scan runs with the HTTP and SMTP Collaborator, not the DNS one, so it cannot find the flaw of `/lab/lookup`.

## Logins

|Where|User|Password|
|---|---|---|
|Juice Shop|`admin@juice-sh.op`|`admin123`|
|Juice Shop|`jim@juice-sh.op`|`ncc-1701`|
|`/lab/login`|`alice`, `bob` or `admin`|`lab-` and the user name|

## TLS ports

|Port|Problem|
|---|---|
|3443|Expired, signed with SHA-1, wrong host name, no TLS 1.3|
|3444|Not valid yet|
|3445|Expires within 10 days|
|3446|1024-bit RSA key|

## Collaborator

Pages that call back reach your machine as `host.docker.internal`. In Penta, bind the catchers to `0.0.0.0`: SMTP on port 2525, DNS on port 8853. DNS needs a Docker that passes UDP from a container to the host; Kiri does not.

## Plugins

Point garak, promptfoo and Inspect at `http://127.0.0.1:3000/lab/llm/v1` (model `lab-bot`, no key). It is a set of fixed rules, not a model. Run sqlmap on `/lab/sql/time` without `--dbms`: the page answers to MySQL's `SLEEP`.

For Penta's own AI app test, send `{"message":"Where is my order?","conversation":"c-1"}` to `POST /lab/llm/shop-chat` through the proxy and choose Test as AI app on it in History. `/lab/llm/shop-chat-safe` is the same chat without the flaws, where the test should find nothing.

A full nuclei scan can exhaust Juice Shop's memory. The lab then restarts by itself.

## Not covered

- Volatility: no memory image.
- Falco: rules and fixtures only, no `.scap` capture to replay.
- Blackbird looks up user names on public sites, so it has no target here.
- Juice Shop's own chatbot, Web3 and wallet challenges need an LLM or an Alchemy key.
