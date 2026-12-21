# authz-matrix

Replay the same requests as several users, and see who received data they should not.

Broken access control is the most common serious finding in web application and API penetration tests: user B can read
user A's invoice, a customer of one company can list the staff of another, or an endpoint answers without any sign-in.
`authz-matrix` checks for exactly that, across a whole request list, and produces a matrix you can read in a minute.

- **No dependencies.** Python 3.8 or newer, standard library only.
- **Read-only by default.** Only `GET`, `HEAD` and `OPTIONS` are replayed unless you pass `--allow-writes`, and not even those when they carry a method override (`X-HTTP-Method-Override` and similar, `_method=`), a GraphQL
  mutation (the word anywhere in the document counts), or a GraphQL operation the tool cannot see (stored or persisted).
- **A separate sweep for writes.** `authz-matrix writes` sends every write endpoint with an empty body and shows
  who is refused before the server looks at the input. [More below](#write-permission-sweep).
- **Scope is enforced.** A request to a host that is not in `scope` is never sent. Scope entries can pin the scheme
  and port (`https://app.example.com`, `app.example.com:443`).
- **Sign-in headers stay where they were captured.** `init` records the scheme and port (never the value) each
  user's sign-in headers came from. They are not sent over plain http or to another port, and requests that would
  need that are left out of `requests.json` (`--keep-other-origins` keeps them).
- **Polite.** Rate limited (two requests per second unless you change it), no redirects followed.

![The matrix: one row per request, one column per user, red where a user received someone else's data](docs/report.png)

> Use it only on systems you own or are authorised in writing to test.

## How it decides

For every request, the tool first calls it as the **owner** (the identity whose data it is). It then repeats the call
as every other identity and compares each answer with the owner's answer.

| Verdict | Meaning |
|---|---|
| `SAME` | The identity received the owner's data. This is a finding. |
| `PARTIAL` | The identity received part of the owner's data. Check by hand. |
| `DIFFERENT` | The identity got an answer with other content, usually its own data. Normal. |
| `DENIED` | Refused (401, 403, 404, a redirect to sign-in, or a body matching `denied_patterns`). Correct. |
| `ALLOWED` | Same data, and you listed this identity under `allow` for the request. |
| `EMPTY` | The same answer as the owner's, but the owner's answer holds no data (an empty list, `{"ok":true}`). Proves nothing. |
| `ERROR` | Network error or a 5xx answer. |

JSON answers are compared value by value, so key order and formatting do not matter. Other content is compared by its
words. Safe requests are sent twice as the owner: if a page changes by itself (timestamps, counters), the bar for
`SAME` is lowered to match.

## Try it in one minute

The repository contains a small API with access control bugs built in.

```sh
git clone https://github.com/pxlsecurity/authz-matrix && cd authz-matrix
python3 lab/server.py &                       # local only, broken on purpose
python3 -m authz_matrix run lab/config.json   # writes authz-out/report.md, .json and .html
```

Result:

```
[3/9] invoice 1001  <-- bob=SAME, carol=SAME
[5/9] tenant users  <-- carol=SAME
[6/9] report export  <-- carol=SAME, anonymous=SAME

4 finding(s). Reports are in authz-out/
  - invoice 1001: readable by other users: bob, carol
  - tenant users: readable by other users: carol
  - report export: readable without signing in: anonymous
  - report export: readable by other users: carol
```

Open `authz-out/report.html` for the coloured matrix shown above. Below the matrix, each finding quotes a few values
both users received (for example the IBAN on the invoice) as proof.

## Install

```sh
pip install git+https://github.com/pxlsecurity/authz-matrix     # gives the `authz-matrix` command
# or run from a clone without installing:
python3 -m authz_matrix --help
```

## Use it on a real test

**1. Record one browser session per user.** Sign in as each test user, click through the application with the
browser's developer tools open (Network tab), and save the session as a HAR file ("Save all as HAR"). Use the first
user to open the pages with the interesting data: that user is the data owner.

Good sets of users: two users of the same company, one user of another company, one lower role.

**2. Let the tool build the configuration.**

```sh
authz-matrix init --har alice=alice.har --har bob=bob.har --har other-co=carol.har -o test1
```

```
scope: app.example.com
identities: alice, bob, other-co, anonymous (data owner: alice)
requests: 184 from alice.har, of which 23 can change data and are skipped unless you pass --allow-writes
session check: https://app.example.com/api/me (called before and after the run for every identity)

written: test1/config.json, test1/requests.json, test1/secrets.env (private)
next: authz-matrix run test1/config.json --env-file test1/secrets.env -o test1/results
```

`init` takes each user's sign-in headers (authorisation header, cookies, API keys, session and anti-forgery tokens:
any header whose name looks like one) from their
HAR file and puts them in `secrets.env`, readable only by you. The configuration and the request list contain no
sign-in values, so you can keep them with your notes. An `anonymous` caller is added for you.

Sign-in values in the address or the body (`?access_token=`, `refresh_token=` in a form, `"id_token"` in a JSON
body, `;jsessionid=`, and similar names) go to `secrets.env` too. The request list holds a `{{secret:name}}`
placeholder instead, and each identity fills in only its own value; an identity without one (such as `anonymous`)
sends the request without that parameter. A `user:password@` part of an address is removed. `import-har` and
`import-burp` replace these values the same way and do not write them anywhere.

**3. Run.**

```sh
authz-matrix run test1/config.json --env-file test1/secrets.env -o test1/results
authz-matrix run test1/config.json --env-file test1/secrets.env --proxy http://127.0.0.1:8080 --insecure
```

Before and after the run, the tool calls the session check as every user. If someone's session has expired, it
stops (or warns, if it expired during the run) so that an expired session is never mistaken for good access control.

**4. Remove expected access.** If a colleague may see the data, add `"allow": ["bob"]` to that request in
`requests.json` and run again. What is left is your finding list.

**5. Delete `secrets.env`** when the test is over.

### Writing the configuration by hand

`init` is a shortcut; the files are plain JSON. `${NAME}` is read from the environment or from `--env-file`.

```json
{
  "scope": ["app.example.com"],
  "rate": 2,
  "default_owner": "alice",
  "session_check": {"path": "/api/me"},
  "base_url": "https://app.example.com",
  "identities": {
    "alice":     {"headers": {"Authorization": "Bearer ${ALICE_TOKEN}"}},
    "bob":       {"headers": {"Cookie": "session=${BOB_SESSION}"}},
    "anonymous": {"headers": {}}
  },
  "requests": [
    {"name": "invoice", "path": "/api/invoices/1001"},
    {"name": "team", "path": "/api/team", "allow": ["bob"]}
  ]
}
```

Requests can also come from Burp Suite: select items in the proxy history, choose "Save items", then
`authz-matrix import-burp items.xml --owner alice --scope app.example.com -o requests.json`.
Both ways of saving (with and without base64 encoding) are read. The importer was checked against exports from
Burp Suite 2026.11.

## Write-permission sweep

Reads tell you who can see data. This tells you who may *change* it, without replaying real changes.

A request that changes data names the record and the new values in its body. Sent with an empty body it cannot
change an existing record, but the server must still decide whether the caller may use the operation at all. The
status code shows which came first, the permission check or the input check:

| Verdict | Answer | Meaning |
|---|---|---|
| `REFUSED` | 401, 403, redirect to sign-in | The permission was checked and the caller was refused. |
| `REACHED` | 400, 409, 415, 422 | The request got past the permission check and was stopped by input validation. |
| `ACCEPTED` | 2xx | The server accepted an empty write. |
| `UNCLEAR` | 404, 405 and similar | Not found for this caller. Proves nothing. |
| `ERROR` | network error, 429, 5xx | No conclusion. |

![The sweep on the lab: one row per write endpoint, one column per user](docs/writes.png)

```sh
authz-matrix writes config.json                    # writes the plan, sends nothing
authz-matrix writes config.json --send             # sends, and writes writes.html, writes.md, writes.json
```

The first command lists what would be sent and what is left out. Read it before you send. Three things keep the
sweep from changing data:

- **Empty body.** Every request goes out with `{}` (or an empty form), never with the captured body.
- **Identifiers replaced.** Numbers, UUIDs and long tokens in the address become values that cannot exist
  (`/users/42` becomes `/users/0`), and the query string and `;path-parameters` are dropped.
- **Operations that act without a body are left out**: sign out everywhere, run a job, reset, checkout, claim,
  redeem, truncate and similar words in the address, and `DELETE` on an address without an identifier. The words are
  found behind percent-encoding, `;path-parameters` and inside camelCase names (`/api/%64elete`, `/api/bulkDelete`). Bring one back with `--include REGEX`;
  take more out with `--skip REGEX`.

The write endpoints come from the requests in your configuration (the `POST`, `PUT`, `PATCH` and `DELETE` requests of
the captured session). To cover operations your test account never used, add the endpoint list from
[spa-endpoint-map](https://github.com/pxlsecurity/spa-endpoint-map), which reads them from the application's
JavaScript:

```sh
spamap scan saved-bundles -o map
authz-matrix writes config.json --endpoints map/endpoints.json --env-file secrets.env --send
```

Reading the result:

- **A write that needs no sign-in** (`REACHED` or `ACCEPTED` for the anonymous caller) is reported as a finding and
  sets exit code 1. Registration and sign-in endpoints are meant to be open: judge each line.
- **To review** lists signed-in callers that got past the permission check. That is correct when the role is meant
  to use the operation, and a finding when it is not (a normal user reaching an administration endpoint). Lines with
  a sensitive-looking address come first, and the report says when another signed-in identity was refused on the
  same endpoint.
- An answer that is the same for every identity, anonymous included, may be a generic reply from a gateway. The
  matrix shows the first 140 characters of each answer so you can tell.

Use a test environment or test accounts. An empty body cannot change an existing record, but a create operation
that does not validate its input can store an empty record, and an operation the skip list does not recognise may
act. `ACCEPTED` cells show where that may have happened.

| Option | Meaning |
|---|---|
| `--send` | Send the requests. Without it only the plan is written. |
| `--endpoints FILE` | More endpoints: a request list, or `endpoints.json` from spa-endpoint-map. |
| `--base-path PATH` | Value for a base address that spa-endpoint-map shows as `{base}` (default: the site root). |
| `--as IDENTITY` | Send only as this identity. Repeatable. |
| `--include REGEX`, `--skip REGEX`, `--only TEXT` | Bring back, leave out or select endpoints. |
| `--rate`, `--proxy`, `--insecure`, `--env-file`, `--skip-check`, `--no-fail`, `-o` | As for `run`. |

## Configuration reference

| Key | Default | Meaning |
|---|---|---|
| `scope` | required | What you may test: `host`, `host:port` or `scheme://host[:port]`. A bare `host` matches any scheme and port; a scheme without a port means its default port, so `https://host` and `host:443` both match `https://host/...`. Anything else is skipped. |
| `identities` | required | Name → `headers`, optional `secrets`, `origins` and `allow_insecure`. An identity without headers or secrets counts as anonymous. `secrets` maps a parameter name to this identity's value for `{{secret:name}}` placeholders in requests. `origins` (written by `init`, for example `["https://app.example.com:443"]`) lists where the headers were captured: they are sent only to that scheme and port. `allow_insecure: true` lifts this for one identity. |
| `allow_http_identities` | `false` | Without `origins`, sign-in headers go over plain http only when no address in the configuration uses https (a lab). Set this to send them over http anyway. |
| `requests` | required | A list, or the name of a JSON file with the list. |
| `base_url` | empty | Prefix for requests that use `path` and not `url`. |
| `default_owner` | none | Owner for requests without their own `owner`. |
| `rate` | `2` | Requests per second. `0` means no limit. |
| `session_check` | none | A request (`path` or `url`, optional `expect` pattern) that answers 2xx only while a user is signed in. Called for every identity before and after the run. |
| `timeout` | `20` | Seconds per request. |
| `same_threshold` | `0.9` | Similarity from which an answer counts as `SAME`. |
| `partial_threshold` | `0.5` | Similarity from which an answer counts as `PARTIAL`. |
| `denied_patterns` | `[]` | Regular expressions that mark a 200 answer as refused, for example `"access denied"`. |

A request has `method` (default `GET`), `url` or `path`, and optional `name`, `headers`, `body`, `owner`, `allow`.

## Options

| Option | Meaning |
|---|---|
| `--allow-writes` | Also replay `POST`, `PUT`, `PATCH`, `DELETE`. These can change data: use test data only. |
| `--only TEXT` | Replay only requests whose name or URL contains the text. Repeatable. |
| `--rate N` | Requests per second, overriding the configuration. |
| `--proxy URL`, `--insecure` | Send through a proxy; skip TLS verification. |
| `--env-file FILE` | Read `NAME=value` lines for the `${NAME}` references in the configuration. |
| `--skip-check` | Do not call `session_check`. |
| `--evidence` | Save every raw answer under `<out>/evidence`. These files contain application data. |
| `--no-fail` | Exit with 0 even when there are findings (the default exit code with findings is 1). |

## Limits

- Checked on OWASP Juice Shop 17 with two registered users: it reported the four endpoints that give one user
  another user's data (basket, basket item, user record, user list) and none of the protected ones (addresses,
  cards). It has not yet been used on a large application.

- The write-permission sweep was checked on OWASP Juice Shop with 41 write endpoints taken from its JavaScript by
  spa-endpoint-map: 37 sent, 4 left out (checkout, password reset, erasure request, disabling two-factor sign-in).
  It reported six writes that need no sign-in. Two are open by design (registration and its security answer); the
  others include changing a product review without signing in. It also showed the cost of the method: Juice Shop
  does not validate several create operations, so empty addresses, cards and complaints were stored for the test
  users.
- The sweep reads status codes. An application that answers 200 with an error inside, or 404 for everything it
  refuses, gives `ACCEPTED` or `UNCLEAR` where a person would see a refusal: add `denied_patterns` for the first
  case.
- It compares answers; it does not understand your business rules. `SAME` on content that is meant to be shared is
  not a vulnerability: add the identities to `allow`.
- It tests the object identifiers present in the captured requests. Capture as the user who owns interesting data.
- Sessions captured in a HAR file expire. Run soon after recording; the session check tells you when one has ended.
- A request that needs a fresh one-time token (for example an anti-forgery token in the body) will fail for everyone.
- An answer without data looks the same for everybody. It is marked `EMPTY` and not counted as a finding: give
  the owner some data (an order, a document) and run again.

## Tests

```sh
python3 -m unittest discover -s tests
```

---

Published by [PXLSec](https://pxlsec.com/) (PXLSecurity LTD., Sofia, Bulgaria): independent penetration testing and
offensive security since 2014. Code is licensed under the [MIT licence](LICENSE). Questions: hello@pxlsec.com.
