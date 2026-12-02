# authz-matrix

[![tests](https://github.com/pxlsecurity/authz-matrix/actions/workflows/tests.yml/badge.svg)](https://github.com/pxlsecurity/authz-matrix/actions/workflows/tests.yml)

Replay the same requests as several users, and see who received data they should not.

Broken access control is the most common serious finding in web application and API penetration tests: user B can read
user A's invoice, a customer of one company can list the staff of another, or an endpoint answers without any sign-in.
`authz-matrix` checks for exactly that, across a whole request list, and produces a matrix you can read in a minute.

- **No dependencies.** Python 3.8 or newer, standard library only.
- **Read-only by default.** Only `GET`, `HEAD` and `OPTIONS` are replayed unless you pass `--allow-writes`.
- **Scope is enforced.** A request to a host that is not in `scope` is never sent.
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

`init` takes each user's sign-in headers (authorisation header, cookies, API key, anti-forgery header) from their
HAR file and puts them in `secrets.env`, readable only by you. The configuration and the request list contain no
sign-in values, so you can keep them with your notes. An `anonymous` caller is added for you.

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

## Configuration reference

| Key | Default | Meaning |
|---|---|---|
| `scope` | required | Hosts (`host` or `host:port`) you may test. Anything else is skipped. |
| `identities` | required | Name → `headers`. An identity without headers counts as anonymous. |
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
