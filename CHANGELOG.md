# Changelog

## 1.1.0

- New command `writes`: a write-permission sweep. Every write endpoint (POST, PUT, PATCH, DELETE) is sent with an
  empty body as each identity, and the report shows who was refused (401, 403), who got as far as input validation
  (400, 422) and where an empty write was accepted. Identifiers in the address are replaced by values that cannot
  exist, the query string is dropped, and operations that act without a body are left out. The command writes a plan
  and sends nothing until it is run again with `--send`.
- `writes --endpoints` reads the endpoint list written by spa-endpoint-map, so write endpoints the test account never
  used are covered too.
- The lab has write endpoints with two planted bugs (a write without sign-in, and input validated before the role).

## 1.0.0

First release.

- `run`: replays each request as its owner and as every other identity, compares the answers and writes an HTML,
  Markdown and JSON report with a matrix and a finding list.
- `init`: builds the configuration from one browser HAR file per user; sign-in values go to a private `secrets.env`.
- `import-har`, `import-burp`: build a request list from a browser capture or a Burp "Save items" file.
- Session check before and after the run; read-only methods by default; enforced scope; rate limit.
