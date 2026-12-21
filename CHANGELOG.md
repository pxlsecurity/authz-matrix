# Changelog

## Unreleased

- Sign-in values in the query string, `;path-parameters`, a form body or a top-level JSON object (`access_token`,
  `refresh_token`, `id_token`, `password`, `api_key`, `jsessionid` and similar names) and `user:password@` in the
  address no longer survive `init`, `import-har` and `import-burp` (reported by Mehmet). The request list holds a
  `{{secret:name}}` placeholder; `init` moves each user's values to `secrets.env` and the identity's new `secrets`
  setting. The replay and the session check fill in the calling identity's own value or leave the parameter out, so
  the owner's value is never sent as another identity or anonymously, and evidence files blank these values.
- `writes` recognises operations that act without a body behind percent-encoding (also double), `;path-parameters`
  and camelCase or PascalCase names (`/api/%64elete`, `/api/delete;jsessionid=x`, `/api/bulkDelete`,
  `/api/forceLogout`), and knows more verbs (truncate, destroy, drop, void, claim, redeem, spend, burn, grant, settle,
  payout, unlink, detach, disconnect and others). Path parameters are no longer sent (reported by Mehmet).
- Sign-in headers stay on the scheme and port they were captured on (reported by musehunt15). `init` records the
  origin of each user's sign-in headers (address only, no value); the replay, the session check and the write sweep
  do not send them over plain http or to another port, and `init`, `import-har` and `import-burp` leave such
  requests out with a warning (`--keep-other-origins` keeps them). Hand-written identities without an origin get no
  sign-in headers over plain http when the configuration uses https anywhere; `allow_http_identities` and the
  per-identity `allow_insecure` allow it explicitly.
- Scope entries can be `host`, `host:port` or `scheme://host[:port]`, with default ports filled in, so
  `app.example.com:443` and `https://app.example.com` now match `https://app.example.com/...`.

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
