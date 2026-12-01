# Changelog

## 1.0.0

First release.

- `run`: replays each request as its owner and as every other identity, compares the answers and writes an HTML,
  Markdown and JSON report with a matrix and a finding list.
- `init`: builds the configuration from one browser HAR file per user; sign-in values go to a private `secrets.env`.
- `import-har`, `import-burp`: build a request list from a browser capture or a Burp "Save items" file.
- Session check before and after the run; read-only methods by default; enforced scope; rate limit.
