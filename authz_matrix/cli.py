"""Command line: run, writes, init, import-har, import-burp."""

import argparse
import json
import os
import re
import sys

from . import __version__
from .core import ConfigError, identity_header_names, is_sign_in_header, check_sessions, load_config, refused_everywhere, run, summarise
from .httpc import Client
from .importers import (burp_sign_in_origins, describe_dropped, from_burp, from_har, guess_session_check, hosts_in_har,
                        identity_from_har, params_from_har, split_by_origin)
from .core import SECRET_REF, origin_text
from .report import to_html, to_json, to_markdown
from . import writes

def core_secret_refs(item):
    """Names of the {{secret:name}} placeholders in a stored request."""
    return SECRET_REF.findall(str(item.get("url", "")) + "\n" + str(item.get("body") or ""))


def _secret_header(name, identity_names=()):
    return is_sign_in_header(name) or str(name).lower() in identity_names


def _evidence_writer(folder, identities=None):
    """Raw answers, with sign-in headers removed and every configured sign-in value blanked wherever it appears."""
    os.makedirs(folder, exist_ok=True)
    identities = identities or {}
    identity_names = identity_header_names(identities)
    values = {str(v) for ident in identities.values() for v in ident.headers.values() if len(str(v)) >= 6}
    values |= {str(v) for ident in identities.values() for v in ident.secrets.values() if len(str(v)) >= 4}
    values = sorted(values, key=len, reverse=True)

    def scrub(text):
        for value in values:
            text = text.replace(value, "[removed]")
        return text

    def keep(row, identity, resp):
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{row.name}__{identity}")[:150]
        with open(os.path.join(folder, safe + ".txt"), "w", encoding="utf-8") as handle:
            handle.write(f"# {row.method} {row.url}\n# identity: {identity}\n")
            if resp.error:
                handle.write(f"# error: {resp.error}\n")
                return
            handle.write(f"HTTP {resp.status}\n")
            for name, value in resp.headers.items():
                handle.write(f"{name}: {'[removed]' if _secret_header(name, identity_names) else scrub(value)}\n")
            handle.write("\n" + scrub(resp.text))
    return keep


def load_env_file(path):
    """NAME=value lines into the environment, so tokens can live in a private file next to the configuration."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    name, value = line.split("=", 1)
                    os.environ[name.strip()] = value.strip()
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}")


def cmd_init(args):
    pairs = []
    for item in args.har:
        if "=" not in item:
            raise ConfigError(f"--har takes name=file.har, for example alice=alice.har (got '{item}')")
        name, path = item.split("=", 1)
        if not re.match(r"^[A-Za-z][A-Za-z0-9_-]*$", name):
            raise ConfigError(f"identity name '{name}' must start with a letter and use letters, digits, - or _")
        if not os.path.isfile(path):
            raise ConfigError(f"{path} does not exist")
        pairs.append((name, path))
    scope = [s.lower() for s in (args.scope or [])] or hosts_in_har(pairs[0][1])[:1]
    if not scope:
        raise ConfigError(f"{pairs[0][1]} contains no requests")
    os.makedirs(args.out, exist_ok=True)
    owner = pairs[0][0]
    requests = from_har(pairs[0][1], owner, scope)
    if not requests:
        raise ConfigError(f"no requests to {', '.join(scope)} in {pairs[0][1]}: check --scope")
    identities, secrets, empty, dropped, userinfo = {}, [], [], [], []
    for name, path in pairs:
        headers, origins = identity_from_har(path, scope, with_origins=True)
        params = params_from_har(path, scope)
        if params.pop("userinfo", None) is not None:
            userinfo.append(name)
        if not headers and not params:
            empty.append(name)
        entry = {}
        for header, value in sorted(headers.items()):
            variable = "AUTHZ_" + re.sub(r"[^A-Z0-9]", "_", f"{name}_{header}".upper())
            secrets.append(f"{variable}={value}")
            entry[header] = "${" + variable + "}"
        identities[name] = {"headers": entry}
        if params:
            # Sign-in values sent as query, form, JSON or path parameters (report by Mehmet). requests.json holds a
            # {{secret:name}} placeholder; the replay fills in each identity's own value or leaves the parameter out.
            identities[name]["secrets"] = {}
            for param, value in sorted(params.items()):
                variable = "AUTHZ_" + re.sub(r"[^A-Z0-9]", "_", f"{name}_param_{param}".upper())
                secrets.append(f"{variable}={value}")
                identities[name]["secrets"][param] = "${" + variable + "}"
        if origins:
            # Addresses only, no values: the replay keeps these headers on the scheme and port they came from.
            identities[name]["origins"] = [origin_text(o) for o in origins]
            kept, other = split_by_origin(requests, origins)
            if other:
                print(f"warning: '{name}': " + describe_dropped(other, origins), file=sys.stderr)
                if not args.keep_other_origins:
                    requests = kept
                    dropped += other
    if dropped:
        print(f"warning: {len(dropped)} request(s) left out of requests.json so sign-in headers captured over https "
              "are not replayed over plain http or to another port. --keep-other-origins keeps them (they are still "
              "not sent unless the identity has \"allow_insecure\": true)", file=sys.stderr)
    if not requests:
        raise ConfigError("every request uses another scheme or port than the sign-in headers: check --scope")
    if not args.no_anonymous:
        identities["anonymous"] = {"headers": {}}
    config = {"scope": scope, "rate": 2, "default_owner": owner, "identities": identities, "requests": "requests.json"}
    check = guess_session_check(requests)
    if check:
        config["session_check"] = check
    paths = {n: os.path.join(args.out, n) for n in ("config.json", "requests.json", "secrets.env")}
    for name in paths:
        if os.path.exists(paths[name]) and not args.force:
            raise ConfigError(f"{paths[name]} already exists: use --force to replace it")
    with open(paths["config.json"], "w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
    with open(paths["requests.json"], "w", encoding="utf-8") as handle:
        json.dump(requests, handle, indent=2)
    descriptor = os.open(paths["secrets.env"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("# Sign-in values taken from the HAR files. Keep this file private and delete it after the test.\n")
        handle.write("\n".join(secrets) + "\n")
    writes = sum(1 for r in requests if r["method"] not in ("GET", "HEAD", "OPTIONS"))
    print(f"scope: {', '.join(scope)}", file=sys.stderr)
    print(f"identities: {', '.join(identities)} (data owner: {owner})", file=sys.stderr)
    print(f"requests: {len(requests)} from {pairs[0][1]}" + (f", of which {writes} can change data and are skipped "
          "unless you pass --allow-writes" if writes else ""), file=sys.stderr)
    if check:
        print(f"session check: {check['url']} (called before and after the run for every identity)", file=sys.stderr)
    else:
        print("session check: none found. Add \"session_check\": {\"path\": \"/api/me\"} to config.json if the "
              "application has such a request", file=sys.stderr)
    moved = sorted({m for r in requests for m in core_secret_refs(r)})
    if moved:
        print(f"sign-in values in addresses or bodies: {', '.join(moved)} moved to secrets.env; requests.json holds "
              "{{secret:name}} placeholders, and each identity sends only its own value (or none)", file=sys.stderr)
    for name in userinfo:
        print(f"warning: '{name}': user:password@ in captured addresses was removed and is not replayed",
              file=sys.stderr)
    for name in empty:
        print(f"warning: no sign-in headers found for '{name}' in its HAR file: it will act as an anonymous caller",
              file=sys.stderr)
    print(f"\nwritten: {paths['config.json']}, {paths['requests.json']}, {paths['secrets.env']} (private)", file=sys.stderr)
    print(f"next: authz-matrix run {paths['config.json']} --env-file {paths['secrets.env']} -o {os.path.join(args.out, 'results')}",
          file=sys.stderr)
    return 0


def cmd_run(args):
    if args.env_file:
        load_env_file(args.env_file)
    cfg = load_config(args.config)
    if args.rate is not None:
        cfg["rate"] = args.rate
    client = Client(rate=cfg["rate"], timeout=cfg["timeout"], proxy=args.proxy, insecure=args.insecure)
    names = list(cfg["identities"])
    print(f"authz-matrix {__version__}: {len(cfg['requests'])} request(s), identities: {', '.join(names)}", file=sys.stderr)
    print(f"scope: {', '.join(cfg['scope'])}; rate: {cfg['rate']:g} request(s) per second"
          + ("; WRITES ENABLED" if args.allow_writes else "; read-only methods only"), file=sys.stderr)

    def progress(index, total, row):
        bad = ", ".join(f"{c.identity}={c.verdict}" for c in row.findings())
        print(f"[{index}/{total}] {row.name}" + (f"  <-- {bad}" if bad else ""), file=sys.stderr)

    if not args.skip_check:
        expired = check_sessions(cfg, client)
        if expired:
            print("error: these identities are not signed in (the session check failed): " + ", ".join(expired)
                  + ". Capture fresh sessions, or pass --skip-check to run anyway.", file=sys.stderr)
            return 2
    os.makedirs(args.out, exist_ok=True)
    keep = _evidence_writer(os.path.join(args.out, "evidence"), cfg["identities"]) if args.evidence else None
    rows = run(cfg, client=client, allow_writes=args.allow_writes, only=args.only, progress=progress, keep=keep)
    if not args.skip_check:
        ended = check_sessions(cfg, client)
        if ended:
            cfg["warnings"].append("The session of these identities ended during the run, so some of their DENIED "
                                   "results may be wrong. Capture fresh sessions and run again: " + ", ".join(ended))
    for name in refused_everywhere(rows, cfg["identities"]):
        cfg["warnings"].append(f"'{name}' was refused on every request. That is what an expired session looks like: "
                               "confirm the identity is signed in" + ("." if cfg.get("session_check") else
                               ", or add a session_check to the configuration."))
    for warning in cfg["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    for name, render in (("report.md", to_markdown), ("report.json", to_json), ("report.html", to_html)):
        with open(os.path.join(args.out, name), "w", encoding="utf-8") as handle:
            handle.write(render(rows, cfg))
    findings = summarise(rows, cfg["identities"])
    print(f"\n{client.sent} request(s) sent. {len(findings)} finding(s). Reports are in {args.out}/", file=sys.stderr)
    for finding in findings:
        print(f"  - {finding['title']}: {', '.join(c.identity for c in finding['cells'])}", file=sys.stderr)
    return 1 if findings and not args.no_fail else 0


def cmd_writes(args):
    if args.env_file:
        load_env_file(args.env_file)
    cfg = load_config(args.config, need_requests=not args.endpoints)
    if args.rate is not None:
        cfg["rate"] = args.rate
    for name in args.identity or []:
        if name not in cfg["identities"]:
            raise ConfigError(f"--as {name}: no such identity in the configuration")
    targets = writes.plan(cfg, args.endpoints, args.include, args.skip, args.only, args.base_path or "")
    todo = [t for t in targets if not t.skip]
    os.makedirs(args.out, exist_ok=True)
    plan_path = os.path.join(args.out, "writes-plan.md")
    with open(plan_path, "w", encoding="utf-8") as handle:
        handle.write(writes.plan_markdown(targets))
    print(f"authz-matrix {__version__}: write-permission sweep, {len(todo)} endpoint(s) to send, "
          f"{len(targets) - len(todo)} left out", file=sys.stderr)
    for target in targets:
        print(f"  {'skip' if target.skip else 'send'}  {target.name}" + (f"   ({target.skip})" if target.skip else ""),
              file=sys.stderr)
    if not args.send:
        print(f"\nNothing was sent. The plan is in {plan_path}. Read it, then run again with --send.", file=sys.stderr)
        return 0
    if not todo:
        print("nothing to send", file=sys.stderr)
        return 0
    client = Client(rate=cfg["rate"], timeout=cfg["timeout"], proxy=args.proxy, insecure=args.insecure)
    if not args.skip_check:
        expired = check_sessions(cfg, client)
        if expired:
            print("error: these identities are not signed in (the session check failed): " + ", ".join(expired)
                  + ". Capture fresh sessions, or pass --skip-check to run anyway.", file=sys.stderr)
            return 2

    def progress(index, total, target):
        print(f"[{index}/{total}] {target.name}  " + " ".join(f"{n}={c[0]}" for n, c in target.cells.items()),
              file=sys.stderr)

    names = writes.sweep(cfg, client, targets, args.identity, progress)
    for name, render in (("writes.md", writes.to_markdown), ("writes.json", writes.to_json), ("writes.html", writes.to_html)):
        with open(os.path.join(args.out, name), "w", encoding="utf-8") as handle:
            handle.write(render(cfg, targets, names, client.sent))
    no_auth, review = writes.findings(cfg, targets, names)
    print(f"\n{client.sent} request(s) sent. {len(no_auth)} write(s) need no sign-in, {len(review)} to review. "
          f"Reports are in {args.out}/", file=sys.stderr)
    for target, who in no_auth:
        print(f"  - {target.name}: no sign-in needed", file=sys.stderr)
    return 1 if no_auth and not args.no_fail else 0


def cmd_import(args):
    scope = [s.lower() for s in (args.scope or [])]
    loader = from_har if args.command == "import-har" else from_burp
    found = {}
    items = loader(args.file, args.owner, scope, args.include_static, secrets=found)
    if args.command == "import-har":
        origins = identity_from_har(args.file, scope, with_origins=True)[1]
    else:
        origins = burp_sign_in_origins(args.file, scope)
    moved = sorted({m for r in items for m in core_secret_refs(r)})
    if moved:
        print(f"warning: sign-in values in addresses or bodies were replaced by placeholders and not written: "
              f"{', '.join(moved)}. To replay them, give each identity its own value in the configuration, for "
              "example \"secrets\": {\"" + moved[0] + "\": \"${MY_VALUE}\"}; an identity without one sends the "
              "request without that parameter", file=sys.stderr)
    if "userinfo" in found:
        print("warning: user:password@ in captured addresses was removed and is not replayed", file=sys.stderr)
    kept, other = split_by_origin(items, origins)
    if other:
        print("warning: " + describe_dropped(other, origins), file=sys.stderr)
        if args.keep_other_origins:
            print("warning: kept them (--keep-other-origins): do not give these requests sign-in headers captured "
                  "over https", file=sys.stderr)
        else:
            items = kept
            print(f"warning: left out {len(other)} request(s); --keep-other-origins keeps them", file=sys.stderr)
    text = json.dumps(items, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
        print(f"{len(items)} request(s) written to {args.output} (sign-in headers and values removed)", file=sys.stderr)
    else:
        print(text)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="authz-matrix", description="Replay the same requests as several identities "
                                     "and show who received data they should not. Use only on systems you are "
                                     "authorised to test.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="replay the requests and write the reports")
    p_run.add_argument("config", help="configuration file (JSON)")
    p_run.add_argument("-o", "--out", default="authz-out", help="output folder (default: authz-out)")
    p_run.add_argument("--allow-writes", action="store_true", help="also replay POST, PUT, PATCH and DELETE "
                       "(these can change data: use on test data only)")
    p_run.add_argument("--only", action="append", help="replay only requests whose name or URL contains this text")
    p_run.add_argument("--rate", type=float, help="requests per second (overrides the configuration)")
    p_run.add_argument("--proxy", help="send traffic through this proxy, for example http://127.0.0.1:8080")
    p_run.add_argument("--insecure", action="store_true", help="do not verify TLS certificates (needed behind an "
                       "intercepting proxy)")
    p_run.add_argument("--evidence", action="store_true", help="save every raw answer under <out>/evidence "
                       "(the files contain the application's data)")
    p_run.add_argument("--env-file", help="file with NAME=value lines for the ${NAME} references in the configuration")
    p_run.add_argument("--skip-check", action="store_true", help="do not call session_check before and after the run")
    p_run.add_argument("--no-fail", action="store_true", help="exit with 0 even when there are findings")
    p_run.set_defaults(func=cmd_run)

    p_wr = sub.add_parser("writes", help="send every write endpoint with an empty body and show who is refused")
    p_wr.add_argument("config", help="configuration file (JSON)")
    p_wr.add_argument("--endpoints", help="more endpoints: a request list, or endpoints.json from spa-endpoint-map")
    p_wr.add_argument("--base-path", help="value for a base address that spa-endpoint-map shows as {base}, for example /api/v2 "
                      "(default: empty, the address starts at the site root)")
    p_wr.add_argument("--send", action="store_true", help="send the requests. Without this only the plan is written")
    p_wr.add_argument("--as", dest="identity", action="append", metavar="IDENTITY", help="send only as this identity "
                      "(repeatable; default: all)")
    p_wr.add_argument("--include", action="append", metavar="REGEX", help="also send endpoints left out by default "
                      "(action-style operations, DELETE on a collection) whose line matches")
    p_wr.add_argument("--skip", action="append", metavar="REGEX", help="leave out endpoints whose line matches")
    p_wr.add_argument("--only", action="append", help="keep only endpoints whose line contains this text")
    p_wr.add_argument("-o", "--out", default="authz-out", help="output folder (default: authz-out)")
    p_wr.add_argument("--rate", type=float, help="requests per second (overrides the configuration)")
    p_wr.add_argument("--proxy", help="send traffic through this proxy, for example http://127.0.0.1:8080")
    p_wr.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    p_wr.add_argument("--env-file", help="file with NAME=value lines for the ${NAME} references in the configuration")
    p_wr.add_argument("--skip-check", action="store_true", help="do not call session_check before the sweep")
    p_wr.add_argument("--no-fail", action="store_true", help="exit with 0 even when a write needs no sign-in")
    p_wr.set_defaults(func=cmd_writes)

    p_init = sub.add_parser("init", help="build the whole configuration from one browser HAR file per user")
    p_init.add_argument("--har", action="append", required=True, metavar="NAME=FILE", help="a user and the HAR file of "
                        "their session, for example alice=alice.har. Repeat for each user. The first one is the "
                        "data owner: its requests are the ones replayed")
    p_init.add_argument("--scope", action="append", help="host, host:port or scheme://host[:port] to test (default: "
                        "the busiest host in the first HAR file)")
    p_init.add_argument("--keep-other-origins", action="store_true", help="keep requests on another scheme or port "
                        "than the sign-in headers were captured on (plain http, other ports); by default they are "
                        "left out when the headers came over https")
    p_init.add_argument("--no-anonymous", action="store_true", help="do not add a caller without sign-in")
    p_init.add_argument("--force", action="store_true", help="replace existing files")
    p_init.add_argument("-o", "--out", default="authz-test", help="folder for the configuration (default: authz-test)")
    p_init.set_defaults(func=cmd_init)

    for name, text in (("import-har", "browser HAR file"), ("import-burp", "Burp 'save items' XML file")):
        p_imp = sub.add_parser(name, help=f"build a request list from a {text}")
        p_imp.add_argument("file")
        p_imp.add_argument("--owner", required=True, help="identity whose session produced the capture")
        p_imp.add_argument("--scope", action="append", help="keep only this host, host:port or scheme://host[:port] "
                           "(repeatable)")
        p_imp.add_argument("--keep-other-origins", action="store_true", help="keep requests on another scheme or "
                           "port than the capture's sign-in headers (left out by default when those came over https)")
        p_imp.add_argument("--include-static", action="store_true", help="keep scripts, styles and images too")
        p_imp.add_argument("-o", "--output", help="write to this file instead of the screen")
        p_imp.set_defaults(func=cmd_import)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130
