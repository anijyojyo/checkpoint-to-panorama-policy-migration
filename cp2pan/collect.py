"""Optional online source reader. Uses only fixed Check Point show commands."""
import argparse
import json
import subprocess
import sys
from pathlib import Path

from .intake import _pairs, assemble

QUERIES = ("hosts", "networks", "address-ranges", "dns-domains", "groups",
           "services-tcp", "services-udp", "service-groups")


def capture(out, session, layer, limit=100, manager=None, timeout=120):
    if not session.is_file() or not (1 <= limit <= 500 and 1 <= timeout <= 3600):
        raise ValueError("provide an existing session file, limit 1..500 and timeout 1..3600")
    for item in [layer] + ([manager] if manager is not None else []):
        if not item or item.startswith("-") or any(ord(ch) < 32 for ch in item):
            raise ValueError("invalid management host or layer name")
    session = session.resolve()
    if session.is_relative_to(out.resolve()):
        raise ValueError("the existing SID file must be outside the capture directory")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    marker = out / ".incomplete"
    marker.touch(exist_ok=False)
    base = ["mgmt_cli", "-s", str(session)]
    if manager:
        base += ["-m", manager]

    def collect(query, relative, array, extra=()):
        des = out / relative
        des.mkdir(parents=True)
        paths, offset, total = [], 0, None
        while True:
            cmd = base + ["show", query, *extra, "details-level", "full", "offset",
                          str(offset), "limit", str(limit), "--format", "json"]
            try:
                res = subprocess.run(cmd, capture_output=True, timeout=timeout,
                                     stdin=subprocess.DEVNULL, check=False)
            except subprocess.TimeoutExpired as exc:
                raise ValueError(f"show {query} timed out at offset {offset}") from exc
            if res.returncode:
                raise ValueError(f"show {query} failed at offset {offset} (exit {res.returncode}); check session and permissions")
            page = json.loads(res.stdout.decode("utf-8-sig"), object_pairs_hook=_pairs)
            if (not isinstance(page, dict) or "code" in page or "errors" in page
                    or not isinstance(page.get(array), list)
                    or any(type(page.get(k)) is not int for k in ("from","to","total"))):
                raise ValueError(f"show {query} offset {offset}: bad response or missing bounds")
            if query == "access-rulebase" and page.get("name") != layer:
                raise ValueError("response layer name differs from requested layer")
            start, end, new_total = (page[k] for k in ("from", "to", "total"))
            if total is None:
                total = new_total
            empty = (offset == 0 and start in (0, 1) and end == total == 0 and page[array] == [])
            if (total != new_total or total < 0
                    or not (empty or (start == offset+1 and start <= end <= total))):
                raise ValueError(f"show {query} offset {offset}: no forward progress, overlap or changed total")
            file = des / f"page-{offset:06d}.json"
            with file.open("xb") as buf:
                buf.write(res.stdout)
            paths.append(file.relative_to(out).as_posix())
            if end == total:
                return paths
            offset = end

    rules = collect("access-rulebase", "access", "rulebase", ("name", layer, "use-object-dictionary", "true"))
    sets = [collect(q, "inventory/"+q, "objects") for q in QUERIES]
    pending = out / "manifest.partial.json"
    pending.write_text(json.dumps({"rule_pages":rules,"object_sets":sets}, indent=2)+"\n", encoding="utf-8")
    assemble(pending)  # Before publishing: check counts, numbering, layer identity and object conflicts.
    pending.rename(out/"manifest.json")
    marker.unlink()
    return out/"manifest.json"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--session-file", type=Path, required=True, help="existing read-only mgmt_cli SID file, outside output")
    p.add_argument("--layer", required=True, help="exact access layer name within the authenticated domain")
    p.add_argument("--management", help="management server for the same session, when required")
    p.add_argument("--limit", type=int, default=100)
    p.add_argument("--timeout", type=int, default=120, help="seconds per request")
    p.add_argument("--out", type=Path, required=True, help="new private working directory")
    a = p.parse_args(argv)
    try:
        print(f"Validated capture: {capture(a.out, a.session_file, a.layer, a.limit, a.management, a.timeout)}")
    except (OSError, ValueError, RecursionError) as exc:
        print(f"Collection stopped: {exc}. Discard any incomplete capture and retry in a NEW directory.",file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
