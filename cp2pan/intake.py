"""Join explicitly selected Check Point JSON pages on disk. Never contacts a device."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .members import merge_members


def _pairs(items):
    result = {}
    for key, val in items:
        if key in result:
            raise ValueError(f"repeated JSON field: {key}")
        result[key] = val
    return result


def _read(path):
    if not path.is_file():
        raise ValueError(f"expected a regular JSON file: {path.name}")
    raw = path.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_pairs)
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f"{path.name}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or "code" in data or "errors" in data:
        raise ValueError(f"{path.name}: not a successful JSON object response")
    return data, hashlib.sha256(raw).hexdigest()


def _rules(items):
    for row in items:
        if not isinstance(row, dict):
            raise ValueError("non-object in rulebase")
        if row.get("type") == "access-section":
            if not isinstance(row.get("rulebase"), list):
                raise ValueError("incomplete access-section")
            yield from _rules(row["rulebase"])
        elif row.get("type") == "access-rule":
            yield row
        else:
            raise ValueError("unexpected record in rulebase; export an access layer")


def _scalar(obj, key):
    val = obj.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"expected nonempty {key} in source response")
    return val


def _join_catalog(index, incoming):
    """One UID may appear as a summary and as a fuller record, never overwrite a conflict."""
    if not isinstance(incoming, dict):
        raise ValueError("catalog entry must be an object")
    uid = _scalar(incoming, "uid")
    for k in ("name", "type"):
        _scalar(incoming, k)
    known = index.setdefault(uid, {})
    for key, value in incoming.items():
        if key in known:
            # The rule dictionary and gateway inventory can provide different
            # display/audit metadata for the same UID. Neither affects matching.
            if key in {"icon", "meta-info"}:
                continue
            if key == "members":
                try:
                    known[key] = merge_members(known[key], value)
                except ValueError as exc:
                    raise ValueError(f"conflicting definitions for object UID {uid}, field members: {exc}") from exc
                continue
            if json.dumps(known[key], sort_keys=True) != json.dumps(value, sort_keys=True):
                raise ValueError(
                    f"conflicting definitions for object UID {uid}, field {key}; recollect"
                )
            continue  # equivalent: keep the first representation
        known[key] = value


def assemble(manifest):
    """Return (layer, objects, provenance) without writing output."""
    manifest = Path(manifest).resolve()
    spec, manifest_digest = _read(manifest)
    extra = set(spec) - {"rule_pages", "object_sets"}
    if extra:
        raise ValueError("unexpected manifest keys: " + ", ".join(sorted(extra)))
    root = manifest.parent
    seen_files = set()
    input_digests = {}
    catalog = {}
    layer = {}
    rule_ids = set()

    def load(rel):
        if (
            not isinstance(rel, str)
            or not rel
            or Path(rel).is_absolute()
            or ".." in Path(rel).parts
        ):
            raise ValueError(
                "manifest must contain relative JSON paths inside its directory"
            )
        p = (root / rel).resolve()
        if root not in p.parents or p.suffix.lower() != ".json":
            raise ValueError("manifest path escapes its directory or is not JSON")
        if p in seen_files:
            raise ValueError(f"duplicate input file: {rel}")
        seen_files.add(p)
        data, input_digests[rel] = _read(p)
        return data

    def read_set(files, key):
        if not isinstance(files, list) or not files:
            raise ValueError(f"empty or missing page list for {key}")
        pages = []
        for path in files:
            p = load(path)
            if not isinstance(p.get(key), list):
                raise ValueError(f"{path}: missing {key} list")
            for k in ("from", "to", "total"):
                if type(p.get(k)) is not int:
                    raise ValueError(f"{path}: missing integer pagination field {k}")
            pages.append((p["from"], path, p))
        pages.sort(key=lambda x: x[0])
        total, next_from = pages[0][2]["total"], 1
        if total < 0:
            raise ValueError("negative total")
        for start, path, p in pages:
            if total == 0:
                if len(pages) != 1 or p["to"] != 0 or start not in (0, 1) or p[key]:
                    raise ValueError(f"{path}: inconsistent empty result")
                continue
            if (
                p["total"] != total
                or start != next_from
                or not (start <= p["to"] <= total)
            ):
                raise ValueError(f"{path}: missing, overlapping or inconsistent page")
            size = sum(1 for _ in _rules(p[key])) if key == "rulebase" else len(p[key])
            if size != p["to"] - start + 1:
                raise ValueError(f"{path}: page size differs from reported bounds")
            next_from = p["to"] + 1
        if next_from != total + 1:
            raise ValueError(
                f"incomplete {key} pages: last index {next_from - 1}, expected {total}"
            )
        return [p for _, _, p in pages]

    base = read_set(spec.get("rule_pages"), "rulebase")
    last = 0
    header = None
    for page in base:
        uid, name = _scalar(page, "uid"), _scalar(page, "name")
        attributes = {
            k: v
            for k, v in page.items()
            if k not in {"rulebase", "objects-dictionary", "from", "to", "total"}
        }
        if header is None:
            header = attributes
            layer = {**attributes, "rulebase": []}
        elif (uid, name) != (layer["uid"], layer["name"]):
            raise ValueError("manifest mixes access layers; use one manifest per layer")
        elif json.dumps(attributes, sort_keys=True) != json.dumps(
            header, sort_keys=True
        ):
            raise ValueError("inconsistent access layer attributes; recollect")
        for r in _rules(page["rulebase"]):
            number, rid = r.get("rule-number"), _scalar(r, "uid")
            last += 1
            if rid in rule_ids or type(number) is not int or number != last:
                raise ValueError("duplicate rule UID or non-contiguous rule-number")
            rule_ids.add(rid)
        layer["rulebase"].extend(page["rulebase"])
        embedded = page.get("objects-dictionary", [])
        if not isinstance(embedded, list):
            raise ValueError("expected objects-dictionary array")
        for entry in embedded:
            _join_catalog(catalog, entry)
    if not last:
        raise ValueError("empty access layer; refusing to produce an empty migration")
    sets = spec.get("object_sets", [])
    if not isinstance(sets, list):
        raise ValueError("object_sets must be an array of page lists")
    for pages in sets:
        obj_ids = set()
        for page in read_set(pages, "objects"):
            for entry in page["objects"]:
                _join_catalog(catalog, entry)
                if entry["uid"] in obj_ids:
                    raise ValueError(
                        f"duplicate object UID across pages of one object set: {entry['uid']}"
                    )
                obj_ids.add(entry["uid"])
    layer.update({"from": 1, "to": last, "total": last})
    receipt = {
        "manifest_sha256": manifest_digest,
        "page_sha256": input_digests,
        "access_layer_uid": layer["uid"],
        "source_rule_count": last,
        "distinct_object_uids": len(catalog),
    }
    return layer, [catalog[k] for k in sorted(catalog)], receipt


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument(
        "--manifest",
        type=Path,
        required=True,
        help="JSON manifest of pages (see docs/EXPORT.md)",
    )
    cli.add_argument(
        "--out", type=Path, required=True, help="NEW private output directory"
    )
    args = cli.parse_args(argv)
    try:
        layer, catalog, receipt = assemble(args.manifest)
        args.out.mkdir(parents=True, exist_ok=False)
        for name, data in (
            ("layer", layer),
            ("objects", catalog),
            ("intake-receipt", receipt),
        ):
            (args.out / (name + ".json")).write_text(
                json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
            )
        print(
            f"{len(catalog)} object UIDs; {layer['total']} rules. Local inputs prepared: {args.out}"
        )
    except (OSError, ValueError, RecursionError) as exc:
        print(f"intake: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
