"""Validate the Sigma rules shipped in each pack against the Sigma rule specification.

First checks the folder layout (packs/<os>/<pack>/pack.yml + sigma/), then scans
every pack's sigma/ directory (packs/<os>/<pack>/sigma/**/*.yml) and checks that each
file is well-formed YAML and a structurally valid Sigma detection rule: required
fields, field types and enums, logsource, detection/condition consistency, value
modifiers, and duplicate rule ids within a pack.

Findings are reported as ERROR (the rule is broken or violates the spec) or WARNING
(the rule loads but something looks wrong). The exit code is 1 when any error is
found, or any warning with --strict, so this can gate CI.

Usage:
    python tools/validate_packs.py                          # every pack
    python tools/validate_packs.py --pack windows/essential # one pack
    python tools/validate_packs.py --pack windows/hunting linux/essential
    python tools/validate_packs.py --strict                 # warnings also fail
    python tools/validate_packs.py --errors-only            # hide warnings
    python tools/validate_packs.py --github                 # CI: PR annotations + job summary
    python tools/validate_packs.py --skip-os macos          # leave out one OS's packs
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKS_DIR = REPO_ROOT / "packs"

# --------------------------------------------------------------------------- #
# Sigma specification constants
# https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
# --------------------------------------------------------------------------- #

REQUIRED_FIELDS = ("title", "logsource", "detection")

KNOWN_FIELDS = {
    "title", "id", "related", "name", "taxonomy", "status", "description", "license",
    "author", "references", "date", "modified", "tags", "logsource", "detection",
    "fields", "falsepositives", "level", "scope",
}  # fmt: skip

# Extra top-level fields used by the upstream SigmaHQ repository (not in the spec).
UPSTREAM_FIELDS = {"regression_tests_path", "simulation"}

STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
RELATED_TYPES = {"derived", "obsolete", "merged", "renamed", "similar"}
LOGSOURCE_FIELDS = {"category", "product", "service", "definition"}

MODIFIERS = {
    # string matching
    "contains", "startswith", "endswith", "all", "exists", "cased",
    # encodings / transformations
    "base64", "base64offset", "wide", "utf16", "utf16le", "utf16be", "windash",
    # regular expressions and their flags
    "re", "i", "m", "s",
    # network, numeric, references, placeholders
    "cidr", "gt", "gte", "lt", "lte", "fieldref", "expand",
    # time parts
    "minute", "hour", "day", "week", "month", "year",
}  # fmt: skip
REGEX_FLAGS = {"i", "m", "s"}

CONDITION_KEYWORDS = {"and", "or", "not", "of", "all", "them"}

TITLE_MAX_LEN = 256
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TAG_RE = re.compile(r"^[a-z0-9_-]+\.[a-z0-9._-]+$")
CONDITION_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Finding:
    path: Path
    severity: str  # "ERROR" | "WARNING"
    message: str

    def __str__(self) -> str:
        return f"{self.severity:<7} {self.path.relative_to(REPO_ROOT).as_posix()}: {self.message}"


class Reporter:
    """Collects findings for one file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.findings: list[Finding] = []

    def error(self, message: str) -> None:
        self.findings.append(Finding(self.path, "ERROR", message))

    def warn(self, message: str) -> None:
        self.findings.append(Finding(self.path, "WARNING", message))


# --------------------------------------------------------------------------- #
# YAML loading
# --------------------------------------------------------------------------- #


class StrictLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys instead of silently keeping the last."""


def _construct_mapping(loader: StrictLoader, node: yaml.MappingNode, deep: bool = False) -> dict:
    seen: set[Any] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark
            )
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def load_rule(path: Path, rep: Reporter) -> dict | None:
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        rep.error("file is not valid UTF-8")
        return None
    try:
        docs = list(yaml.load_all(text, Loader=StrictLoader))
    except yaml.YAMLError as exc:
        rep.error(f"invalid YAML: {' '.join(str(exc).split())}")
        return None

    docs = [d for d in docs if d is not None]
    if not docs:
        rep.error("file is empty")
        return None
    if len(docs) > 1:
        rep.error(f"contains {len(docs)} YAML documents; packs expect one rule per file")
        return None
    if not isinstance(docs[0], dict):
        rep.error(f"top level must be a mapping, got {type(docs[0]).__name__}")
        return None
    return docs[0]


# --------------------------------------------------------------------------- #
# Field checks
# --------------------------------------------------------------------------- #


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _check_date(rule: dict, key: str, rep: Reporter) -> dt.date | None:
    if key not in rule:
        return None
    value = rule[key]
    # Unquoted YYYY-MM-DD is parsed by YAML as a date, which is fine.
    if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
        return value
    if isinstance(value, str) and DATE_RE.match(value):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            pass
    rep.error(f"'{key}' must be a date in YYYY-MM-DD format, got {value!r}")
    return None


def check_metadata(rule: dict, rep: Reporter) -> None:
    for key in REQUIRED_FIELDS:
        if key not in rule:
            rep.error(f"missing required field '{key}'")

    for key in rule:
        if key not in KNOWN_FIELDS and key not in UPSTREAM_FIELDS:
            rep.warn(f"non-standard top-level field '{key}'")

    if "correlation" in rule or "filter" in rule:
        rep.error("correlation/filter rules are not supported in packs")

    title = rule.get("title")
    if "title" in rule:
        if not isinstance(title, str) or not title.strip():
            rep.error("'title' must be a non-empty string")
        elif len(title) > TITLE_MAX_LEN:
            rep.warn(f"'title' is longer than {TITLE_MAX_LEN} characters")

    if "id" not in rule:
        rep.warn("missing 'id'; packs reference rules by id")
    elif not isinstance(rule["id"], str) or not UUID_RE.match(rule["id"]):
        rep.error(f"'id' must be a lowercase UUID, got {rule['id']!r}")

    if "related" in rule:
        related = rule["related"]
        if not isinstance(related, list):
            rep.error("'related' must be a list")
        else:
            for i, item in enumerate(related):
                if not isinstance(item, dict):
                    rep.error(f"'related[{i}]' must be a mapping with 'id' and 'type'")
                    continue
                if not isinstance(item.get("id"), str) or not UUID_RE.match(item["id"]):
                    rep.error(f"'related[{i}].id' must be a lowercase UUID")
                if item.get("type") not in RELATED_TYPES:
                    rep.error(
                        f"'related[{i}].type' must be one of {sorted(RELATED_TYPES)}, "
                        f"got {item.get('type')!r}"
                    )

    for key, allowed in (("status", STATUSES), ("level", LEVELS)):
        if key in rule and rule[key] not in allowed:
            rep.error(f"'{key}' must be one of {sorted(allowed)}, got {rule[key]!r}")
    if "level" not in rule:
        rep.warn("missing 'level'")
    if rule.get("status") in {"deprecated", "unsupported"}:
        rep.warn(f"rule status is '{rule['status']}'")

    for key in ("description", "license", "author", "name", "taxonomy"):
        if key in rule and not isinstance(rule[key], str):
            rep.error(f"'{key}' must be a string")

    for key in ("references", "falsepositives", "fields", "scope"):
        if key in rule and not _is_str_list(rule[key]):
            rep.error(f"'{key}' must be a list of strings")

    created = _check_date(rule, "date", rep)
    modified = _check_date(rule, "modified", rep)
    if created and modified and modified < created:
        rep.warn(f"'modified' ({modified}) is earlier than 'date' ({created})")

    if "tags" in rule:
        tags = rule["tags"]
        if not _is_str_list(tags):
            rep.error("'tags' must be a list of strings")
        else:
            for tag in tags:
                if not TAG_RE.match(tag):
                    rep.error(f"tag {tag!r} must be lowercase 'namespace.value'")
            dupes = sorted({t for t in tags if tags.count(t) > 1})
            if dupes:
                rep.warn(f"duplicate tags: {', '.join(dupes)}")


def check_logsource(rule: dict, rep: Reporter) -> None:
    logsource = rule.get("logsource")
    if logsource is None:
        return  # already reported as missing
    if not isinstance(logsource, dict):
        rep.error("'logsource' must be a mapping")
        return
    if not any(k in logsource for k in ("category", "product", "service")):
        rep.error("'logsource' needs at least one of category, product or service")
    for key, value in logsource.items():
        if key not in LOGSOURCE_FIELDS:
            rep.warn(f"non-standard logsource field '{key}'")
        if not isinstance(value, str) or not value:
            rep.error(f"'logsource.{key}' must be a non-empty string")


# --------------------------------------------------------------------------- #
# Detection checks
# --------------------------------------------------------------------------- #


def _check_field_key(ident: str, key: Any, rep: Reporter) -> None:
    if not isinstance(key, str):
        rep.error(f"detection '{ident}': field name {key!r} must be a string")
        return
    field, *mods = key.split("|")
    if not field and not mods:
        rep.error(f"detection '{ident}': empty field name")
    for mod in mods:
        if mod not in MODIFIERS:
            rep.error(f"detection '{ident}': unknown modifier '{mod}' in '{key}'")
    if REGEX_FLAGS.intersection(mods) and "re" not in mods:
        rep.error(f"detection '{ident}': regex flag modifier used without 're' in '{key}'")
    if "re" in mods and any(m in mods for m in ("contains", "startswith", "endswith")):
        rep.error(f"detection '{ident}': 're' cannot be combined with contains/startswith/endswith")


def _check_field_value(ident: str, key: str, value: Any, rep: Reporter) -> None:
    scalars = (str, int, float, bool, type(None))
    if isinstance(value, list):
        if not value:
            rep.error(f"detection '{ident}': '{key}' has an empty value list")
        for item in value:
            if not isinstance(item, scalars):
                rep.error(f"detection '{ident}': '{key}' list items must be plain values")
                return
    elif not isinstance(value, scalars):
        rep.error(f"detection '{ident}': '{key}' must be a value or a list of values")


def _check_field_map(ident: str, mapping: dict, rep: Reporter) -> None:
    if not mapping:
        rep.error(f"detection '{ident}': empty mapping")
    for key, value in mapping.items():
        _check_field_key(ident, key, rep)
        if isinstance(key, str):
            _check_field_value(ident, key, value, rep)


def _check_search(ident: str, search: Any, rep: Reporter) -> None:
    if isinstance(search, dict):
        _check_field_map(ident, search, rep)
    elif isinstance(search, list):
        if not search:
            rep.error(f"detection '{ident}': empty list")
        elif all(isinstance(item, dict) for item in search):
            for item in search:
                _check_field_map(ident, item, rep)
        elif all(isinstance(item, (str, int, float)) for item in search):
            pass  # keyword list
        else:
            rep.error(f"detection '{ident}': list must contain only mappings or only keywords")
    else:
        rep.error(f"detection '{ident}': must be a mapping or a list")


def _condition_identifiers(condition: str, rep: Reporter) -> set[str]:
    """Return the search identifiers (and wildcard patterns) referenced by a condition."""
    expr = condition
    if "|" in condition:
        rep.error("condition uses a '|' aggregation, which Sigma v2 moved to correlation rules")
        expr = condition.split("|", 1)[0]

    tokens = CONDITION_TOKEN_RE.findall(expr)
    if not tokens:
        rep.error("condition is empty")

    depth = 0
    for tok in tokens:
        depth += tok == "("
        depth -= tok == ")"
        if depth < 0:
            break
    if depth != 0:
        rep.error(f"condition has unbalanced parentheses: {condition!r}")

    idents: set[str] = set()
    for tok in tokens:
        if tok in "()" or tok.lower() in CONDITION_KEYWORDS or tok.isdigit():
            continue
        idents.add(tok)
    return idents


def check_detection(rule: dict, rep: Reporter) -> None:
    detection = rule.get("detection")
    if detection is None:
        return  # already reported as missing
    if not isinstance(detection, dict):
        rep.error("'detection' must be a mapping")
        return

    searches = {k: v for k, v in detection.items() if k != "condition"}
    if not searches:
        rep.error("'detection' has no search identifiers")
    for ident, search in searches.items():
        if not isinstance(ident, str):
            rep.error(f"detection identifier {ident!r} must be a string")
            continue
        _check_search(ident, search, rep)

    if "condition" not in detection:
        rep.error("'detection' is missing 'condition'")
        return
    condition = detection["condition"]
    conditions = condition if isinstance(condition, list) else [condition]
    if not conditions or not all(isinstance(c, str) for c in conditions):
        rep.error("'condition' must be a string or a list of strings")
        return
    if isinstance(condition, list):
        rep.warn("'condition' is a list; Sigma v2 recommends a single condition")

    used: set[str] = set()
    for cond in conditions:
        for ident in _condition_identifiers(cond, rep):
            if "*" in ident:
                pattern = re.compile("^" + re.escape(ident).replace(r"\*", ".*") + "$")
                matches = {k for k in searches if isinstance(k, str) and pattern.match(k)}
                if not matches:
                    rep.error(f"condition pattern '{ident}' matches no search identifier")
                used |= matches
            elif ident not in searches:
                rep.error(f"condition references undefined identifier '{ident}'")
            else:
                used.add(ident)

    uses_them = any(re.search(r"\bthem\b", c) for c in conditions)
    if not uses_them:
        for ident in sorted(set(searches) - used, key=str):
            rep.warn(f"search identifier '{ident}' is not used in the condition")


# --------------------------------------------------------------------------- #
# Folder layout checks
#
# Expected layout (build_packs.py / zip_pack.py rely on it):
#   packs/<os>/<pack>/pack.yml
#   packs/<os>/<pack>/sigma/**/<rule>.yml      subfolders of any depth
#   packs/<os>/<pack>/{yara,ioc}/              optional
# --------------------------------------------------------------------------- #

OS_NAMES = {"windows", "linux", "macos"}
PACK_CONTENT_DIRS = {"sigma", "yara", "ioc"}
PACK_EXTRA_FILES = {"pack.yml", "README.md"}
IGNORED_FILES = {".gitkeep", ".DS_Store", "Thumbs.db"}
RULE_SUFFIX = ".yml"


def check_tree_layout() -> list[Finding]:
    """Check packs/ and packs/<os>/: only OS folders, and every pack folder has a pack.yml."""
    findings: list[Finding] = []
    for entry in sorted(PACKS_DIR.iterdir()):
        if entry.is_file():
            if entry.name not in IGNORED_FILES and entry.name != "README.md":
                findings.append(Finding(entry, "WARNING", "unexpected file directly in packs/"))
        elif entry.name not in OS_NAMES:
            findings.append(
                Finding(entry, "ERROR", f"unknown OS folder; expected one of {sorted(OS_NAMES)}")
            )

    for os_dir in sorted(d for d in PACKS_DIR.iterdir() if d.is_dir()):
        for entry in sorted(os_dir.iterdir()):
            if entry.is_file():
                if entry.name not in IGNORED_FILES and entry.name != "README.md":
                    findings.append(
                        Finding(
                            entry, "WARNING", "unexpected file; packs live in packs/<os>/<pack>/"
                        )
                    )
            elif not (entry / "pack.yml").is_file():
                hint = (
                    f" ('{entry.name}' belongs inside a pack: packs/<os>/<pack>/{entry.name})"
                    if entry.name in PACK_CONTENT_DIRS
                    else ""
                )
                findings.append(
                    Finding(entry, "ERROR", f"folder has no pack.yml, so it is not a pack{hint}")
                )

    for manifest in sorted(PACKS_DIR.rglob("pack.yml")):
        if len(manifest.relative_to(PACKS_DIR).parts) != 3:
            findings.append(
                Finding(
                    manifest,
                    "ERROR",
                    "pack.yml must be at packs/<os>/<pack>/pack.yml; it is ignored",
                )
            )
    return findings


def check_pack_layout(pack_dir: Path) -> list[Finding]:
    """Check one pack folder: its manifest, top-level entries and the sigma/ tree."""
    findings: list[Finding] = []
    manifest = pack_dir / "pack.yml"

    try:
        meta = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        findings.append(Finding(manifest, "ERROR", f"cannot parse pack.yml: {exc}"))
        meta = None
    if meta is not None and not isinstance(meta, dict):
        findings.append(Finding(manifest, "ERROR", "pack.yml must be a mapping"))
    elif isinstance(meta, dict) and meta.get("os") != pack_dir.parent.name:
        findings.append(
            Finding(
                manifest,
                "ERROR",
                f"os is {meta.get('os')!r} but the pack is under packs/{pack_dir.parent.name}/",
            )
        )

    for entry in sorted(pack_dir.iterdir()):
        if entry.is_dir():
            if entry.name not in PACK_CONTENT_DIRS:
                findings.append(
                    Finding(
                        entry,
                        "WARNING",
                        f"unknown folder; packs may only contain {sorted(PACK_CONTENT_DIRS)}",
                    )
                )
        elif not (
            entry.name in PACK_EXTRA_FILES or entry.name in IGNORED_FILES or entry.suffix == ".zip"
        ):
            findings.append(Finding(entry, "WARNING", "unexpected file in pack folder"))

    sigma_dir = pack_dir / "sigma"
    if not sigma_dir.is_dir():
        findings.append(Finding(pack_dir, "ERROR", "missing sigma/ folder"))
        return findings

    rule_count = 0
    for path in sorted(sigma_dir.rglob("*")):
        if path.is_dir():
            if not any(path.iterdir()):
                findings.append(Finding(path, "WARNING", "empty folder"))
        elif path.suffix == RULE_SUFFIX:
            rule_count += 1
        elif path.suffix == ".yaml":
            findings.append(
                Finding(path, "ERROR", "'.yaml' extension is skipped by the build; rename to .yml")
            )
        elif path.name not in IGNORED_FILES:
            findings.append(
                Finding(path, "ERROR", "only .yml rule files and subfolders belong under sigma/")
            )
    if rule_count == 0:
        findings.append(Finding(sigma_dir, "WARNING", "sigma/ contains no rules"))
    return findings


# --------------------------------------------------------------------------- #
# Pack-level driver
# --------------------------------------------------------------------------- #


def validate_rule(path: Path) -> tuple[dict | None, list[Finding]]:
    rep = Reporter(path)
    rule = load_rule(path, rep)
    if rule is not None:
        check_metadata(rule, rep)
        check_logsource(rule, rep)
        check_detection(rule, rep)
    return rule, rep.findings


def discover_packs() -> list[Path]:
    return sorted(p.parent for p in PACKS_DIR.glob("*/*/pack.yml"))


def sigma_files(pack_dir: Path) -> list[Path]:
    sigma_dir = pack_dir / "sigma"
    if not sigma_dir.is_dir():
        return []
    return sorted(p for p in sigma_dir.rglob(f"*{RULE_SUFFIX}") if p.is_file())


def validate_pack(pack_dir: Path) -> tuple[int, list[Finding]]:
    files = sigma_files(pack_dir)
    findings: list[Finding] = check_pack_layout(pack_dir)
    ids: dict[str, list[Path]] = defaultdict(list)

    for path in files:
        rule, rule_findings = validate_rule(path)
        findings.extend(rule_findings)
        if rule and isinstance(rule.get("id"), str):
            ids[rule["id"]].append(path)

    for rule_id, paths in ids.items():
        if len(paths) > 1:
            others = ", ".join(p.relative_to(pack_dir).as_posix() for p in paths[1:])
            findings.append(Finding(paths[0], "ERROR", f"id {rule_id} is also used by: {others}"))
    return len(files), findings


def resolve_packs(names: list[str] | None) -> list[Path]:
    if not names:
        return discover_packs()
    packs = []
    for name in names:
        pack_dir = PACKS_DIR / name
        if not (pack_dir / "pack.yml").is_file():
            sys.exit(f"error: no pack at packs/{name} (expected packs/<os>/<level>/pack.yml)")
        packs.append(pack_dir)
    return packs


# --------------------------------------------------------------------------- #
# GitHub Actions output
# --------------------------------------------------------------------------- #

SUMMARY_MAX_ROWS = 200


def _gh_escape(text: str, prop: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def github_annotation(finding: Finding) -> str:
    """Workflow command that shows the finding next to the file in the PR diff."""
    command = "error" if finding.severity == "ERROR" else "warning"
    file = _gh_escape(finding.path.relative_to(REPO_ROOT).as_posix(), prop=True)
    return f"::{command} file={file},title=Pack validation::{_gh_escape(finding.message)}"


def write_github_summary(findings: list[Finding], rules: int, failed: bool) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    errors = sum(f.severity == "ERROR" for f in findings)
    warnings = len(findings) - errors
    lines = [
        "## Pack validation",
        "",
        f"{'❌' if failed else '✅'} {rules} Sigma rules checked: "
        f"**{errors} errors**, {warnings} warnings",
        "",
    ]
    if findings:
        lines += ["| Severity | File | Problem |", "|---|---|---|"]
        for f in findings[:SUMMARY_MAX_ROWS]:
            path = f.path.relative_to(REPO_ROOT).as_posix()
            message = f.message.replace("|", "\\|")
            lines.append(f"| {f.severity} | `{path}` | {message} |")
        if len(findings) > SUMMARY_MAX_ROWS:
            lines.append(f"\n…and {len(findings) - SUMMARY_MAX_ROWS} more; see the job log.")
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--pack", nargs="+", metavar="OS/LEVEL", help="packs to validate")
    parser.add_argument("--strict", action="store_true", help="fail on warnings too")
    parser.add_argument("--errors-only", action="store_true", help="hide warnings")
    parser.add_argument(
        "--github",
        action="store_true",
        help="also emit GitHub Actions annotations and a job summary",
    )
    parser.add_argument(
        "--skip-os",
        nargs="+",
        default=[],
        choices=sorted(OS_NAMES),
        metavar="OS",
        help="don't validate packs for these OSes (e.g. --skip-os macos)",
    )
    args = parser.parse_args()
    skip_os = set(args.skip_os)

    def skipped(path: Path) -> bool:
        return path.relative_to(PACKS_DIR).parts[0] in skip_os

    total_files = 0
    all_findings: list[Finding] = []

    def report(header: str, findings: list[Finding]) -> None:
        if args.errors_only:
            findings = [f for f in findings if f.severity == "ERROR"]
        findings = sorted(findings, key=lambda f: (f.path, f.severity))
        all_findings.extend(findings)
        errors = sum(f.severity == "ERROR" for f in findings)
        print(f"== {header}, {errors} errors, {len(findings) - errors} warnings")
        for finding in findings:
            print(f"   {finding}")
            if args.github:
                print(github_annotation(finding))

    if skip_os:
        print(f"Skipping validation for: {', '.join(sorted(skip_os))}")
        if args.github:
            print(f"::warning title=Pack validation::Not validating {', '.join(sorted(skip_os))}")

    if not args.pack:
        report(
            "packs/ folder layout",
            [f for f in check_tree_layout() if not skipped(f.path)],
        )

    for pack_dir in resolve_packs(args.pack):
        if skipped(pack_dir):
            continue
        count, findings = validate_pack(pack_dir)
        total_files += count
        report(f"{pack_dir.relative_to(PACKS_DIR).as_posix()}: {count} sigma rules", findings)

    total_errors = sum(f.severity == "ERROR" for f in all_findings)
    total_warnings = len(all_findings) - total_errors
    print(f"\n{total_files} rules checked: {total_errors} errors, {total_warnings} warnings")
    failed = total_errors > 0 or (args.strict and total_warnings > 0)
    if args.github:
        write_github_summary(all_findings, total_files, failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
