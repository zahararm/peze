#!/usr/bin/env python3
"""Automated PR code gate: runs security, syntax, dependency, and test checks.

Usage:
  python code_gate/review.py --base origin/main --test-cmd "pytest"

Writes REVIEW.md and exits with code 1 if any BLOCK findings exist.
All commands are run without a shell, with arguments passed as a list.
"""
import argparse
import ast
import json
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

# Note: ".github" and "code_gate" are deliberately NOT skipped, so the gate
# scans its own workflow and scanner code too.
SKIP_DIRS = {
    ".git",
    "node_modules",
    "target",
    "build",
    "dist",
    "__pycache__",
    ".venv",
    "venv",
}
CODE_EXT = {".js", ".ts", ".jsx", ".tsx", ".java", ".py", ".html", ".json"}
# Extensions treated as binary and excluded from the all-text secret scan.
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".mp3", ".wav", ".mp4", ".mov",
    ".pdf", ".zip", ".gz", ".woff", ".woff2", ".ttf", ".class", ".pyc",
    ".jar", ".exe", ".dll", ".so", ".dylib", ".bin",
}
MAX_SECRET_SCAN_BYTES = 1_000_000
BASE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
DEP_FILES = {"pom.xml", "package.json", "requirements.txt", "build.gradle"}

findings = []  # (severity, check, where, message)


def add(sev: str, check: str, where: str, msg: str) -> None:
    if check == "secrets" and any(f[1] == "secrets" and f[2] == where for f in findings):
        return
    findings.append((sev, check, where, msg))


def run(cmd: list[str], timeout: int = 600) -> tuple[int, str]:
    """Run a command without a shell; return (exit_code, combined_output).

    Arguments are passed as a list, so values such as file paths from a
    pull request can never be interpreted as shell syntax.
    """
    if not cmd:
        return 1, "empty command"
    try:
        p = subprocess.run(
            cmd, shell=False, capture_output=True, text=True, timeout=timeout
        )
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return 1, "command timed out"
    except OSError as e:
        return 1, f"could not run {cmd[0]}: {e}"


def is_valid_base(base: str) -> bool:
    """Only allow plain branch/tag/SHA-style refs for --base."""
    return (
        bool(BASE_REF_RE.match(base))
        and not base.startswith("-")
        and ".." not in base
    )


def is_skipped(path_str: str) -> bool:
    return bool(set(Path(path_str).parts) & SKIP_DIRS)


# ---------- 1. Target File Discovery ----------
def get_files(base: str) -> tuple[list[str], int, str]:
    """Return changed files vs base branch, or full repository scan if unavailable."""
    code, out = run(["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base}...HEAD"])
    if code == 0:
        files = [
            f.strip()
            for f in out.splitlines()
            if f.strip() and not is_skipped(f.strip())
        ]
        _, num = run(["git", "diff", "--numstat", f"{base}...HEAD"])
        added = 0
        for line in num.splitlines():
            parts = line.split("\t")
            if len(parts) >= 3:
                n, _, path = parts[:3]
                if n.isdigit() and not is_skipped(path):
                    added += int(n)
        return files, added, f"changed files vs {base}"

    files = [
        str(p)
        for p in Path(".").rglob("*")
        if p.is_file() and not is_skipped(str(p))
    ]
    return files, 0, "full scan (git base not found)"


def is_test(path: str) -> bool:
    p = path.lower()
    return "test" in p or ".spec." in p


# ---------- 2. Security & Quality Rules ----------
SECRETS = [
    (r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "private key"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"AIza[0-9A-Za-z_\-]{35}", "Google API key"),
    (r"sk-[A-Za-z0-9_\-]{20,}", "secret API key (sk-...)"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub personal access token"),
    (
        r"""(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["'][^"'\s]{6,}["']""",
        "hardcoded credential",
    ),
]

JS_TS_RULES = [
    (r"\beval\s*\(", "BLOCK", "eval executes arbitrary code"),
    (r"document\.write\s*\(", "WARN", "document.write is unsafe and outdated"),
    (r"\.innerHTML\s*\+?=", "WARN", "innerHTML: verify user input is sanitized (XSS)"),
    (
        r"(?i)localStorage\.setItem\([^)]*(password|token|secret)",
        "BLOCK",
        "sensitive data stored in localStorage",
    ),
]

RULES = {
    ".js": JS_TS_RULES,
    ".jsx": JS_TS_RULES,
    ".ts": JS_TS_RULES,
    ".tsx": JS_TS_RULES,
    ".java": [
        (
            r"(?i)\b(double|float)\s+\w*(amount|price|balance|income|expense|cost|salary)\w*",
            "WARN",
            "currency stored as double/float: use BigDecimal or integer cents",
        ),
        (
            r"""(?i)"\s*(select|insert|update|delete)\b[^"]*"\s*\+""",
            "BLOCK",
            "SQL built via string concatenation (SQL injection): use PreparedStatement",
        ),
        (
            r"Runtime\.getRuntime\(\)\.exec|new ProcessBuilder",
            "WARN",
            "executes OS commands: validate all inputs",
        ),
    ],
    ".py": [
        (r"\b(eval|exec)\s*\(", "BLOCK", "eval/exec executes arbitrary code"),
        (r"shell\s*=\s*True", "BLOCK", "running commands through a shell enables command injection"),
        (
            r"""execute\(\s*f["']|execute\([^)]*\+""",
            "BLOCK",
            "SQL built via string interpolation/concatenation: use parameterized queries",
        ),
        (r"pickle\.loads?\(", "WARN", "pickle on untrusted data allows arbitrary code execution"),
        (r"verify\s*=\s*False", "WARN", "TLS certificate verification disabled"),
    ],
}

# Character classes below keep this file from matching its own rule.
ALL_RULES = [(r"\b(T[O]DO|F[I]XME|X[X]X)\b", "INFO", "leftover to-do/fix-me comment")]

MULTILINE = [
    (
        r"catch\s*\([^)]*\)\s*\{(\s|//[^\n]*)*\}",
        {".java", ".js", ".jsx", ".ts", ".tsx"},
        "empty catch block swallows errors silently",
    ),
    (
        r"except[^:\n]*:\s*\n\s*pass\b",
        {".py"},
        "except/pass block swallows errors silently",
    ),
]


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_secrets(path: str, text: str) -> None:
    for pattern, label in SECRETS:
        for m in re.finditer(pattern, text):
            add("BLOCK", "secrets", f"{path}:{line_of(text, m.start())}", f"possible {label}")


def scan_file(path: str) -> None:
    ext = Path(path).suffix.lower()
    try:
        text = Path(path).read_text(errors="ignore")
    except OSError:
        return

    scan_secrets(path, text)

    for i, line in enumerate(text.splitlines(), 1):
        for pattern, sev, msg in RULES.get(ext, []) + ALL_RULES:
            if re.search(pattern, line):
                add(sev, "risky-code", f"{path}:{i}", msg)

    for pattern, exts, msg in MULTILINE:
        if ext in exts:
            for m in re.finditer(pattern, text):
                add("WARN", "risky-code", f"{path}:{line_of(text, m.start())}", msg)

    if ext == ".js" and shutil.which("node"):
        code, out = run(["node", "--check", path])
        if code:
            add("BLOCK", "syntax", path, "JavaScript syntax error: " + out.strip()[:200])
    elif ext == ".py":
        try:
            ast.parse(text, filename=path)
        except SyntaxError as e:
            add("BLOCK", "syntax", path, f"Python syntax error: {e.msg} (line {e.lineno})")
    elif ext == ".json":
        try:
            json.loads(text)
        except ValueError as e:
            add("BLOCK", "syntax", path, f"invalid JSON: {e}")


def check_dependencies(path: str) -> None:
    """Extract package names from manifest files for human verification."""
    name = Path(path).name
    try:
        text = Path(path).read_text(errors="ignore")
    except OSError:
        return

    deps: list[str] = []
    if name == "pom.xml":
        deps = re.findall(r"<artifactId>([^<]+)</artifactId>", text)
    elif name == "package.json":
        try:
            data = json.loads(text)
            deps = list(data.get("dependencies", {})) + list(data.get("devDependencies", {}))
        except ValueError:
            return  # scan_file already reports invalid JSON
    elif name == "requirements.txt":
        deps = [
            re.split(r"[=<>!~\[", line.strip())[0].strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith(("#", "-"))
        ]
    elif name == "build.gradle":
        deps = re.findall(
            r"""(?:implementation|api|testImplementation|compileOnly|runtimeOnly)\s+['"]([^'"]+)['"]""",
            text,
        )

    if deps:
        preview = ", ".join(deps[:15])
        suffix = f" (+{len(deps) - 15} more)" if len(deps) > 15 else ""
        add(
            "WARN",
            "dependencies",
            path,
            f"verify each dependency exists on the official registry: {preview}{suffix}",
        )


# ---------- 3. Execution & Report Generation ----------
def main() -> None:
    ap = argparse.ArgumentParser(description="Run automated PR quality and security gate.")
    ap.add_argument("--base", default="origin/main", help="Base git ref for diff comparison")
    ap.add_argument("--test-cmd", default="", help="Optional test command, run without a shell (pipes/redirects not supported)")
    ap.add_argument("--out", default="REVIEW.md", help="Output markdown report path")
    ap.add_argument("--max-added", type=int, default=400, help="Added line threshold warning")
    args = ap.parse_args()

    if not is_valid_base(args.base):
        print(
            f"error: invalid --base ref {args.base!r}: use a plain branch, "
            "tag, or SHA name (letters, digits, '.', '_', '-', '/')",
            file=sys.stderr,
        )
        raise SystemExit(2)

    files, added, mode = get_files(args.base)
    scan = [f for f in files if Path(f).suffix.lower() in CODE_EXT and Path(f).is_file()]
    for f in scan:
        scan_file(f)

    # Secret-scan every other text file in scope (config, Markdown, .env,
    # workflows, ...), not just source code. Binary files and very large
    # files are skipped; files already scanned above are not re-reported.
    already_scanned = set(scan)
    for f in files:
        if f in already_scanned or not Path(f).is_file():
            continue
        if Path(f).suffix.lower() in BINARY_EXT:
            continue
        try:
            if Path(f).stat().st_size > MAX_SECRET_SCAN_BYTES:
                continue
            scan_secrets(f, Path(f).read_text(errors="ignore"))
        except OSError:
            continue

    for f in files:
        if Path(f).name in DEP_FILES and Path(f).is_file():
            check_dependencies(f)

    src = [f for f in scan if not is_test(f) and Path(f).suffix.lower() not in {".html", ".json"}]
    if src and not any(is_test(f) for f in files):
        add(
            "WARN",
            "tests",
            "-",
            "source files modified without test file updates: confirm test coverage",
        )
    if added > args.max_added:
        add(
            "WARN",
            "size",
            "-",
            f"{added} lines added (threshold {args.max_added}): consider splitting into smaller PRs",
        )

    test_summary = "not run (no --test-cmd configured)"
    if args.test_cmd:
        try:
            test_argv = shlex.split(args.test_cmd)
        except ValueError as e:
            test_argv = []
            add("BLOCK", "tests", args.test_cmd, f"could not parse --test-cmd: {e}")
        if test_argv:
            code, out = run(test_argv)
            test_summary = ("PASSED" if code == 0 else "FAILED") + f" `{args.test_cmd}`"
            tail = "\n".join(out.strip().splitlines()[-25:])
            if code:
                add("BLOCK", "tests", args.test_cmd, "tests failed. Last output:\n" + tail)

    blocks = [f for f in findings if f[0] == "BLOCK"]
    warns = [f for f in findings if f[0] == "WARN"]
    infos = [f for f in findings if f[0] == "INFO"]

    if blocks:
        verdict = "DO NOT MERGE: resolve BLOCK items before merging"
    elif warns:
        verdict = "NEEDS YOUR REVIEW: inspect warnings below"
    else:
        verdict = "NO AUTOMATED FINDINGS: proceed with manual code review"

    lines = [
        "# Code Gate Report",
        "",
        f"**Verdict: {verdict}**",
        "",
        f"- **Scope:** {mode}, {len(scan)} code files scanned, {added} lines added",
        f"- **Tests:** {test_summary}",
        f"- **Findings:** {len(blocks)} block, {len(warns)} warn, {len(infos)} info",
        "",
    ]

    for sev in ("BLOCK", "WARN", "INFO"):
        group = [f for f in findings if f[0] == sev]
        if group:
            lines += [f"## {sev}", ""] + [f"- `{w}` [{c}] {m}" for _, c, w, m in group] + [""]

    lines += [
        "## Manual Verification Checklist",
        "",
        "- [ ] I can explain what every changed function does in my own words",
        "- [ ] I ran the application and tested edge cases (empty input, zero, negative, large values)",
        "- [ ] I verified every new or updated dependency against the official package registry",
        "- [ ] I confirmed external APIs and library signatures match official documentation",
        "- [ ] I completed a secondary review using `code_gate/reviewer_prompt.md`",
        "- [ ] No secrets, personal data, or leftover debug logs are present",
        "",
    ]

    report = "\n".join(lines)
    Path(args.out).write_text(report)
    print(report)
    raise SystemExit(1 if blocks else 0)


if __name__ == "__main__":
    main()