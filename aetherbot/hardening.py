"""Shared hardening helpers: env loading, redaction, safe logging, risk scan."""
from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REDACT_PATTERNS = [
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]+", re.I), "Bearer [REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{8,}\b"), "[REDACTED_SK]"),
    (re.compile(r"\bghp_[A-Za-z0-9]{8,}\b"), "[REDACTED_GHP]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}\b"), "[REDACTED_GITHUB_PAT]"),
]

RISK_PATTERNS = [
    (re.compile(r"\beval\s*\("), "high", "eval"),
    (re.compile(r"\bexec\s*\("), "high", "exec"),
    (re.compile(r"shell\s*=\s*True"), "high", "shell_true"),
    (re.compile(r"\bos\.system\s*\("), "high", "os_system"),
    (re.compile(r"\bpickle\.load(s)?\s*\("), "high", "pickle_load"),
    (re.compile(r"yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)"), "medium", "unsafe_yaml_load"),
    (re.compile(r"verify\s*=\s*False"), "medium", "tls_verify_disabled"),
    (re.compile(r"(AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|api[_-]?key\s*=\s*['\"][^'\"]{8,}['\"])"), "high", "hardcoded_secret"),
]


def redact(text: Any) -> str:
    s = str(text)
    for pat, repl in REDACT_PATTERNS:
        s = pat.sub(repl, s)
    return s


class RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact(record.msg)
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {k: redact(v) for k, v in record.args.items()}
                elif isinstance(record.args, tuple):
                    record.args = tuple(redact(a) for a in record.args)
        except Exception:
            pass
        return True


def load_dotenv(path: str | os.PathLike[str] = ".env", override: bool = False) -> None:
    p = Path(path)
    if not p.exists() or not p.is_file():
        return
    for raw in p.read_text(errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", k):
            continue
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if override or k not in os.environ:
            os.environ[k] = v


def setup_logging(level: str = "INFO", log_file: str | None = None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if log_file:
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(
        level=getattr(logging, str(level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        handlers=handlers,
        force=True,
    )
    f = RedactFilter()
    root = logging.getLogger()
    root.addFilter(f)
    for h in root.handlers:
        h.addFilter(f)


def write_json_summary(path: str | os.PathLike[str], payload: dict[str, Any]) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    safe = json.loads(json.dumps(payload, default=str))
    p.write_text(json.dumps(safe, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return p


def risk_scan(paths: list[Path]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for p in paths:
        if not p.is_file() or p.suffix != ".py":
            continue
        text = p.read_text(errors="ignore")
        for i, line in enumerate(text.splitlines(), start=1):
            for pat, severity, label in RISK_PATTERNS:
                if pat.search(line):
                    findings.append({"file": str(p), "line": i, "severity": severity, "label": label, "quote": redact(line.strip())[:180]})
    return findings


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
