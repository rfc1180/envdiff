"""Core .env parsing and secret-safe diffing logic."""

from __future__ import annotations

import fnmatch
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

SENSITIVE_KEY_TOKENS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PASS",
    "PWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "CLIENT_SECRET",
    "AUTH",
    "CREDENTIAL",
    "CRED",
    "CERT",
    "PEM",
    "DSN",
    "DATABASE_URL",
    "DB_URL",
    "REDIS_URL",
    "MONGO_URL",
    "CONNECTION_STRING",
    "CONN_STR",
    "JWT",
    "BEARER",
    "COOKIE",
    "SESSION",
    "SIGNATURE",
    "SIGNING",
    "WEBHOOK",
    "SALT",
    "ENCRYPTION",
    "CIPHER",
    "SMTP_PASS",
    "STRIPE",
    "OPENAI",
    "ANTHROPIC",
    "AWS_SECRET",
    "GITHUB_TOKEN",
    "KEY",
)

SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"^sk-[A-Za-z0-9_-]{12,}$"),
    re.compile(r"^gh[pousr]_[A-Za-z0-9]{16,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$"),
    re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$"),
)

_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$")


def sha256_short(value: str, length: int = 12) -> str:
    """Return a short SHA-256 hex digest of a value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def is_sensitive_key(key: str) -> bool:
    """Return True if an environment variable name is likely a secret."""
    upper = key.upper()
    for token in SENSITIVE_KEY_TOKENS:
        if token == "KEY":
            if upper == "KEY" or upper.endswith("_KEY") or upper.startswith("KEY_") or "_KEY_" in upper:
                return True
        elif token == "PASS":
            if upper == "PASS" or upper.endswith("_PASS") or upper.startswith("PASS_") or "_PASS_" in upper:
                return True
        elif token == "PWD":
            if upper == "PWD" or upper.endswith("_PWD") or upper.startswith("PWD_") or "_PWD_" in upper:
                return True
        elif token in upper:
            return True
    return False


def is_sensitive_value(value: str) -> bool:
    """Return True if a value matches known secret/credential patterns."""
    stripped = value.strip()
    if not stripped:
        return False
    return any(pattern.search(stripped) for pattern in SENSITIVE_VALUE_PATTERNS)


def is_sensitive(key: str, *values: Optional[str]) -> bool:
    """Return True if either the key name or any associated value is sensitive."""
    if is_sensitive_key(key):
        return True
    for val in values:
        if val is not None and is_sensitive_value(val):
            return True
    return False


def _unescape_double_quoted(raw: str) -> str:
    result: List[str] = []
    i = 0
    length = len(raw)
    escapes = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
    while i < length:
        ch = raw[i]
        if ch == "\\" and i + 1 < length and raw[i + 1] in escapes:
            result.append(escapes[raw[i + 1]])
            i += 2
        else:
            result.append(ch)
            i += 1
    return "".join(result)


def _parse_value(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return ""
    if raw[0] == '"':
        # Find closing unescaped double quote
        i = 1
        while i < len(raw):
            if raw[i] == "\\" and i + 1 < len(raw):
                i += 2
                continue
            if raw[i] == '"':
                return _unescape_double_quoted(raw[1:i])
            i += 1
        return _unescape_double_quoted(raw[1:])
    if raw[0] == "'":
        end = raw.find("'", 1)
        if end != -1:
            return raw[1:end]
        return raw[1:]
    # Unquoted value: strip inline comment preceded by whitespace
    comment_match = re.search(r"\s+#", raw)
    if comment_match:
        raw = raw[: comment_match.start()]
    return raw.strip()


def parse_env_text(text: str) -> Dict[str, str]:
    """Parse .env formatted text into an ordered key->value dict."""
    env: Dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = _LINE_RE.match(line)
        if not match:
            continue
        key, raw_value = match.group(1), match.group(2)
        env[key] = _parse_value(raw_value)
    return env


def parse_env_file(path: Path) -> Dict[str, str]:
    """Read and parse a .env file from disk."""
    return parse_env_text(Path(path).read_text(encoding="utf-8"))


@dataclass(frozen=True)
class EnvEntry:
    """Safe representation of a single key difference (never leaks secrets)."""

    key: str
    status: str  # "missing_in_right" | "extra_in_right" | "changed"
    sensitive: bool
    left_hash: Optional[str] = None
    right_hash: Optional[str] = None
    left_value: Optional[str] = None
    right_value: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        data: Dict[str, object] = {
            "key": self.key,
            "sensitive": self.sensitive,
        }
        if self.left_hash is not None:
            data["left_hash"] = self.left_hash
        if self.right_hash is not None:
            data["right_hash"] = self.right_hash
        if not self.sensitive:
            if self.left_value is not None:
                data["left_value"] = self.left_value
            if self.right_value is not None:
                data["right_value"] = self.right_value
        return data


@dataclass
class DiffReport:
    """Structured diff between two .env mappings."""

    left_label: str
    right_label: str
    missing_in_right: List[EnvEntry] = field(default_factory=list)
    extra_in_right: List[EnvEntry] = field(default_factory=list)
    changed: List[EnvEntry] = field(default_factory=list)
    unchanged_count: int = 0
    ignored_keys: List[str] = field(default_factory=list)

    @property
    def has_differences(self) -> bool:
        return bool(self.missing_in_right or self.extra_in_right or self.changed)

    def to_dict(self) -> Dict[str, object]:
        return {
            "left": self.left_label,
            "right": self.right_label,
            "has_differences": self.has_differences,
            "summary": {
                "missing_in_right": len(self.missing_in_right),
                "extra_in_right": len(self.extra_in_right),
                "changed": len(self.changed),
                "unchanged": self.unchanged_count,
                "ignored": len(self.ignored_keys),
            },
            "missing_in_right": [e.to_dict() for e in self.missing_in_right],
            "extra_in_right": [e.to_dict() for e in self.extra_in_right],
            "changed": [e.to_dict() for e in self.changed],
            "ignored_keys": list(self.ignored_keys),
        }


def _matches_any(key: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(key, pat) for pat in patterns)


def diff_env_maps(
    left: Dict[str, str],
    right: Dict[str, str],
    *,
    left_label: str = "left.env",
    right_label: str = "right.env",
    ignore_patterns: Sequence[str] = (),
    show_non_secrets: bool = False,
) -> DiffReport:
    """Compare two environment dicts without exposing secret values."""
    report = DiffReport(left_label=left_label, right_label=right_label)
    all_keys = sorted(set(left.keys()) | set(right.keys()))

    for key in all_keys:
        if ignore_patterns and _matches_any(key, ignore_patterns):
            report.ignored_keys.append(key)
            continue

        in_left = key in left
        in_right = key in right
        left_val = left.get(key)
        right_val = right.get(key)
        sensitive = is_sensitive(key, left_val, right_val)
        expose = show_non_secrets and not sensitive

        if in_left and not in_right:
            assert left_val is not None
            report.missing_in_right.append(
                EnvEntry(
                    key=key,
                    status="missing_in_right",
                    sensitive=sensitive,
                    left_hash=sha256_short(left_val),
                    left_value=left_val if expose else None,
                )
            )
        elif in_right and not in_left:
            assert right_val is not None
            report.extra_in_right.append(
                EnvEntry(
                    key=key,
                    status="extra_in_right",
                    sensitive=sensitive,
                    right_hash=sha256_short(right_val),
                    right_value=right_val if expose else None,
                )
            )
        else:
            assert left_val is not None and right_val is not None
            l_hash = hashlib.sha256(left_val.encode("utf-8")).hexdigest()
            r_hash = hashlib.sha256(right_val.encode("utf-8")).hexdigest()
            if l_hash != r_hash:
                report.changed.append(
                    EnvEntry(
                        key=key,
                        status="changed",
                        sensitive=sensitive,
                        left_hash=l_hash[:12],
                        right_hash=r_hash[:12],
                        left_value=left_val if expose else None,
                        right_value=right_val if expose else None,
                    )
                )
            else:
                report.unchanged_count += 1

    return report


def diff_env_files(
    left_path: Path,
    right_path: Path,
    *,
    ignore_patterns: Sequence[str] = (),
    show_non_secrets: bool = False,
) -> DiffReport:
    """Parse and safely diff two .env files."""
    left_map = parse_env_file(left_path)
    right_map = parse_env_file(right_path)
    return diff_env_maps(
        left_map,
        right_map,
        left_label=str(left_path),
        right_label=str(right_path),
        ignore_patterns=ignore_patterns,
        show_non_secrets=show_non_secrets,
    )


def format_report(report: DiffReport, show_non_secrets: bool = False) -> str:
    """Format a DiffReport as a clean human-readable text summary."""
    lines: List[str] = [
        f"envdiff: {report.left_label} -> {report.right_label}",
        (
            f"Summary: {len(report.missing_in_right)} missing, "
            f"{len(report.extra_in_right)} extra, "
            f"{len(report.changed)} changed, "
            f"{report.unchanged_count} unchanged"
            + (f", {len(report.ignored_keys)} ignored" if report.ignored_keys else "")
        ),
    ]

    if not report.has_differences:
        lines.append("No differences found.")
        return "\n".join(lines)

    if report.missing_in_right:
        lines.append("")
        lines.append(f"Missing in {report.right_label} ({len(report.missing_in_right)}):")
        for entry in report.missing_in_right:
            tag = "[secret]" if entry.sensitive else "[non-secret]"
            detail = f"sha256:{entry.left_hash}"
            if show_non_secrets and not entry.sensitive and entry.left_value is not None:
                detail = f"{entry.left_value!r} ({detail})"
            lines.append(f"  - {entry.key} {tag} {detail}")

    if report.extra_in_right:
        lines.append("")
        lines.append(f"Extra in {report.right_label} ({len(report.extra_in_right)}):")
        for entry in report.extra_in_right:
            tag = "[secret]" if entry.sensitive else "[non-secret]"
            detail = f"sha256:{entry.right_hash}"
            if show_non_secrets and not entry.sensitive and entry.right_value is not None:
                detail = f"{entry.right_value!r} ({detail})"
            lines.append(f"  + {entry.key} {tag} {detail}")

    if report.changed:
        lines.append("")
        lines.append(f"Changed ({len(report.changed)}):")
        for entry in report.changed:
            tag = "[secret]" if entry.sensitive else "[non-secret]"
            detail = f"sha256:{entry.left_hash} -> sha256:{entry.right_hash}"
            if (
                show_non_secrets
                and not entry.sensitive
                and entry.left_value is not None
                and entry.right_value is not None
            ):
                detail = f"{entry.left_value!r} -> {entry.right_value!r} ({detail})"
            lines.append(f"  ~ {entry.key} {tag} {detail}")

    return "\n".join(lines)
