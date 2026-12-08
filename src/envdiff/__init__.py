"""envdiff: Safely diff .env files without leaking secrets."""

from .core import DiffReport, EnvEntry, diff_env_files, diff_env_maps, is_sensitive_key, parse_env_file, parse_env_text

__all__ = [
    "DiffReport",
    "EnvEntry",
    "diff_env_files",
    "diff_env_maps",
    "is_sensitive_key",
    "parse_env_file",
    "parse_env_text",
]
__version__ = "0.1.0"
