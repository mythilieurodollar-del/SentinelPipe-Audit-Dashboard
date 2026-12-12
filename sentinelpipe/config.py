"""
Configuration (report section 3.6 - Input Design: "a configuration file holding
thresholds, ignore patterns and the popular-package list").

Lookup order for the config file:
    1. --config <path> on the command line
    2. $SENTINELPIPE_CONFIG
    3. ./sentinelpipe.config.json   (current directory)
    4. built-in defaults below

Anything missing from the file falls back to the defaults, so a config file only
needs to contain the values you want to change.
"""

import copy
import json
import os
from pathlib import Path

DEFAULTS = {
    # --- Module 2: secret engine ---
    "entropy_threshold": 4.5,          # bits per character
    "entropy_min_length": 20,          # only tokens this long are entropy-checked
    # --- Module 3: supply chain ---
    "typosquat_threshold": 0.85,       # difflib similarity ratio
    "extra_popular_packages": {"PyPI": [], "npm": []},
    # --- Module 4: scoring ---
    "severity_weights": {"critical": 10, "high": 7, "medium": 4, "low": 1},
    "block_total_score": 10,           # total >= this  -> BLOCK (any critical also blocks)
    # --- what to skip ---
    "ignore_paths": [".git/*", "node_modules/*", "venv/*", ".venv/*", "__pycache__/*", "dist/*", "build/*", "*.egg-info/*"],
    "ignore_extensions": [".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz",
                          ".lock", ".map", ".woff", ".woff2", ".ttf", ".eot", ".db", ".exe", ".pyc"],
}

_CONFIG = None


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key].update(value)
        else:
            out[key] = value
    return out


def load_config(path=None) -> dict:
    """Load (and cache) the configuration. Safe to call repeatedly."""
    global _CONFIG
    candidate = path or os.environ.get("SENTINELPIPE_CONFIG") or "sentinelpipe.config.json"
    cfg = copy.deepcopy(DEFAULTS)
    p = Path(candidate)
    if p.is_file():
        try:
            cfg = _merge(cfg, json.loads(p.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: could not read config {p}: {exc} - using defaults")
    _CONFIG = cfg
    return cfg


def get_config() -> dict:
    return _CONFIG if _CONFIG is not None else load_config()


def reset_config():
    """Forget the cached config (used by tests)."""
    global _CONFIG
    _CONFIG = None
