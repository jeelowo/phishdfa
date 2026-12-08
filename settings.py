"""Runtime-editable settings for PhishDFA.

``config.py`` stays the default, checked-in configuration.  Changes made from
the web UI's Settings page are written to a per-user JSON file and applied to
the running process, so the user does not have to edit Python or restart the
app.

Defaults are captured once at import.  ``apply`` mutates the ``config`` module
and reloads the eight DFA modules so their transition tables and weights match
the new values.  ``main.py`` and ``app.py`` call :func:`bootstrap` before they
classify anything.
"""

from __future__ import annotations

import copy
import importlib
import json
import os
import re
import threading
from pathlib import Path

import config

# Requests and settings changes share this lock so a reload never happens in
# the middle of a classification.
LOCK = threading.RLock()

ENV_PATH = "PHISHDFA_SETTINGS"

LIST_KEYS = (
    "SUSPICIOUS_TLDS",
    "BRAND_NAMES",
    "MISLEADING_TERMS",
    "DANGEROUS_KEYWORDS",
    "KNOWN_SHORTENERS",
)

NUMERIC_KEYS = (
    "MAX_DOTS",
    "MAX_HYPHENS",
    "MAX_URL_LENGTH",
    "MAX_INPUT_LENGTH",
    "SAFE_BELOW",
    "SUSPICIOUS_BELOW",
    "HIGHLY_SUSPICIOUS_BELOW",
)

THRESHOLD_KEYS = ("SAFE_BELOW", "SUSPICIOUS_BELOW", "HIGHLY_SUSPICIOUS_BELOW")

WEIGHT_KEYS = tuple(config.WEIGHTS)

LABELS = {
    "SUSPICIOUS_TLDS": "Suspicious TLDs",
    "BRAND_NAMES": "Brand names",
    "MISLEADING_TERMS": "Misleading terms",
    "DANGEROUS_KEYWORDS": "Dangerous keywords",
    "KNOWN_SHORTENERS": "URL shorteners",
    "LOOKALIKE_SEPARATOR": "Lookalike separator",
    "MAX_DOTS": "Maximum dots",
    "MAX_HYPHENS": "Maximum hyphens",
    "MAX_URL_LENGTH": "Long URL threshold",
    "MAX_INPUT_LENGTH": "Maximum input length",
    "SAFE_BELOW": "Low Risk below",
    "SUSPICIOUS_BELOW": "Suspicious below",
    "HIGHLY_SUSPICIOUS_BELOW": "Highly suspicious below",
}

NUMERIC_LIMITS = {
    "MAX_DOTS": (0, 20),
    "MAX_HYPHENS": (0, 20),
    "MAX_URL_LENGTH": (1, 10000),
    "MAX_INPUT_LENGTH": (1, 60000),
    "SAFE_BELOW": (0, 1000),
    "SUSPICIOUS_BELOW": (0, 1000),
    "HIGHLY_SUSPICIOUS_BELOW": (0, 1000),
}

DFA_MODULES = (
    "dfas.at_symbol",
    "dfas.raw_ip",
    "dfas.suspicious_tld",
    "dfas.dots_hyphens",
    "dfas.lookalike_subdomain",
    "dfas.long_url",
    "dfas.dangerous_keyword",
    "dfas.url_shortener",
)


def _snapshot() -> dict:
    """Return the configuration currently loaded in ``config``."""
    data: dict = {key: sorted(getattr(config, key)) for key in LIST_KEYS}
    data.update({key: int(getattr(config, key)) for key in NUMERIC_KEYS})
    data["LOOKALIKE_SEPARATOR"] = str(config.LOOKALIKE_SEPARATOR)
    data["WEIGHTS"] = {key: int(config.WEIGHTS[key]) for key in WEIGHT_KEYS}
    return data


# The reset target.  Captured before any persisted settings are applied.
DEFAULTS = _snapshot()


def current() -> dict:
    """Return the settings that are currently active."""
    return _snapshot()


def settings_path() -> Path:
    """Where overrides are stored.

    ``PHISHDFA_SETTINGS`` overrides the location (useful for tests and source
    checkouts).  Otherwise the file lives in the per-user config directory so
    the frozen executable can write it even when installed under Program Files.
    """
    override = os.environ.get(ENV_PATH)
    if override:
        return Path(override).expanduser()

    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "PhishDFA" / "settings.json"

    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "phishdfa" / "settings.json"


def _normalise(data: dict) -> dict:
    """Strip, lowercase and de-duplicate the reference lists."""
    for key in LIST_KEYS:
        values = data.get(key)
        if not isinstance(values, (list, tuple, set, frozenset)):
            continue
        items: list[str] = []
        for value in values:
            item = str(value).strip().lower()
            if key == "SUSPICIOUS_TLDS":
                item = item.lstrip(".")
            if item:
                items.append(item)
        data[key] = sorted(set(items))

    separator = data.get("LOOKALIKE_SEPARATOR")
    if isinstance(separator, str):
        data["LOOKALIKE_SEPARATOR"] = separator.strip()
    return data


def _merge(raw: dict) -> dict:
    """Overlay a JSON document on the defaults, ignoring unknown keys."""
    data = copy.deepcopy(DEFAULTS)
    if not isinstance(raw, dict):
        return data

    for key in LIST_KEYS:
        value = raw.get(key)
        if isinstance(value, list):
            data[key] = list(value)

    for key in NUMERIC_KEYS:
        if key in raw:
            data[key] = raw[key]

    if isinstance(raw.get("LOOKALIKE_SEPARATOR"), str):
        data["LOOKALIKE_SEPARATOR"] = raw["LOOKALIKE_SEPARATOR"]

    raw_weights = raw.get("WEIGHTS")
    if isinstance(raw_weights, dict):
        for key in WEIGHT_KEYS:
            if key in raw_weights:
                data["WEIGHTS"][key] = raw_weights[key]

    return data


def _validate(data: dict) -> list[str]:
    """Return human-readable validation errors for *data*."""
    errors: list[str] = []

    for key in LIST_KEYS:
        values = data.get(key)
        if not isinstance(values, (list, tuple, set, frozenset)) or not values:
            errors.append(f"{LABELS[key]} needs at least one entry.")
            continue
        if any(not str(value).strip() for value in values):
            errors.append(f"{LABELS[key]} contains an empty entry.")

    for key in NUMERIC_KEYS:
        value = data.get(key)
        if not isinstance(value, int) or isinstance(value, bool):
            errors.append(f"{LABELS[key]} must be a whole number.")
            continue
        low, high = NUMERIC_LIMITS[key]
        if not low <= value <= high:
            errors.append(f"{LABELS[key]} must be between {low} and {high}.")

    separator = data.get("LOOKALIKE_SEPARATOR")
    if (
        not isinstance(separator, str)
        or len(separator) != 1
        or separator in {".", " "}
        or separator.isspace()
    ):
        errors.append(
            "Lookalike separator must be exactly one non-space character "
            "other than a dot."
        )

    weights = data.get("WEIGHTS")
    total = 0
    weights_valid = isinstance(weights, dict)
    if weights_valid:
        for key in WEIGHT_KEYS:
            value = weights.get(key)
            if not isinstance(value, int) or isinstance(value, bool):
                errors.append(f"Weight for {key.replace('_', ' ')} must be a whole number.")
                weights_valid = False
                continue
            if not 0 <= value <= 100:
                errors.append(f"Weight for {key.replace('_', ' ')} must be between 0 and 100.")
                weights_valid = False
                continue
            total += value
        if weights_valid and total <= 0:
            errors.append("At least one weight must be greater than zero.")
    else:
        errors.append("Weight values are missing.")

    threshold_values = [data.get(key) for key in THRESHOLD_KEYS]
    if all(isinstance(value, int) and not isinstance(value, bool) for value in threshold_values):
        safe, suspicious, highly = threshold_values
        if not (0 <= safe <= suspicious <= highly):
            errors.append(
                "Thresholds must satisfy 0 ≤ Low Risk ≤ Suspicious ≤ Highly suspicious."
            )
        elif weights_valid and highly > total:
            errors.append(
                f"Highly suspicious threshold ({highly}) is higher than the total "
                f"weight ({total}), so that verdict is unreachable."
            )

    return errors


def load() -> dict:
    """Read persisted settings, falling back to defaults on any problem."""
    path = settings_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return copy.deepcopy(DEFAULTS)
    except (OSError, ValueError):
        return copy.deepcopy(DEFAULTS)

    data = _normalise(_merge(raw))
    return data if not _validate(data) else copy.deepcopy(DEFAULTS)


def save(data: dict) -> None:
    """Atomically write *data* to :func:`settings_path`."""
    path = settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temporary, path)


def _write_config(data: dict) -> None:
    for key in LIST_KEYS:
        setattr(config, key, frozenset(data[key]))
    for key in NUMERIC_KEYS:
        setattr(config, key, int(data[key]))
    config.LOOKALIKE_SEPARATOR = data["LOOKALIKE_SEPARATOR"]

    # Mutate in place: classifier and DFA modules hold a reference to this dict.
    config.WEIGHTS.clear()
    config.WEIGHTS.update({key: int(data["WEIGHTS"][key]) for key in WEIGHT_KEYS})
    config.MAX_SCORE = sum(config.WEIGHTS.values())


def _reload_dfas() -> None:
    for name in DFA_MODULES:
        importlib.reload(importlib.import_module(name))


def apply(data: dict) -> None:
    """Write *data* into ``config`` and rebuild every automaton."""
    data = _normalise(copy.deepcopy(data))
    errors = _validate(data)
    if errors:
        raise ValueError("; ".join(errors))

    with LOCK:
        _write_config(data)
        _reload_dfas()


def reset() -> dict:
    """Delete persisted overrides and restore ``config.py`` defaults."""
    path = settings_path()
    try:
        path.unlink()
    except FileNotFoundError:
        pass

    data = copy.deepcopy(DEFAULTS)
    apply(data)
    return data


def parse_form(form) -> tuple[dict, list[str]]:
    """Turn submitted form fields into ``(settings, errors)``.

    Invalid numbers are kept as strings so the settings page can show the user
    what they typed instead of silently replacing it.
    """
    data = _snapshot()

    for key in LIST_KEYS:
        raw = form.get(key)
        if raw is None:
            continue
        data[key] = [part.strip().lower() for part in re.split(r"[\r\n,]+", raw) if part.strip()]

    separator = form.get("LOOKALIKE_SEPARATOR")
    if separator is not None:
        data["LOOKALIKE_SEPARATOR"] = str(separator)

    for key in NUMERIC_KEYS:
        raw = form.get(key)
        if raw is None:
            continue
        text = str(raw).strip()
        try:
            data[key] = int(text)
        except ValueError:
            data[key] = text  # type: ignore[assignment]

    for key in WEIGHT_KEYS:
        raw = form.get(f"weight_{key}")
        if raw is None:
            continue
        text = str(raw).strip()
        try:
            data["WEIGHTS"][key] = int(text)
        except ValueError:
            data["WEIGHTS"][key] = text  # type: ignore[assignment]

    data = _normalise(data)
    errors = _validate(data)
    return data, errors


def bootstrap() -> dict:
    """Load and apply persisted settings at process start."""
    try:
        data = load()
        apply(data)
        return data
    except Exception:
        # A corrupt or unusable file must never keep the app from starting.
        data = copy.deepcopy(DEFAULTS)
        apply(data)
        return data
