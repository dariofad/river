from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeIs

import streamlit as st
import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
CLIENT_DIR = REPOSITORY_ROOT / "client"
DEMOS_DIR = REPOSITORY_ROOT / "simulator" / "demos"
DEFAULT_MODELS_DIR = REPOSITORY_ROOT.parent / "sim2cpp"
MANIFEST_TOOL = Path(
    os.environ.get("RIVER_MANIFEST_TOOL", REPOSITORY_ROOT / "river-manifest")
).expanduser()

STEP_LABELS = (
    (1, "1. Model"),
    (2, "2. Manifest"),
    (3, "3. Simulation"),
    (4, "4. Results"),
)

_HEADER_CSS = """
<style>
div.block-container { padding-top: 2rem; padding-bottom: 2.5rem; }
.rv-tracker {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 0.45rem;
  font-size: 0.8rem;
  opacity: 0.88;
  flex-wrap: wrap;
}
.rv-step {
  padding: 0.14rem 0.55rem;
  border-radius: 999px;
  opacity: 0.55;
}
.rv-step-done { opacity: 0.82; }
.rv-step-active {
  opacity: 1;
  font-weight: 600;
  background: rgba(128, 128, 128, 0.16);
  border: 1px solid rgba(128, 128, 128, 0.3);
}
.rv-sep { opacity: 0.35; font-size: 0.75rem; }
</style>
"""
SCALAR_TYPES = set(
    "bool int8 int16 int32 int64 uint8 uint16 uint32 uint64 float32 float64".split()
)
VALID_PHASES = {"entry", "return", "post_outputs", "custom"}
SIGNAL_LIMIT = 16


@dataclass(frozen=True)
class SignalEntry:
    model: str
    name: str
    path: str
    category: str
    dtype: str
    supported: bool
    actions: tuple[str, ...]


def default_models_dir() -> str:
    return os.environ.get("MODELS_DIR") or str(DEFAULT_MODELS_DIR)


def generate_manifest(binary: Path) -> tuple[str, str]:
    if not MANIFEST_TOOL.is_file():
        raise RuntimeError(
            f"Manifest tool not found at `{MANIFEST_TOOL}`. "
            "Run `make build` from the repository root first."
        )
    try:
        result = subprocess.run(
            [
                str(MANIFEST_TOOL),
                "generate",
                "--binary",
                str(binary),
                "--output",
                "-",
            ],
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
        )
    except OSError as exc:
        raise RuntimeError(f"Could not run the manifest generator: {exc}") from exc
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Manifest generation failed.")

    warnings = "\n".join(
        line for line in result.stderr.splitlines() if line.startswith("warning:")
    )
    return result.stdout, warnings


def repair_manifest(
    manifest_text: str,
    binary: Path | None = None,
    models_dir: str | None = None,
) -> str:
    if not MANIFEST_TOOL.is_file():
        raise RuntimeError(
            f"Manifest tool not found at `{MANIFEST_TOOL}`. "
            "Run `make build` from the repository root first."
        )
    cmd = [
        str(MANIFEST_TOOL),
        "repair",
        "--manifest",
        "-",
        "--output",
        "-",
    ]
    if binary is not None:
        cmd.extend(["--binary", str(binary)])
    if models_dir:
        cmd.extend(["--models-dir", models_dir])
    try:
        result = subprocess.run(
            cmd,
            input=manifest_text,
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
        )
    except OSError as exc:
        raise RuntimeError(f"Could not run the manifest repair tool: {exc}") from exc
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Manifest repair failed.")
    return result.stdout


def needs_repair(manifest: dict[str, Any]) -> bool:
    artifact = manifest.get("artifact", {})
    if not isinstance(artifact, dict):
        return False
    return str(artifact.get("binary", "")).startswith("$") or str(
        artifact.get("build_id", "")
    ).startswith("$")


def parse_manifest(manifest_text: str) -> dict[str, Any]:
    parsed = yaml.safe_load(manifest_text)
    if not isinstance(parsed, dict):
        raise ValueError("The manifest must be a YAML mapping.")
    return parsed


def manifest_cycles(manifest: dict[str, Any]) -> int:
    settings = manifest.get("settings", {})
    if not isinstance(settings, dict):
        return 100
    raw_cycles = settings.get("cycles", 100)
    try:
        return max(1, int(raw_cycles))
    except (TypeError, ValueError):
        return 100


def extract_signals(manifest: dict[str, Any]) -> list[SignalEntry]:
    entries: list[SignalEntry] = []
    models = manifest.get("models", [])
    if not isinstance(models, list):
        return entries

    section_defaults = {
        "inputs": "input",
        "outputs": "output",
        "states": "state",
    }

    for model in models:
        if not isinstance(model, dict) or not model.get("enabled", False):
            continue
        model_name = str(model.get("name", ""))

        hook_actions: dict[str, list[str]] = {}
        hooks = model.get("hooks") or []
        if isinstance(hooks, list):
            for hook in hooks:
                if not isinstance(hook, dict):
                    continue
                action = str(hook.get("action", "")).strip()
                data_list = hook.get("data") or []
                if not action or not isinstance(data_list, list):
                    continue
                for path in data_list:
                    path_str = str(path)
                    bucket = hook_actions.setdefault(path_str, [])
                    if action not in bucket:
                        bucket.append(action)

        seen_paths: set[str] = set()
        for section, default_cat in section_defaults.items():
            items = model.get(section) or []
            if not isinstance(items, list):
                continue
            for datum in items:
                if not isinstance(datum, dict):
                    continue
                path = str(datum.get("path", "")).strip()
                if not path:
                    continue
                seen_paths.add(path)
                supported = bool(datum.get("supported", True)) or ("address" in datum)
                entries.append(
                    SignalEntry(
                        model=model_name,
                        name=str(datum.get("name", path.rsplit(".", 1)[-1])),
                        path=path,
                        category=str(datum.get("category") or default_cat),
                        dtype=str(datum.get("type", "float64")),
                        supported=supported,
                        actions=tuple(hook_actions.get(path, ())),
                    )
                )

        # Include any hooked signal paths not listed in the catalog sections.
        for path, actions in hook_actions.items():
            if path not in seen_paths:
                entries.append(
                    SignalEntry(
                        model=model_name,
                        name=path.rsplit(".", 1)[-1],
                        path=path,
                        category="custom",
                        dtype="float64",
                        supported=True,
                        actions=tuple(actions),
                    )
                )

    return entries


def _is_pos_int(val: Any) -> TypeIs[int]:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def validate_manifest_config(
    manifest: dict[str, Any],
) -> tuple[list[str], list[str]]:
    """Checks manifest semantics against River's compiler rules."""
    errors: list[str] = []
    warnings: list[str] = []
    if manifest.get("version") != 1:
        errors.append("`version` must be 1.")
    artifact = manifest.get("artifact")
    if not isinstance(artifact, dict) or not str(artifact.get("binary", "")).strip():
        errors.append("`artifact.binary` is required.")

    settings = manifest.get("settings")
    if not isinstance(settings, dict):
        return [*errors, "`settings` mapping is required."], warnings

    raw_c, raw_s = settings.get("cycles"), settings.get("sample_every")
    if not _is_pos_int(raw_c):
        errors.append("`settings.cycles` must be an integer >= 1.")
    if not _is_pos_int(raw_s):
        errors.append("`settings.sample_every` must be an integer >= 1.")
    timer = settings.get("timer") if isinstance(settings.get("timer"), dict) else {}
    t_model = str(timer.get("model", "")).strip()
    t_hook = str(timer.get("hook", "")).strip()
    if not t_model or not t_hook:
        errors.append("`settings.timer.model` and `settings.timer.hook` are required.")

    enabled_hooks: dict[str, set[str]] = {}
    counts = {"read": 0, "write": 0}
    for model in manifest.get("models") or []:
        if not isinstance(model, dict) or not model.get("enabled", False):
            continue
        mname = str(model.get("name", "")).strip()
        if not mname or mname in enabled_hooks:
            errors.append(f"Invalid or duplicate enabled model `{mname}`.")
            continue
        raw_hooks = model.get("available_hooks") or []
        avail = {str(h.get("id", "")).strip() for h in raw_hooks if isinstance(h, dict)}
        avail.discard("")
        enabled_hooks[mname] = avail
        secs = (model.get(s) or [] for s in ("inputs", "outputs", "states"))
        catalog = {
            str(d.get("path", "")).strip(): d
            for items in secs
            for d in items
            if isinstance(d, dict) and str(d.get("path", "")).strip()
        }
        for hook in model.get("hooks") or []:
            if not isinstance(hook, dict):
                continue
            hid = str(hook.get("id", "")).strip()
            phase, action = (
                str(hook.get("phase", "")).strip(),
                str(hook.get("action", "")).strip(),
            )
            off = hook.get("offset")
            if hid not in avail:
                errors.append(f"`{mname}` hook `{hid}` is not in `available_hooks`.")
            if action not in counts:
                errors.append(f"`{mname}` hook `{hid}` has invalid action `{action}`.")
            if phase not in VALID_PHASES:
                errors.append(f"`{mname}` hook `{hid}` has invalid phase `{phase}`.")
            elif phase == "post_outputs" and hid != "step":
                errors.append("`post_outputs` is only valid on `step`.")
            elif phase == "custom" and not (
                isinstance(off, int) and not isinstance(off, bool) and off >= 0
            ):
                errors.append(f"`{mname}` custom hook `{hid}` requires `offset`.")
            elif phase != "custom" and off is not None:
                errors.append("`offset` is only allowed when `phase: custom`.")
            data_list = hook.get("data")
            if not isinstance(data_list, list) or not data_list:
                errors.append(f"`{mname}` {action} hook `{hid}` has empty `data`.")
                continue
            for raw_p in data_list:
                path = str(raw_p).strip()
                datum = catalog.get(path)
                if datum is None:
                    errors.append(f"Hook `{hid}` references unknown signal `{path}`.")
                elif not (bool(datum.get("supported", True)) or "address" in datum):
                    errors.append(f"Signal `{path}` is unsupported.")
                elif str(datum.get("type", "")) not in SCALAR_TYPES:
                    errors.append(f"Signal `{path}` has unsupported type.")
                elif action in counts:
                    counts[action] += 1

    if not enabled_hooks:
        errors.append("At least one model must have `enabled: true`.")
    elif (
        t_model
        and t_hook
        and (t_model not in enabled_hooks or t_hook not in enabled_hooks[t_model])
    ):
        errors.append(f"Timer `{t_model}.{t_hook}` is not an enabled available hook.")
    if max(counts.values()) > SIGNAL_LIMIT:
        errors.append(f"At most {SIGNAL_LIMIT} read and {SIGNAL_LIMIT} write signals.")
    if not errors and counts["read"] == 0:
        warnings.append("No `action: read` hooks configured — no trace recorded.")
    if not errors and _is_pos_int(raw_c) and _is_pos_int(raw_s) and raw_s > raw_c:
        warnings.append(f"`sample_every` ({raw_s}) exceeds `cycles` ({raw_c}).")
    return errors, warnings


def render_page_header(
    current_step: int,
    title: str,
    subtitle: str = "",
    *,
    show_tracker: bool = True,
) -> None:
    st.html(_HEADER_CSS)
    if show_tracker:
        nav_col, track_col = st.columns([1, 3], vertical_alignment="center")
        nav_col.page_link(
            "pages/upload.py",
            label="Home",
            icon=":material/home:",
            disabled=(current_step == 1),
        )
        parts: list[str] = []
        for num, label in STEP_LABELS:
            cls = (
                "rv-step rv-step-active"
                if num == current_step
                else "rv-step rv-step-done"
                if num < current_step
                else "rv-step"
            )
            parts.append(f'<span class="{cls}">{label}</span>')
        sep = '<span class="rv-sep">›</span>'
        track_col.html(f'<div class="rv-tracker">{sep.join(parts)}</div>')
    st.subheader(title)
    if subtitle:
        st.caption(subtitle)
