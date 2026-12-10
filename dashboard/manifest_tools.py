from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import streamlit as st
import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
CLIENT_DIR = REPOSITORY_ROOT / "client"
DEMOS_DIR = REPOSITORY_ROOT / "simulator" / "demos"
DEFAULT_MODELS_DIR = REPOSITORY_ROOT.parent / "sim2cpp"
MANIFEST_TOOL = Path(
    os.environ.get("RIVER_MANIFEST_TOOL", REPOSITORY_ROOT / "river-manifest")
).expanduser()

STEP_PAGES = (
    (1, "1. Model & Demo", "pages/upload.py"),
    (2, "2. Manifest", "pages/manifest.py"),
    (3, "3. Simulation", "pages/simulation.py"),
    (4, "4. Results", "pages/results.py"),
)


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


def render_stepper(current_step: int) -> None:
    has_manifest = bool(st.session_state.get("manifest_yaml"))
    unlocked = {
        1: True,
        2: has_manifest or bool(st.session_state.get("binary_path")),
        3: has_manifest,
        4: True,
    }
    cols = st.columns(len(STEP_PAGES))
    for col, (step_num, title, page_path) in zip(cols, STEP_PAGES, strict=True):
        is_current = step_num == current_step
        if col.button(
            title,
            key=f"_nav_step_{step_num}",
            type="primary" if is_current else "secondary",
            disabled=not unlocked[step_num],
            width="stretch",
        ):
            if not is_current:
                st.switch_page(page_path)
    st.divider()
