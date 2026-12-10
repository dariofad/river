from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st
import yaml
from code_editor import code_editor
from manifest_tools import (
    DEMOS_DIR,
    extract_signals,
    generate_manifest,
    manifest_cycles,
    needs_repair,
    parse_manifest,
    render_stepper,
    repair_manifest,
    validate_manifest_config,
)
from templates import DEMO_MANIFESTS, DEMOS_BY_ID, build_custom_script


def _validate_manifest(
    yaml_text: str,
) -> tuple[dict[str, Any] | None, str | None, int | None]:
    try:
        return parse_manifest(yaml_text), None, None
    except yaml.MarkedYAMLError as exc:
        line = exc.problem_mark.line + 1 if exc.problem_mark is not None else None
        detail = exc.problem or str(exc)
        msg = f"Line {line}: {detail}" if line else detail
        return None, msg, line
    except (ValueError, yaml.YAMLError) as exc:
        return None, str(exc), None


render_stepper(2)

st.title("2. Review & Edit the Manifest")

if not st.session_state.get("manifest_yaml"):
    st.warning("Select a built-in demo or upload a model binary first.")
    if st.button("← Go to Model & Demo", type="primary"):
        st.switch_page("pages/upload.py")
    st.stop()

source_mode = st.session_state.get("source_mode", "custom")
binary_path_str = st.session_state.get("binary_path", "")
binary_name = st.session_state.get("binary_name", "")
models_dir = st.session_state.get("models_dir")
demo_id = st.session_state.get("demo_id")
active_demo = DEMOS_BY_ID.get(demo_id) if demo_id else None

st.caption(
    f"Active experiment: **{st.session_state.get('experiment_label', binary_name)}**"
)

template_choices: list[str] = []
if active_demo is not None:
    template_choices.append(f"Demo template ({active_demo.manifest_file})")
if binary_path_str and Path(binary_path_str).is_file():
    template_choices.append("Generate fresh from binary")
for tmpl in DEMO_MANIFESTS.get(binary_name, []):
    if active_demo is None or tmpl != active_demo.manifest_file:
        template_choices.append(tmpl)

if template_choices:
    with st.expander("Reload or switch manifest template", expanded=False):
        t_col1, t_col2 = st.columns([3, 1])
        chosen_tmpl = t_col1.selectbox(
            "Template source",
            options=template_choices,
            label_visibility="collapsed",
        )
        if t_col2.button("Apply template", width="stretch"):
            try:
                binary_arg = Path(binary_path_str) if binary_path_str else None
                with st.spinner("Updating manifest…"):
                    if chosen_tmpl == "Generate fresh from binary":
                        if binary_arg is None:
                            raise RuntimeError("No binary path is available.")
                        new_yaml, warnings = generate_manifest(binary_arg)
                    else:
                        tmpl_name = (
                            active_demo.manifest_file
                            if active_demo and chosen_tmpl.startswith("Demo template")
                            else chosen_tmpl
                        )
                        raw = (DEMOS_DIR / tmpl_name).read_text(encoding="utf-8")
                        new_yaml = repair_manifest(
                            raw,
                            binary=binary_arg if source_mode == "custom" else None,
                            models_dir=models_dir,
                        )
                        warnings = ""
            except (OSError, RuntimeError) as exc:
                st.error(str(exc))
            else:
                st.session_state["manifest_yaml"] = new_yaml
                st.session_state["manifest_warnings"] = warnings
                st.rerun()

warnings_text = st.session_state.get("manifest_warnings", "")
if warnings_text:
    st.warning(warnings_text)

_, _, initial_err_line = _validate_manifest(st.session_state["manifest_yaml"])

col_editor, col_info = st.columns([3, 2])

with col_editor:
    manifest_text = code_editor(
        "Editable YAML manifest",
        state_key="manifest_yaml",
        language="yaml",
        height=520,
        error_line=initial_err_line,
    )

parsed_manifest, parse_error, _ = _validate_manifest(manifest_text)
semantic_errors: list[str] = []
semantic_warnings: list[str] = []
if parsed_manifest is not None:
    semantic_errors, semantic_warnings = validate_manifest_config(parsed_manifest)

if parse_error is not None:
    col_editor.error(f"YAML syntax error — {parse_error}")

with col_info:
    st.subheader("Manifest summary")
    if parse_error is not None or parsed_manifest is None:
        st.error(f"YAML validation error: {parse_error}")
    else:
        if semantic_errors:
            st.error("Manifest issues:\n- " + "\n- ".join(semantic_errors))
        if semantic_warnings:
            st.warning("\n".join(semantic_warnings))
        settings = parsed_manifest.get("settings", {})
        cycles = manifest_cycles(parsed_manifest)
        sample_every = (
            settings.get("sample_every", 1) if isinstance(settings, dict) else 1
        )
        timer = settings.get("timer", {}) if isinstance(settings, dict) else {}
        timer_label = (
            f"{timer.get('model', '?')}.{timer.get('hook', '?')}"
            if isinstance(timer, dict)
            else "—"
        )

        st.markdown("**Settings**")
        st.code(
            f"cycles:       {cycles}\n"
            f"sample_every: {sample_every}\n"
            f"timer:        {timer_label}",
            language="text",
        )

        signals = extract_signals(parsed_manifest)
        write_sigs = [s for s in signals if "write" in s.actions]
        read_sigs = [s for s in signals if "read" in s.actions]

        st.markdown(f"**Active `write` signals ({len(write_sigs)})**")
        if write_sigs:
            st.code(
                "\n".join(f"{s.path}  # {s.dtype}" for s in write_sigs),
                language="text",
            )
        else:
            st.caption("None configured (passive monitoring / internal inputs).")

        st.markdown(f"**Active `read` signals ({len(read_sigs)})**")
        if read_sigs:
            st.code(
                "\n".join(f"{s.path}  # {s.dtype}" for s in read_sigs),
                language="text",
            )
        else:
            st.caption("No `action: read` hooks selected.")

        supported_sigs = [s for s in signals if s.supported]
        with st.expander(
            f"Supported catalog signals ({len(supported_sigs)})", expanded=False
        ):
            if supported_sigs:
                df = pd.DataFrame(
                    [
                        {
                            "Path": s.path,
                            "Type": s.dtype,
                            "Category": s.category,
                            "Hooks": ", ".join(s.actions) or "—",
                        }
                        for s in supported_sigs
                    ]
                )
                st.dataframe(df, width="stretch", hide_index=True)
            else:
                st.caption("No supported scalar signals discovered.")

st.divider()
nav_back, _, nav_next = st.columns([1, 2, 1])
if nav_back.button("← Back to Model & Demo", width="stretch"):
    st.switch_page("pages/upload.py")

if nav_next.button(
    "Continue to Simulation →",
    type="primary",
    disabled=parsed_manifest is None or bool(semantic_errors),
    width="stretch",
):
    if parsed_manifest is None:
        st.stop()
    try:
        final_yaml = manifest_text
        if needs_repair(parsed_manifest):
            binary_arg = (
                Path(binary_path_str)
                if source_mode == "custom" and binary_path_str
                else None
            )
            final_yaml = repair_manifest(
                final_yaml, binary=binary_arg, models_dir=models_dir
            )
            parsed_manifest = parse_manifest(final_yaml)
            st.session_state["manifest_yaml"] = final_yaml
    except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        st.error(str(exc))
        st.stop()

    # If the user has not customized the auto-generated script yet, keep it synced
    # with any updated `write` hooks or `cycles` from the edited manifest.
    if source_mode == "custom" and st.session_state.get(
        "sim_code"
    ) == st.session_state.get("sim_code_auto"):
        mode = st.session_state.get("custom_sim_mode", "monitoring")
        refreshed = build_custom_script(parsed_manifest, mode=mode)
        st.session_state["sim_code"] = refreshed
        st.session_state["sim_code_auto"] = refreshed

    st.session_state["parsed_manifest"] = parsed_manifest
    st.switch_page("pages/simulation.py")
