from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

import streamlit as st
import yaml
from manifest_tools import (
    DEMOS_DIR,
    default_models_dir,
    generate_manifest,
    parse_manifest,
    render_page_header,
    repair_manifest,
)
from templates import (
    DEMO_CATEGORIES,
    DEMOS,
    DEMOS_BY_ID,
    DemoSpec,
    build_custom_script,
)

render_page_header(
    1,
    "1. Model & Demo",
    "Pick a click-only built-in demo or upload a custom compiled ELF model binary.",
)

SOURCE_OPTIONS = ("demo", "custom")
SOURCE_LABELS = {
    "demo": "Built-in demo (click-only)",
    "custom": "Custom ELF binary",
}

current_source = st.session_state.get("source_mode", "demo")
default_idx = 0 if current_source == "demo" else 1

selected_source = st.radio(
    "Experiment source",
    options=list(SOURCE_OPTIONS),
    index=default_idx,
    format_func=lambda key: SOURCE_LABELS[key],
    horizontal=True,
)


def _load_demo_into_state(demo: DemoSpec, models_dir: str) -> None:
    template_path = DEMOS_DIR / demo.manifest_file
    raw_template = template_path.read_text(encoding="utf-8")
    repaired_yaml = repair_manifest(raw_template, models_dir=models_dir)
    parsed = parse_manifest(repaired_yaml)
    artifact = parsed.get("artifact", {})
    binary_str = str(artifact.get("binary", "")) if isinstance(artifact, dict) else ""

    st.session_state["source_mode"] = "demo"
    st.session_state["demo_id"] = demo.id
    st.session_state["models_dir"] = models_dir
    st.session_state["binary_path"] = binary_str
    st.session_state["binary_name"] = Path(binary_str).name if binary_str else ""
    st.session_state["manifest_yaml"] = repaired_yaml
    st.session_state["manifest_warnings"] = ""
    st.session_state["sim_code"] = demo.script
    st.session_state["sim_code_auto"] = demo.script
    st.session_state["experiment_label"] = f"{demo.category} — {demo.label}"


col_left, col_right = st.columns([3, 2])

if selected_source == "demo":
    active_demo_id = st.session_state.get("demo_id")
    active_demo = DEMOS_BY_ID.get(active_demo_id) if active_demo_id else None

    default_cat_idx = (
        DEMO_CATEGORIES.index(active_demo.category)
        if active_demo and active_demo.category in DEMO_CATEGORIES
        else 0
    )

    with col_left, st.container(border=True):
        st.markdown("**Select demo scenario**")
        category = st.selectbox(
            "Category",
            options=list(DEMO_CATEGORIES),
            index=default_cat_idx,
        )

        category_demos = [d for d in DEMOS if d.category == category]
        default_demo_idx = next(
            (
                i
                for i, d in enumerate(category_demos)
                if active_demo and d.id == active_demo.id
            ),
            0,
        )
        chosen_demo = st.selectbox(
            "Scenario",
            options=category_demos,
            index=default_demo_idx,
            format_func=lambda d: d.label,
        )

        saved_models_dir = st.session_state.get("models_dir") or default_models_dir()
        with st.expander("Local models directory (`MODELS_DIR`)", expanded=False):
            models_dir = st.text_input(
                "Path to compiled demo models (`sim2cpp`)",
                value=saved_models_dir,
                help=(
                    "Used by `river-manifest repair` to resolve "
                    "`$MODELS_DIR` and `$BUILD_ID`."
                ),
            ).strip()
            if Path(models_dir).is_dir():
                st.caption(f"Directory found: `{models_dir}`")
            else:
                st.warning(
                    f"Directory `{models_dir}` was not found. "
                    "Update the path above or upload a custom ELF binary instead."
                )

        already_loaded = (
            st.session_state.get("source_mode") == "demo"
            and st.session_state.get("demo_id") == chosen_demo.id
            and bool(st.session_state.get("manifest_yaml"))
        )

        if already_loaded:
            btn_col1, btn_col2 = st.columns(2)
            if btn_col1.button(
                "Continue to Manifest →",
                type="primary",
                width="stretch",
            ):
                st.switch_page("pages/manifest.py")
            if btn_col2.button(
                "Reload demo defaults",
                type="secondary",
                width="stretch",
            ):
                try:
                    with st.spinner("Loading demo manifest…"):
                        _load_demo_into_state(chosen_demo, models_dir)
                except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
                    st.error(str(exc))
                else:
                    st.switch_page("pages/manifest.py")
        else:
            if st.button(
                "Load demo & continue to Manifest →",
                type="primary",
                width="stretch",
            ):
                try:
                    with st.spinner("Preparing demo manifest…"):
                        _load_demo_into_state(chosen_demo, models_dir)
                except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
                    st.error(str(exc))
                else:
                    st.switch_page("pages/manifest.py")

    with col_right, st.container(border=True):
        st.markdown("**Scenario details**")
        st.caption(chosen_demo.description)
        st.code(
            f"cli:      {chosen_demo.make_cmd}\n"
            f"manifest: {chosen_demo.manifest_file}\n"
            f"port:     {chosen_demo.port}",
            language="text",
        )

else:
    with col_left, st.container(border=True):
        st.markdown("**Upload ELF binary**")
        uploaded_file = st.file_uploader(
            "Model ELF binary",
            accept_multiple_files=False,
            help="The uploaded filename is preserved for manifest generation.",
        )

        has_existing_custom = (
            st.session_state.get("source_mode") == "custom"
            and bool(st.session_state.get("binary_path"))
            and bool(st.session_state.get("manifest_yaml"))
        )

        if has_existing_custom and uploaded_file is None:
            st.info(f"Loaded custom binary: `{st.session_state.get('binary_name')}`")
            if st.button(
                "Continue with loaded binary →",
                type="primary",
                width="stretch",
            ):
                st.switch_page("pages/manifest.py")

        if st.button(
            "Use this binary & continue →",
            type="primary",
            disabled=uploaded_file is None,
            width="stretch",
        ):
            if uploaded_file is None:
                st.stop()

            filename = Path(uploaded_file.name).name
            upload_dir: Path | None = None
            try:
                if filename != uploaded_file.name or not filename:
                    raise RuntimeError("The uploaded binary has an invalid filename.")

                contents = uploaded_file.getvalue()
                if not contents.startswith(b"\x7fELF"):
                    raise RuntimeError(f"`{filename}` is not an ELF binary.")

                # TODO(security): Saving arbitrary user-uploaded ELF binaries and
                # marking them executable allows any user with dashboard access to
                # execute arbitrary code on the server host when the simulation runs.
                # Add measures to restrict or sandbox uploaded binaries before
                # production deployment.
                upload_dir = Path(tempfile.mkdtemp(prefix="river-dashboard-upload-"))
                binary = upload_dir / filename
                binary.write_bytes(contents)
                binary.chmod(0o700)

                with st.spinner("Generating manifest from ELF binary…"):
                    manifest_text, warnings = generate_manifest(binary)
                    parsed = parse_manifest(manifest_text)
                    auto_script = build_custom_script(parsed, mode="monitoring")
            except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
                if upload_dir is not None:
                    shutil.rmtree(upload_dir, ignore_errors=True)
                st.error(str(exc))
                st.stop()

            prev_upload_dir = st.session_state.get("_custom_upload_dir")
            if prev_upload_dir and Path(prev_upload_dir).is_dir():
                shutil.rmtree(prev_upload_dir, ignore_errors=True)

            st.session_state["_custom_upload_dir"] = str(upload_dir)
            st.session_state["source_mode"] = "custom"
            st.session_state["demo_id"] = None
            st.session_state["binary_path"] = str(binary)
            st.session_state["binary_name"] = filename
            st.session_state["manifest_yaml"] = manifest_text
            st.session_state["manifest_warnings"] = warnings
            st.session_state["custom_sim_mode"] = "monitoring"
            st.session_state["sim_code"] = auto_script
            st.session_state["sim_code_auto"] = auto_script
            st.session_state["experiment_label"] = f"Custom binary — {filename}"
            st.switch_page("pages/manifest.py")

    with col_right, st.container(border=True):
        st.markdown("**Custom binary workflow**")
        st.caption(
            "Upload a compiled Linux ELF executable (with DWARF debug symbols for "
            "automatic Simulink discovery, or standard ELF symbols for manual hooks)."
        )
        st.code(
            "1. river-manifest generate inspects hooks & signals\n"
            "2. Select read/write hooks in the YAML manifest\n"
            "3. Configure trajectories & run via river_api",
            language="text",
        )
