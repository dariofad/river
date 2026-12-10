from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import cast

import pandas as pd
import streamlit as st
import yaml
from manifest_tools import (
    extract_signals,
    manifest_cycles,
    needs_repair,
    parse_manifest,
    render_stepper,
    repair_manifest,
)
from runner import SimulationRun, launch_simulation
from templates import CUSTOM_MODES, DEMOS_BY_ID, build_custom_script

render_stepper(3)

st.title("3. Setup Trajectory & Simulation")

manifest_yaml = st.session_state.get("manifest_yaml", "")
if not manifest_yaml:
    st.warning("Configure a model manifest before setting up the simulation.")
    if st.button("← Go to Model & Demo", type="primary"):
        st.switch_page("pages/upload.py")
    st.stop()

try:
    manifest = parse_manifest(manifest_yaml)
except (ValueError, yaml.YAMLError) as exc:
    st.error(f"The active manifest contains invalid YAML: {exc}")
    if st.button("← Back to Manifest to fix YAML", type="primary"):
        st.switch_page("pages/manifest.py")
    st.stop()

source_mode = st.session_state.get("source_mode", "custom")
demo_id = st.session_state.get("demo_id")
active_demo = DEMOS_BY_ID.get(demo_id) if demo_id else None
cycles = manifest_cycles(manifest)

st.caption(
    f"Active experiment: **{st.session_state.get('experiment_label', 'Simulation')}** "
    f"· Cycles: `{cycles}`"
)

if not st.session_state.get("sim_code"):
    initial_script = (
        active_demo.script
        if active_demo is not None
        else build_custom_script(manifest, mode="monitoring")
    )
    st.session_state["sim_code"] = initial_script
    st.session_state["sim_code_auto"] = initial_script

default_host = st.session_state.get(
    "server_host", os.environ.get("RIVER_SERVER_HOST", "127.0.0.1")
)

template_options: dict[str, str] = {}
if active_demo is not None:
    template_options["demo_default"] = f"Demo default ({active_demo.make_cmd})"
template_options.update(CUSTOM_MODES)

bar_host, bar_tmpl, bar_btn = st.columns([2, 2, 1], vertical_alignment="bottom")
server_host = (
    bar_host.text_input(
        "River server host",
        value=default_host,
        help="Hostname or IP address where the River Go server is listening.",
    ).strip()
    or "127.0.0.1"
)
st.session_state["server_host"] = server_host

selected_template = bar_tmpl.selectbox(
    "Starter script template",
    options=list(template_options),
    format_func=lambda key: template_options[key],
    help=(
        "Load a ready-to-run `river_api` template generated from the current manifest."
    ),
)

if bar_btn.button("Load template", width="stretch"):
    if selected_template == "demo_default" and active_demo is not None:
        new_code = active_demo.script
    else:
        st.session_state["custom_sim_mode"] = selected_template
        new_code = build_custom_script(manifest, mode=selected_template)
    st.session_state["sim_code"] = new_code
    st.session_state["sim_code_auto"] = new_code
    st.session_state["_sim_editor"] = new_code
    st.rerun()

if "_sim_editor" not in st.session_state:
    st.session_state["_sim_editor"] = st.session_state["sim_code"]


def _sync_sim_editor() -> None:
    st.session_state["sim_code"] = st.session_state["_sim_editor"]


col_code, col_ref = st.columns([3, 2])

with col_code:
    sim_code = st.text_area(
        "Python simulation script (`river_api`)",
        key="_sim_editor",
        height=480,
        on_change=_sync_sim_editor,
        help=(
            "Write standard Python using `river_api` (`RiverSession`, `ebpf_format`, "
            "`get_time_array`). Edits are preserved when navigating across pages."
        ),
    )
    st.session_state["sim_code"] = sim_code

syntax_error: str | None = None
try:
    ast.parse(sim_code, filename="simulation_script.py")
except SyntaxError as exc:
    syntax_error = f"Line {exc.lineno}: {exc.msg}"

if syntax_error is not None:
    col_code.error(f"Python syntax error — {syntax_error}")

with col_ref:
    st.subheader("River API & signals reference")
    with st.expander("Pre-defined variables & `river_api` helpers", expanded=True):
        st.markdown(
            "- `HOST`: target River server (`" + server_host + "`)\n"
            f"- `CYCLES`: manifest `settings.cycles` (`{cycles}`)\n"
            "- `MANIFEST_TEXT` / `MANIFEST`: active YAML string & parsed dict\n"
            "- `REDIS_HOST`, `REDIS_PORT`, `REDIS_DB`: Redis connection settings\n"
            "- Ports: `8080` Monitoring · `8081` Falsification · "
            "`8082` State pert. · `8083` Signal pert.\n"
            "- `ebpf_format(array, dtype)` · `get_time_array(CYCLES, step=1.0)`"
        )

    signals = extract_signals(manifest)
    supported_signals = sorted(
        (s for s in signals if s.supported),
        key=lambda s: (0 if s.actions else 1, s.path),
    )
    st.markdown(f"**Available manifest signals ({len(supported_signals)})**")
    if supported_signals:
        sig_df = pd.DataFrame(
            [
                {
                    "Hook": ", ".join(s.actions) if s.actions else "catalog",
                    "Path": s.path,
                    "Type": s.dtype,
                    "Category": s.category,
                }
                for s in supported_signals
            ]
        )
        st.dataframe(sig_df, height=280, width="stretch", hide_index=True)
    else:
        st.caption("No supported scalar signals found in the active manifest.")

st.divider()
nav_back, _, nav_run = st.columns([1, 2, 1])
if nav_back.button("← Back to Manifest", width="stretch"):
    st.switch_page("pages/manifest.py")

if nav_run.button(
    "Run Simulation →",
    type="primary",
    disabled=syntax_error is not None or not sim_code.strip(),
    width="stretch",
):
    try:
        active_yaml = manifest_yaml
        if needs_repair(manifest):
            binary_path_str = st.session_state.get("binary_path", "")
            binary_arg = (
                Path(binary_path_str)
                if source_mode == "custom" and binary_path_str
                else None
            )
            active_yaml = repair_manifest(
                active_yaml,
                binary=binary_arg,
                models_dir=st.session_state.get("models_dir"),
            )
            manifest = parse_manifest(active_yaml)
            st.session_state["manifest_yaml"] = active_yaml
            st.session_state.pop("_manifest_editor", None)

        prev_run = cast(SimulationRun | None, st.session_state.get("sim_run"))
        if prev_run is not None:
            prev_run.cleanup()

        run = launch_simulation(
            script=sim_code,
            manifest_text=active_yaml,
            host=server_host,
            label=st.session_state.get("experiment_label", "Custom simulation"),
        )
    except (OSError, RuntimeError, ValueError, yaml.YAMLError) as exc:
        st.error(str(exc))
    else:
        st.session_state["parsed_manifest"] = manifest
        st.session_state["sim_run"] = run
        st.switch_page("pages/results.py")
