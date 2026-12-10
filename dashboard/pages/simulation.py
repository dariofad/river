from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import cast

import pandas as pd
import plotly.express as px
import streamlit as st
import yaml
from code_editor import code_editor, format_python_code
from manifest_tools import (
    extract_signals,
    manifest_cycles,
    needs_repair,
    parse_manifest,
    render_page_header,
    repair_manifest,
)
from runner import SimulationRun, dry_run_script, launch_simulation
from templates import CUSTOM_MODES, DEMOS_BY_ID, build_custom_script


def _check_python_syntax(code: str) -> tuple[str | None, int | None]:
    try:
        ast.parse(code, filename="simulation_script.py")
        return None, None
    except SyntaxError as exc:
        line = exc.lineno
        msg = f"Line {line}: {exc.msg}" if line else exc.msg
        return msg, line


manifest_yaml = st.session_state.get("manifest_yaml", "")
if not manifest_yaml:
    render_page_header(3, "3. Trajectory & Simulation")
    st.warning("Configure a model manifest before setting up the simulation.")
    if st.button("← Go to Model & Demo", type="primary"):
        st.switch_page("pages/upload.py")
    st.stop()

try:
    manifest = parse_manifest(manifest_yaml)
except (ValueError, yaml.YAMLError) as exc:
    render_page_header(3, "3. Trajectory & Simulation")
    st.error(f"The active manifest contains invalid YAML: {exc}")
    if st.button("← Back to Manifest to fix YAML", type="primary"):
        st.switch_page("pages/manifest.py")
    st.stop()

source_mode = st.session_state.get("source_mode", "custom")
demo_id = st.session_state.get("demo_id")
active_demo = DEMOS_BY_ID.get(demo_id) if demo_id else None
cycles = manifest_cycles(manifest)

render_page_header(
    3,
    "3. Trajectory & Simulation",
    f"Active experiment: **{st.session_state.get('experiment_label', 'Simulation')}** "
    f"· Cycles: `{cycles}`",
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

with st.container(border=True):
    bar_host, bar_tmpl, bar_load, bar_fmt, bar_chk = st.columns(
        [2, 2, 1, 1, 1], vertical_alignment="bottom"
    )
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
        help="Load a ready-to-run `river_api` template from the current manifest.",
    )

    if bar_load.button("Load template", width="stretch"):
        if selected_template == "demo_default" and active_demo is not None:
            new_code = active_demo.script
        else:
            st.session_state["custom_sim_mode"] = selected_template
            new_code = build_custom_script(manifest, mode=selected_template)
        st.session_state["sim_code"] = new_code
        st.session_state["sim_code_auto"] = new_code
        st.rerun()

    format_err: str | None = None
    if bar_fmt.button(
        "Format code",
        width="stretch",
        help="Auto-format indentation and style with `ruff`.",
    ):
        try:
            st.session_state["sim_code"] = format_python_code(
                st.session_state.get("sim_code", "")
            )
        except RuntimeError as exc:
            format_err = str(exc)
        else:
            st.rerun()

    check_requested = bar_chk.button(
        "Preview",
        width="stretch",
        help="Validate trajectory/perturbations offline and preview input waveforms.",
    )

if format_err is not None:
    st.warning(format_err)

_, initial_err_line = _check_python_syntax(st.session_state.get("sim_code", ""))

col_code, col_ref = st.columns([3, 2])

with col_code, st.container(border=True):
    st.markdown("**Python simulation script (`river_api`)**")
    sim_code = code_editor(
        "",
        state_key="sim_code",
        language="python",
        height=460,
        error_line=initial_err_line,
    )
    syntax_error, _ = _check_python_syntax(sim_code)
    if syntax_error is not None:
        st.error(f"Python syntax error — {syntax_error}")

signals = extract_signals(manifest)
supported_signals = sorted(
    (s for s in signals if s.supported),
    key=lambda s: (0 if s.actions else 1, s.path),
)

with col_ref, st.container(border=True):
    st.markdown("**Signals & API reference**")
    st.caption(f"Available manifest signals ({len(supported_signals)})")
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
        st.dataframe(sig_df, height=275, width="stretch", hide_index=True)
    else:
        st.caption("No supported scalar signals found in the active manifest.")

    st.caption("Pre-defined variables & helpers")
    st.code(
        f"HOST = {server_host!r}   CYCLES = {cycles}\n"
        "MANIFEST_TEXT, MANIFEST, REDIS_HOST, REDIS_PORT, REDIS_DB\n"
        "Ports: 8080 monit | 8081 fals | 8082 state | 8083 signal\n"
        "Helpers: RiverSession, ebpf_format(arr, dtype), get_time_array(n)",
        language="text",
    )

if check_requested and syntax_error is None:
    with st.container(border=True):
        st.markdown("**Input trajectory preview**")
        errs, warns, preview_traj, pert_cycles = dry_run_script(
            sim_code, manifest_yaml, host=server_host
        )
        if errs:
            st.error("Pre-flight errors:\n- " + "\n- ".join(errs))
        else:
            note = (
                f" · perturbations at {len(pert_cycles)} cycle(s)"
                if pert_cycles
                else ""
            )
            st.success(
                f"Pre-flight check passed ({len(preview_traj)} write signal(s) "
                f"× {cycles} cycles{note})."
            )
            if preview_traj:
                sig_names = list(preview_traj)
                use_facets = len(sig_names) > 1
                df_prev = pd.DataFrame({"time": range(cycles), **preview_traj})
                fig = px.line(
                    df_prev,
                    x="time",
                    y=sig_names,
                    facet_row="variable" if use_facets else None,
                    height=min(760, 210 * len(sig_names)) if use_facets else 240,
                    labels={"value": "Value", "variable": "Write signals"},
                )
                if use_facets:
                    fig.update_yaxes(matches=None)
                    fig.for_each_annotation(
                        lambda ann: ann.update(text=ann.text.split("=")[-1])
                    )
                fig.update_layout(
                    xaxis_title="Loop cycle",
                    showlegend=not use_facets,
                    margin={"t": 20, "b": 35},
                )
                if pert_cycles:
                    markers = (
                        (pert_cycles[0], pert_cycles[-1])
                        if len(pert_cycles) > 3
                        else pert_cycles
                    )
                    for pt in markers:
                        fig.add_vline(
                            x=pt, line_dash="dash", line_color="#ff4b4b", opacity=0.6
                        )
                st.plotly_chart(fig, width="stretch")
        if warns:
            st.warning("\n".join(warns))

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
