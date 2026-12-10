from __future__ import annotations

from typing import Any, cast

import plotly.express as px
import streamlit as st
from manifest_tools import manifest_cycles, render_page_header
from runner import (
    SimulationRun,
    launch_simulation,
    read_redis_results,
    read_redis_status,
)
from templates import exportable_script

results_only = bool(st.session_state.get("results_only_mode"))
manifest = cast(dict[str, Any] | None, st.session_state.get("parsed_manifest"))
run = cast(SimulationRun | None, st.session_state.get("sim_run"))
cli_mode = results_only or run is None

if cli_mode:
    render_page_header(
        4,
        "Simulation Results" if results_only else "4. Simulation Results",
        "Live Redis monitor",
        show_tracker=not results_only,
    )
else:
    active_run = cast(SimulationRun, run)
    render_page_header(
        4,
        "4. Simulation Results",
        f"Active experiment: **{active_run.label}**",
    )

    with st.container(border=True):
        act_man, act_sim, act_rerun, act_dl_py, act_dl_yaml = st.columns(5)
        if act_man.button("← Edit Manifest", width="stretch"):
            st.switch_page("pages/manifest.py")
        if act_sim.button("← Edit Simulation", width="stretch"):
            st.switch_page("pages/simulation.py")
        if act_rerun.button("Re-run Simulation", type="primary", width="stretch"):
            sim_code = st.session_state.get("sim_code", "")
            manifest_yaml = st.session_state.get("manifest_yaml", "")
            host = st.session_state.get("server_host", "127.0.0.1")
            if sim_code and manifest_yaml:
                active_run.cleanup()
                st.session_state["sim_run"] = launch_simulation(
                    script=sim_code,
                    manifest_text=manifest_yaml,
                    host=host,
                    label=active_run.label,
                )
                st.rerun()

        manifest_yaml_str = st.session_state.get("manifest_yaml", "")
        sim_code_str = st.session_state.get("sim_code", "")
        if sim_code_str and manifest_yaml_str:
            standalone_py = exportable_script(
                sim_code=sim_code_str,
                manifest_text=manifest_yaml_str,
                host=st.session_state.get("server_host", "127.0.0.1"),
                cycles=manifest_cycles(manifest) if manifest else 100,
            )
            act_dl_py.download_button(
                "Download script (.py)",
                data=standalone_py,
                file_name="river_experiment.py",
                mime="text/x-python",
                width="stretch",
            )
            act_dl_yaml.download_button(
                "Download manifest (.yaml)",
                data=manifest_yaml_str,
                file_name="experiment.river.yaml",
                mime="application/x-yaml",
                width="stretch",
            )


@st.fragment(run_every=0.25)
def live_results() -> None:
    if not cli_mode:
        current_run = cast(SimulationRun, run)
        status, message = current_run.state
        if current_run.results_mode == "redis" and status in ("starting", "running"):
            redis_state = read_redis_status()
            if redis_state is not None and redis_state[0] == "error":
                status, message = redis_state
    else:
        redis_state = read_redis_status()
        status, message = redis_state if redis_state is not None else ("", "")

    if status in ("starting", "running"):
        if not cli_mode:
            msg_col, stop_col = st.columns([5, 1], vertical_alignment="center")
            msg_col.info(message)
            if stop_col.button("Stop simulation", width="stretch"):
                cast(SimulationRun, run).stop()
                st.rerun()
        else:
            st.info(message)
    elif status == "complete":
        st.success(message)
    elif status == "stopped":
        st.warning(message)
    elif status == "error":
        st.error(message)

    if not cli_mode:
        current_run = cast(SimulationRun, run)
        logs = current_run.logs
        if logs or status == "error":
            with st.expander("Simulation console output", expanded=(status == "error")):
                st.code(logs or "No console output captured.", language="text")

    try:
        if cli_mode:
            dataframe = read_redis_results()
        else:
            current_run = cast(SimulationRun, run)
            if current_run.results_mode == "response":
                dataframe = current_run.read_response_dataframe()
            else:
                dataframe = read_redis_results(manifest)
    except RuntimeError as exc:
        st.error(str(exc))
        return

    if dataframe.empty:
        if status not in ("error", "stopped"):
            st.info("Waiting for simulation data…")
        return

    signal_columns = [column for column in dataframe.columns if column != "time"]
    sample_count = len(dataframe)
    if st.session_state.get("_known_signal_cols") != tuple(signal_columns):
        st.session_state["_known_signal_cols"] = tuple(signal_columns)
        st.session_state["_visible_signals"] = list(signal_columns)

    with st.container(border=True):
        st.markdown(
            f"**Time series** · `{len(signal_columns)}` signals, "
            f"`{sample_count}` samples"
        )
        flt_col, sub_col = st.columns([4, 1], vertical_alignment="bottom")
        visible_signals = flt_col.multiselect(
            "Visible signals",
            options=signal_columns,
            key="_visible_signals",
        )
        separate_subplots = sub_col.toggle(
            "Separate subplots",
            key="_separate_subplots",
            disabled=len(visible_signals) <= 1,
        )

        if visible_signals:
            use_facets = separate_subplots and len(visible_signals) > 1
            figure = px.line(
                dataframe,
                x="time",
                y=visible_signals,
                facet_row="variable" if use_facets else None,
                height=min(900, 210 * len(visible_signals)) if use_facets else 420,
                labels={"value": "Signal value", "variable": "Signals"},
            )
            if use_facets:
                figure.update_yaxes(matches=None)
                figure.for_each_annotation(
                    lambda ann: ann.update(text=ann.text.split("=")[-1])
                )
            figure.update_layout(
                xaxis_title="Loop cycle",
                uirevision="constant",
                margin={"t": 20, "b": 35},
            )
            st.plotly_chart(figure, width="stretch", key="live-results")
        else:
            st.info("Select at least one signal to display the chart.")

    with st.container(border=True):
        hdr_col, dl_col = st.columns([4, 1], vertical_alignment="center")
        hdr_col.markdown("**Latest data**")
        dl_col.download_button(
            "Export trace to CSV",
            data=dataframe.to_csv(index=False),
            file_name="river-simulation.csv",
            mime="text/csv",
            width="stretch",
        )
        st.dataframe(dataframe, width="stretch", hide_index=True)


live_results()
