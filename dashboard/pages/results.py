from __future__ import annotations

from typing import Any, cast

import plotly.express as px
import streamlit as st
from manifest_tools import manifest_cycles, render_stepper
from runner import (
    SimulationRun,
    launch_simulation,
    read_redis_results,
    read_redis_status,
)
from templates import exportable_script

results_only = bool(st.session_state.get("results_only_mode"))
if not results_only:
    render_stepper(4)

st.title("Simulation Results" if results_only else "4. Simulation Results")

manifest = cast(dict[str, Any] | None, st.session_state.get("parsed_manifest"))
run = cast(SimulationRun | None, st.session_state.get("sim_run"))
cli_mode = results_only or run is None

if cli_mode:
    st.caption("Live Redis monitor")
else:
    active_run = cast(SimulationRun, run)
    st.caption(f"Experiment: **{active_run.label}**")

    act_sim, act_man, act_rerun, act_dl_py, act_dl_yaml = st.columns(5)
    if act_sim.button("← Edit Simulation", width="stretch"):
        st.switch_page("pages/simulation.py")
    if act_man.button("← Edit Manifest", width="stretch"):
        st.switch_page("pages/manifest.py")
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
    figure = px.line(
        dataframe,
        x="time",
        y=signal_columns,
        title=(
            f"Time series ({len(signal_columns)} signals, "
            f"{sample_count} samples received)"
        ),
        labels={"value": "Signal value", "variable": "Signals"},
    )
    figure.update_layout(xaxis_title="Loop cycle", uirevision="constant")
    st.plotly_chart(figure, width="stretch", key="live-results")

    st.subheader("Latest data")
    st.dataframe(dataframe, width="stretch", hide_index=True)
    st.download_button(
        "Export trace to CSV",
        data=dataframe.to_csv(index=False),
        file_name="river-simulation.csv",
        mime="text/csv",
    )


live_results()
