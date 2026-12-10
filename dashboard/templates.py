from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from manifest_tools import SignalEntry, extract_signals, manifest_cycles

SUPPORTED_EBPF_TYPES = {
    "bool",
    "int8",
    "int16",
    "int32",
    "int64",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "float32",
    "float64",
}

DEMO_MANIFESTS: dict[str, list[str]] = {
    "dualACC": ["m1_c1.river.yaml", "m1_c2.river.yaml", "m1_c3.river.yaml"],
    "Simulink2Code": ["m2_c1.river.yaml", "m2_c2.river.yaml"],
    "fuel_control": ["m3_c1.river.yaml", "m3_c2.river.yaml", "m3_c3.river.yaml"],
    "Tester": ["m4_c1.river.yaml"],
    "narmamaglev": ["m5_c1.river.yaml", "m5_c2.river.yaml", "m5_c3.river.yaml"],
}

CUSTOM_MODES: dict[str, str] = {
    "monitoring": "Monitoring (port 8080)",
    "falsification": "Falsification (port 8081)",
    "signal_perturbation": "Signal perturbation (port 8083)",
    "state_perturbation": "State perturbation (port 8082)",
}


@dataclass(frozen=True)
class DemoSpec:
    id: str
    category: str
    label: str
    make_cmd: str
    manifest_file: str
    port: int
    description: str
    script: str


def _monitoring_script(trajectory_block: str) -> str:
    return (
        "import numpy as np\n"
        "from river_api import RiverSession, ebpf_format, get_time_array\n\n"
        f"{trajectory_block}\n\n"
        "with RiverSession(HOST, 8080) as session:\n"
        "    session.send_payload(\n"
        '        {"manifest": MANIFEST_TEXT, "trajectory": trajectory}\n'
        "    )\n"
        '    print("[Server]:", session.wait_for_ack(expected_status="started"))\n'
        '    print("[Final]:", session.wait_for_ack(expected_status="completed"))\n'
    )


def _falsification_script(trajectory_block: str) -> str:
    return (
        "import numpy as np\n"
        "from river_api import RiverSession, ebpf_format, get_time_array\n\n"
        f"{trajectory_block}\n\n"
        "with RiverSession(HOST, 8081) as session:\n"
        "    session.send_payload(\n"
        '        {"manifest": MANIFEST_TEXT, "trajectory": trajectory}\n'
        "    )\n"
        '    print("[Server]:", session.wait_for_ack(expected_status="started"))\n'
        '    response = session.receive_response(expected_status="completed")\n'
        '    signals = response.get("OUT_SIGNALS", [])\n'
        '    print(f"[Final]: Received {len(signals)} output signal trace(s).")\n'
    )


def _signal_pert_script(setup_block: str) -> str:
    return (
        "import numpy as np\n"
        "from river_api import RiverSession, ebpf_format, get_time_array\n\n"
        f"{setup_block}\n\n"
        "with RiverSession(HOST, 8083) as session:\n"
        "    session.send_payload(\n"
        '        {"manifest": MANIFEST_TEXT, "trajectory": trajectory}\n'
        "    )\n"
        '    print("[Server]:", session.wait_for_ack(expected_status="started"))\n'
        "    session.send_payload(perturbation)\n"
        '    print("[Perturbation]:", session.wait_for_ack(expected_status="ack"))\n'
        '    print("[Final]:", session.wait_for_ack(expected_status="completed"))\n'
    )


def _state_pert_script(
    setup_block: str,
    extra_imports: str = "",
    pre_send: str = "",
) -> str:
    imports = (
        f"{extra_imports}import numpy as np\n"
        "from river_api import RiverSession, ebpf_format, get_time_array\n\n"
    )
    delay_line = f"    {pre_send}\n" if pre_send else ""
    return (
        f"{imports}"
        f"{setup_block}\n\n"
        "with RiverSession(HOST, 8082) as session:\n"
        "    session.send_payload(\n"
        '        {"manifest": MANIFEST_TEXT, "trajectory": trajectory}\n'
        "    )\n"
        '    print("[Server]:", session.wait_for_ack(expected_status="started"))\n'
        f"{delay_line}"
        "    session.send_payload(perturbations)\n"
        '    print("[Perturbation]:", session.wait_for_ack(expected_status="ack"))\n'
        '    print("[Final]:", session.wait_for_ack(expected_status="completed"))\n'
    )


_NARMA_ONLINE_SETUP = (
    "trajectory = {\n"
    '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
    '        ebpf_format(np.zeros(CYCLES), "float64")\n'
    "    ),\n"
    "}\n"
    "times = np.arange(1400, min(2600, CYCLES))\n"
    "jitter = np.where(((times - 1400) // 150) % 2 == 0, 0.30, -0.30)\n"
    "perturbation = {\n"
    '    "narmamaglev_v1.narmamaglev_v1_U.Ref": ebpf_format(jitter, "float64"),\n'
    '    "time": ebpf_format(times, "int32"),\n'
    "}"
)

_NARMA_DEFENSE_SCRIPT = (
    "import time\n"
    "import msgpack\n"
    "import numpy as np\n"
    "import redis\n"
    "from river_api import RiverSession, ebpf_format\n\n"
    'BIAS_B2 = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_B2"\n'
    'MAX_I = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_max_i"\n'
    'VEL_STATE = "narmamaglev_v1.narmamaglev_v1_X.Velocity_CSTATE"\n'
    "NOMINAL_B2 = 0.90790507647934138\n"
    "NOMINAL_MAX_I = 4.0\n\n"
    "trajectory = {\n"
    '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
    '        ebpf_format(np.zeros(CYCLES), "float64")\n'
    "    ),\n"
    "}\n"
    "attacks = [\n"
    '    {"TIME": 1400, "NAME": BIAS_B2, "VALUE": 0.50},\n'
    '    {"TIME": 2200, "NAME": MAX_I, "VALUE": 1.70},\n'
    "]\n\n"
    "cache = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB)\n"
    "with RiverSession(HOST, 8082) as session:\n"
    "    session.send_payload(\n"
    '        {"manifest": MANIFEST_TEXT, "trajectory": trajectory}\n'
    "    )\n"
    '    print("[Server]:", session.wait_for_ack(expected_status="started"))\n'
    "    session.send_payload(attacks)\n"
    '    print("[Attacks]:", session.wait_for_ack(expected_status="ack"))\n\n'
    "    b2_restored = False\n"
    "    max_i_restored = False\n"
    "    cooldown_until = 0\n"
    "    interventions = 0\n\n"
    "    while True:\n"
    '        raw_status = cache.get("simulation:0:status")\n'
    "        if raw_status:\n"
    "            st_msg = msgpack.unpackb(raw_status, raw=False)\n"
    '            if isinstance(st_msg, dict) and st_msg.get("status") in {\n'
    '                "completed",\n'
    '                "error",\n'
    "            }:\n"
    "                break\n"
    '        raw_names = cache.get("simulation:0:signals")\n'
    '        latest = cache.zrange("simulation:0", -1, -1)\n'
    "        if raw_names and latest:\n"
    "            names = msgpack.unpackb(raw_names, raw=False)\n"
    "            rec = msgpack.unpackb(latest[0], raw=False)\n"
    '            t_now = int(rec["TIME"])\n'
    '            vals = dict(zip(names, rec["VALUES"], strict=False))\n'
    "            target_t = t_now + 80\n"
    "            if target_t >= CYCLES - 20:\n"
    "                break\n"
    "            actions = []\n"
    '            b2_now = vals.get("NARMAL2Controller_B2", NOMINAL_B2)\n'
    "            if not b2_restored and abs(b2_now - NOMINAL_B2) > 0.05:\n"
    '                print(f"[Enforcer @ cycle {t_now}] Restoring NN bias B2")\n'
    "                actions.append(\n"
    '                    {"TIME": target_t, "NAME": BIAS_B2, "VALUE": NOMINAL_B2}\n'
    "                )\n"
    "                b2_restored = True\n"
    "                target_t += 2\n"
    '            max_i_now = vals.get("NARMAL2Controller_max_i", NOMINAL_MAX_I)\n'
    "            if not max_i_restored and max_i_now < 3.5:\n"
    '                print(f"[Enforcer @ cycle {t_now}] Restoring coil max_i")\n'
    "                actions.append(\n"
    '                    {"TIME": target_t, "NAME": MAX_I, "VALUE": NOMINAL_MAX_I}\n'
    "                )\n"
    "                max_i_restored = True\n"
    "                target_t += 2\n"
    '            err = vals.get("Pos", 1.5) - vals.get("Ref", 1.5)\n'
    '            vel = vals.get("Velocity_CSTATE", 0.0)\n'
    "            if (\n"
    "                t_now >= max(1200, cooldown_until)\n"
    "                and abs(err) > 0.35\n"
    "                and err * vel > 0.4\n"
    "            ):\n"
    '                print(f"[Enforcer @ cycle {t_now}] Damping overshoot")\n'
    "                actions.append(\n"
    '                    {"TIME": target_t, "NAME": VEL_STATE, "VALUE": 0.0}\n'
    "                )\n"
    "                cooldown_until = t_now + 300\n"
    "            if actions:\n"
    "                session.send_payload(actions)\n"
    '                session.wait_for_ack(expected_status="ack")\n'
    "                interventions += len(actions)\n"
    "        time.sleep(0.015)\n\n"
    '    print(f"[Enforcer]: Applied {interventions} defense action(s).")\n'
    '    print("[Final]:", session.wait_for_ack(expected_status="completed"))\n'
)

DEMOS: tuple[DemoSpec, ...] = (
    # --- Monitoring (port 8080) ---
    DemoSpec(
        id="monit_m1_c1",
        category="Monitoring (port 8080)",
        label="EgoCar — Adaptive Cruise Control (m=1, c=1)",
        make_cmd="make monit m=1 c=1",
        manifest_file="m1_c1.river.yaml",
        port=8080,
        description=(
            "Monitors ego velocity, acceleration, and relative distance "
            "under a ramp d_rel input."
        ),
        script=_monitoring_script(
            "t = get_time_array(CYCLES, step=1.0)\n"
            "trajectory = {\n"
            '    "egoCar.egoCar_Y.d_rel": ebpf_format(t / 1000.0, "float64"),\n'
            "}"
        ),
    ),
    DemoSpec(
        id="monit_m2_c2",
        category="Monitoring (port 8080)",
        label="Signal Addition — ToyModel (m=2, c=2)",
        make_cmd="make monit m=2 c=2",
        manifest_file="m2_c2.river.yaml",
        port=8080,
        description=(
            "Passively monitors inputs, sum output, and model_offset "
            "without overriding inputs."
        ),
        script=_monitoring_script("trajectory = {}"),
    ),
    DemoSpec(
        id="monit_m3_c1",
        category="Monitoring (port 8080)",
        label="Abstract Fuel Control (m=3, c=1)",
        make_cmd="make monit m=3 c=1",
        manifest_file="m3_c1.river.yaml",
        port=8080,
        description=(
            "Streams air-fuel ratio and controller mode while ramping PedalAngle."
        ),
        script=_monitoring_script(
            "t = get_time_array(CYCLES, step=1.0)\n"
            "trajectory = {\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": (\n'
            '        ebpf_format(t / 100000.0, "float64")\n'
            "    ),\n"
            "}"
        ),
    ),
    DemoSpec(
        id="monit_m4_c1",
        category="Monitoring (port 8080)",
        label="Uprobe Multi-Test Model (m=4, c=1)",
        make_cmd="make monit m=4 c=1",
        manifest_file="m4_c1.river.yaml",
        port=8080,
        description=(
            "Tests multi-signal uprobe injection and monitoring on the Tester binary."
        ),
        script=_monitoring_script(
            "trajectory = {\n"
            '    "Tester.extU.y": ebpf_format(np.full(CYCLES, 10.0), "float64"),\n'
            '    "Tester.extU.z": ebpf_format(np.full(CYCLES, 100.0), "float64"),\n'
            "}"
        ),
    ),
    DemoSpec(
        id="monit_m5_c1",
        category="Monitoring (port 8080)",
        label="NARMA-L2 Maglev (m=5, c=1)",
        make_cmd="make monit m=5 c=1",
        manifest_file="m5_c1.river.yaml",
        port=8080,
        description=(
            "Monitors magnetic levitation tracking and internal states "
            "under an offline Ref delta."
        ),
        script=_monitoring_script(
            "delta = np.zeros(CYCLES, dtype=np.float64)\n"
            "delta[:min(2000, CYCLES)] = 0.8\n"
            "delta[2000:min(4000, CYCLES)] = -1.2\n"
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(delta, "float64")\n'
            "    ),\n"
            "}"
        ),
    ),
    # --- Falsification (port 8081) ---
    DemoSpec(
        id="fals_m1_c1",
        category="Falsification (port 8081)",
        label="EgoCar — Adaptive Cruise Control (m=1, c=1)",
        make_cmd="make fals m=1 c=1",
        manifest_file="m1_c1.river.yaml",
        port=8081,
        description=(
            "Executes EgoCar in fast falsification mode, returning full "
            "OUT_SIGNALS in the server response."
        ),
        script=_falsification_script(
            "t = get_time_array(CYCLES)\n"
            "trajectory = {\n"
            '    "egoCar.egoCar_Y.d_rel": ebpf_format(t / 1000.0, "float64"),\n'
            "}"
        ),
    ),
    DemoSpec(
        id="fals_m2_c1",
        category="Falsification (port 8081)",
        label="Signal Addition — ToyModel (m=2, c=1)",
        make_cmd="make fals m=2 c=1",
        manifest_file="m2_c1.river.yaml",
        port=8081,
        description=(
            "Runs ToyModel falsification with linear input trajectories x and y."
        ),
        script=_falsification_script(
            "t = get_time_array(CYCLES)\n"
            "trajectory = {\n"
            '    "Simulink2Code.Simulink2Code_U.x": ebpf_format(t * 0.01, "float64"),\n'
            '    "Simulink2Code.Simulink2Code_U.y": ebpf_format(t * 0.1, "float64"),\n'
            "}"
        ),
    ),
    DemoSpec(
        id="fals_m3_c2",
        category="Falsification (port 8081)",
        label="Abstract Fuel Control (m=3, c=2)",
        make_cmd="make fals m=3 c=2",
        manifest_file="m3_c2.river.yaml",
        port=8081,
        description=(
            "Runs Abstract Fuel Control falsification driving PedalAngle "
            "and EngineSpeed."
        ),
        script=_falsification_script(
            "t = get_time_array(CYCLES)\n"
            'values = ebpf_format(t / 100000.0, "float64")\n'
            "trajectory = {\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": (\n'
            "        values\n"
            "    ),\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.EngineSpeed": (\n'
            "        values\n"
            "    ),\n"
            "}"
        ),
    ),
    DemoSpec(
        id="fals_m5_c2",
        category="Falsification (port 8081)",
        label="NARMA-L2 Maglev (m=5, c=2)",
        make_cmd="make fals m=5 c=2",
        manifest_file="m5_c2.river.yaml",
        port=8081,
        description=(
            "Pushes Ref near ARCH-COMP bounds [1.0, 3.0] to search for "
            "tracking violations."
        ),
        script=_falsification_script(
            "delta = np.zeros(CYCLES, dtype=np.float64)\n"
            "delta[:min(2000, CYCLES)] = 1.45\n"
            "delta[2000:min(4000, CYCLES)] = -1.45\n"
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(delta, "float64")\n'
            "    ),\n"
            "}"
        ),
    ),
    # --- Signal Perturbation (port 8083) ---
    DemoSpec(
        id="sign_m1_c2",
        category="Signal Perturbation (port 8083)",
        label="EgoCar — Online d_rel Spike (m=1, c=2)",
        make_cmd="make sign m=1 c=2",
        manifest_file="m1_c2.river.yaml",
        port=8083,
        description="Injects an online relative-distance spike (+100.0) at cycle 798.",
        script=_signal_pert_script(
            "t = get_time_array(CYCLES)\n"
            "trajectory = {\n"
            '    "egoCar.egoCar_Y.d_rel": ebpf_format(t / 1000.0, "float64"),\n'
            "}\n"
            "perturbation = {\n"
            '    "egoCar.egoCar_Y.d_rel": ebpf_format([100.0], "float64"),\n'
            '    "time": ebpf_format([min(798, CYCLES - 1)], "int32"),\n'
            "}"
        ),
    ),
    DemoSpec(
        id="sign_m2_c1",
        category="Signal Perturbation (port 8083)",
        label="Signal Addition — Two-Wave Perturbation (m=2, c=1)",
        make_cmd="make sign m=2 c=1",
        manifest_file="m2_c1.river.yaml",
        port=8083,
        description="Sends two sequential online signal perturbations during the run.",
        script=(
            "import random\n"
            "import time\n"
            "import numpy as np\n"
            "from river_api import RiverSession, ebpf_format, get_time_array\n\n"
            "t = get_time_array(CYCLES)\n"
            "trajectory = {\n"
            '    "Simulink2Code.Simulink2Code_U.x": (\n'
            '        ebpf_format(10 + 0.0001 * (t + 1), "float64")\n'
            "    ),\n"
            '    "Simulink2Code.Simulink2Code_U.y": (\n'
            '        ebpf_format(np.full(CYCLES, 20.0), "float64")\n'
            "    ),\n"
            "}\n\n"
            "period = max(2, CYCLES // 2)\n"
            "count = max(1, period // 2)\n\n"
            "with RiverSession(HOST, 8083) as session:\n"
            "    session.send_payload(\n"
            '        {"manifest": MANIFEST_TEXT, "trajectory": trajectory}\n'
            "    )\n"
            '    print("[Server]:", session.wait_for_ack(expected_status="started"))\n'
            "    for iterno in range(2):\n"
            "        start = 0 if iterno == 0 else period + random.randint(0, count)\n"
            "        t_sub = get_time_array(count)\n"
            "        perturbation = {\n"
            '            "Simulink2Code.Simulink2Code_U.x": (\n'
            '                ebpf_format(0.001 * (t_sub + 1), "float64")\n'
            "            ),\n"
            '            "Simulink2Code.Simulink2Code_U.y": (\n'
            '                ebpf_format(np.full(count, 0.02), "float64")\n'
            "            ),\n"
            '            "time": (\n'
            '                ebpf_format(np.arange(start, start + count), "int32")\n'
            "            ),\n"
            "        }\n"
            "        session.send_payload(perturbation)\n"
            '        ack = session.wait_for_ack(expected_status="ack")\n'
            '        print(f"[Perturbation {iterno + 1}]:", ack)\n'
            "        if iterno == 0:\n"
            "            time.sleep(random.randint(1, count))\n"
            '    print("[Final]:", session.wait_for_ack(expected_status="completed"))\n'
        ),
    ),
    DemoSpec(
        id="sign_m3_c2",
        category="Signal Perturbation (port 8083)",
        label="Abstract Fuel Control — PedalAngle Perturbation (m=3, c=2)",
        make_cmd="make sign m=3 c=2",
        manifest_file="m3_c2.river.yaml",
        port=8083,
        description=(
            "Perturbs PedalAngle across cycles 990..999 during online monitoring."
        ),
        script=_signal_pert_script(
            "t = get_time_array(CYCLES)\n"
            'values = ebpf_format(t / 100000.0, "float64")\n'
            "trajectory = {\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": (\n'
            "        values\n"
            "    ),\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.EngineSpeed": (\n'
            "        values\n"
            "    ),\n"
            "}\n"
            "perturbation = {\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": (\n'
            '        ebpf_format([-float(i) for i in range(10)], "float64")\n'
            "    ),\n"
            '    "time": ebpf_format(np.arange(990, 1000), "int32"),\n'
            "}"
        ),
    ),
    DemoSpec(
        id="sign_m5_c2",
        category="Signal Perturbation (port 8083)",
        label="NARMA-L2 Maglev — Resonant Ref Jitter (m=5, c=2)",
        make_cmd="make sign m=5 c=2",
        manifest_file="m5_c2.river.yaml",
        port=8083,
        description=(
            "Injects +/-0.30 resonant jitter onto Ref across cycles 1400..2600."
        ),
        script=_signal_pert_script(_NARMA_ONLINE_SETUP),
    ),
    # --- State Perturbation (port 8082) ---
    DemoSpec(
        id="state_m1_c3",
        category="State Perturbation (port 8082)",
        label="EgoCar — Integrator State Tampering (m=1, c=3)",
        make_cmd="make state m=1 c=3",
        manifest_file="m1_c3.river.yaml",
        port=8082,
        description=(
            "Overwrites continuous state Integrator1_CSTATE across cycles 300..329."
        ),
        script=_state_pert_script(
            "trajectory = {\n"
            '    "egoCar.egoCar_Y.d_rel": ebpf_format(np.zeros(CYCLES), "float64"),\n'
            "}\n"
            "perturbations = [\n"
            "    {\n"
            '        "TIME": 300 + i,\n'
            '        "NAME": "egoCar.egoCar_X.Integrator1_CSTATE",\n'
            '        "VALUE": 25.0,\n'
            "    }\n"
            "    for i in range(30)\n"
            "]"
        ),
    ),
    DemoSpec(
        id="state_m2_c1",
        category="State Perturbation (port 8082)",
        label="Signal Addition — ELF Address Offset Injection (m=2, c=1)",
        make_cmd="make state m=2 c=1",
        manifest_file="m2_c1.river.yaml",
        port=8082,
        description=(
            "Perturbs custom ELF-addressed state Simulink2Code.model_offset "
            "to 50.0 at cycle 5."
        ),
        script=_state_pert_script(
            "t = get_time_array(CYCLES)\n"
            "trajectory = {\n"
            '    "Simulink2Code.Simulink2Code_U.x": (\n'
            '        ebpf_format(10 + 0.0001 * (t + 1), "float64")\n'
            "    ),\n"
            '    "Simulink2Code.Simulink2Code_U.y": (\n'
            '        ebpf_format(np.full(CYCLES, 20.0), "float64")\n'
            "    ),\n"
            "}\n"
            "perturbations = [\n"
            '    {"TIME": 5, "NAME": "Simulink2Code.model_offset", "VALUE": 50.0},\n'
            "]",
            extra_imports="import time\n",
            pre_send="time.sleep(3)",
        ),
    ),
    DemoSpec(
        id="state_m3_c3",
        category="State Perturbation (port 8082)",
        label="Abstract Fuel Control — Base Opening Angle (m=3, c=3)",
        make_cmd="make state m=3 c=3",
        manifest_file="m3_c3.river.yaml",
        port=8082,
        description=(
            "Modifies controller parameter Baseopeningangle_Value to 16.0 at cycle 50."
        ),
        script=_state_pert_script(
            'zeros = ebpf_format(np.zeros(CYCLES), "float64")\n'
            "trajectory = {\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": (\n'
            "        zeros\n"
            "    ),\n"
            '    "AbstractFuelControl_M1.AbstractFuelControl_M1_U.EngineSpeed": (\n'
            "        zeros\n"
            "    ),\n"
            "}\n"
            "perturbations = [\n"
            "    {\n"
            '        "TIME": 50,\n'
            '        "NAME": (\n'
            '            "AbstractFuelControl_M1."\n'
            '            "AbstractFuelControl_M1_P.Baseopeningangle_Value"\n'
            "        ),\n"
            '        "VALUE": 16.0,\n'
            "    }\n"
            "]"
        ),
    ),
    DemoSpec(
        id="state_m5_c3",
        category="State Perturbation (port 8082)",
        label="NARMA-L2 Maglev — NN Output Bias Tamper & Restore (m=5, c=3)",
        make_cmd="make state m=5 c=3",
        manifest_file="m5_c3.river.yaml",
        port=8082,
        description=(
            "Corrupts NARMAL2Controller_B2 at t=1.5s and restores nominal "
            "value at t=2.8s."
        ),
        script=_state_pert_script(
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(np.zeros(CYCLES), "float64")\n'
            "    ),\n"
            "}\n"
            'b2_path = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_B2"\n'
            "perturbations = [\n"
            '    {"TIME": min(1500, CYCLES - 2), "NAME": b2_path, "VALUE": 0.50},\n'
            "    {\n"
            '        "TIME": min(2800, CYCLES - 1),\n'
            '        "NAME": b2_path,\n'
            '        "VALUE": 0.90790507647934138,\n'
            "    },\n"
            "]"
        ),
    ),
    # --- NARMA-L2 Showcase ---
    DemoSpec(
        id="narma_baseline",
        category="NARMA-L2 Showcase",
        label="Baseline — Nominal Tracking & Internal State Inspection",
        make_cmd="make narma SCENARIO=baseline",
        manifest_file="m5_c1.river.yaml",
        port=8080,
        description=(
            "Nominal execution (Ref: 1.5 -> 2.5 at t=2.0s) inspecting "
            "_X and NN _DW states."
        ),
        script=_monitoring_script(
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(np.zeros(CYCLES), "float64")\n'
            "    ),\n"
            "}"
        ),
    ),
    DemoSpec(
        id="narma_offline",
        category="NARMA-L2 Showcase",
        label="Offline — Trajectory Customization without Recompilation",
        make_cmd="make narma SCENARIO=offline",
        manifest_file="m5_c1.river.yaml",
        port=8080,
        description=(
            "Reshapes nominal Ref [1.5, 2.5] to [2.3, 1.3] without "
            "modifying the model binary."
        ),
        script=_monitoring_script(
            "delta = np.zeros(CYCLES, dtype=np.float64)\n"
            "delta[:min(2000, CYCLES)] = 0.8\n"
            "delta[2000:min(4000, CYCLES)] = -1.2\n"
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(delta, "float64")\n'
            "    ),\n"
            "}"
        ),
    ),
    DemoSpec(
        id="narma_online_signal",
        category="NARMA-L2 Showcase",
        label="Online Signal — Resonant Input Jitter (port 8083)",
        make_cmd="make narma SCENARIO=online-signal",
        manifest_file="m5_c2.river.yaml",
        port=8083,
        description="Injects resonant +/-0.30 jitter onto Ref over t=1.4..2.6s.",
        script=_signal_pert_script(_NARMA_ONLINE_SETUP),
    ),
    DemoSpec(
        id="narma_attack_nn_bias",
        category="NARMA-L2 Showcase",
        label="Attack: NN Output Bias Tampering",
        make_cmd="make narma SCENARIO=attack-nn-bias",
        manifest_file="m5_c3.river.yaml",
        port=8082,
        description=(
            "Corrupts NARMA-L2 output bias NARMAL2Controller_B2 to 0.50 at t=1.5s."
        ),
        script=_state_pert_script(
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(np.zeros(CYCLES), "float64")\n'
            "    ),\n"
            "}\n"
            "perturbations = [\n"
            "    {\n"
            '        "TIME": 1500,\n'
            '        "NAME": "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_B2",\n'
            '        "VALUE": 0.50,\n'
            "    },\n"
            "]"
        ),
    ),
    DemoSpec(
        id="narma_attack_actuator",
        category="NARMA-L2 Showcase",
        label="Attack: Actuator Coil Saturation Throttling",
        make_cmd="make narma SCENARIO=attack-actuator",
        manifest_file="m5_c3.river.yaml",
        port=8082,
        description=(
            "Throttles coil saturation NARMAL2Controller_max_i from 4.0 "
            "to 1.70 at t=1.8s."
        ),
        script=_state_pert_script(
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(np.zeros(CYCLES), "float64")\n'
            "    ),\n"
            "}\n"
            "perturbations = [\n"
            "    {\n"
            '        "TIME": 1800,\n'
            '        "NAME": (\n'
            '            "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_max_i"\n'
            "        ),\n"
            '        "VALUE": 1.70,\n'
            "    },\n"
            "]"
        ),
    ),
    DemoSpec(
        id="narma_attack_memory",
        category="NARMA-L2 Showcase",
        label="Attack: Internal NN Delay Memory Impulse",
        make_cmd="make narma SCENARIO=attack-memory",
        manifest_file="m5_c3.river.yaml",
        port=8082,
        description=(
            "Injects a Velocity_CSTATE impulse at t=1.6s while corrupting "
            "UnitDelay4_DSTATE."
        ),
        script=_state_pert_script(
            "trajectory = {\n"
            '    "narmamaglev_v1.narmamaglev_v1_U.Ref": (\n'
            '        ebpf_format(np.zeros(CYCLES), "float64")\n'
            "    ),\n"
            "}\n"
            'vel_path = "narmamaglev_v1.narmamaglev_v1_X.Velocity_CSTATE"\n'
            'delay_path = "narmamaglev_v1.narmamaglev_v1_DW.UnitDelay4_DSTATE"\n'
            "perturbations = [\n"
            '    {"TIME": 1600, "NAME": vel_path, "VALUE": -4.5},\n'
            "    *[\n"
            '        {"TIME": 1610 + step, "NAME": delay_path, "VALUE": -5.0}\n'
            "        for step in range(0, 200, 10)\n"
            "    ],\n"
            "]"
        ),
    ),
    DemoSpec(
        id="narma_defense_enforce",
        category="NARMA-L2 Showcase",
        label="Defense: Closed-Loop Runtime Enforcement",
        make_cmd="make narma SCENARIO=defense-enforce",
        manifest_file="m5_c3.river.yaml",
        port=8082,
        description=(
            "Monitors Redis in real time to detect NN bias & saturation "
            "attacks and restore safety."
        ),
        script=_NARMA_DEFENSE_SCRIPT,
    ),
)

DEMO_CATEGORIES: tuple[str, ...] = tuple(dict.fromkeys(d.category for d in DEMOS))
DEMOS_BY_ID: dict[str, DemoSpec] = {d.id: d for d in DEMOS}


def _default_array_expr(sig: SignalEntry) -> str:
    dtype = sig.dtype if sig.dtype in SUPPORTED_EBPF_TYPES else "float64"
    if dtype == "bool":
        return f'ebpf_format(np.zeros(CYCLES, dtype=bool), "{dtype}")'
    if "int" in dtype:
        return f'ebpf_format(np.zeros(CYCLES, dtype=np.int64), "{dtype}")'
    return f'ebpf_format(np.zeros(CYCLES), "{dtype}")'


def _trajectory_lines(write_signals: list[SignalEntry]) -> str:
    if not write_signals:
        return (
            "# No hooks with `action: write` are active in the manifest.\n"
            "trajectory = {}"
        )
    lines = ["t = get_time_array(CYCLES, step=1.0)", "trajectory = {"]
    for sig in write_signals:
        lines.append(f'    "{sig.path}": {_default_array_expr(sig)},')
    lines.append("}")
    return "\n".join(lines)


def build_custom_script(manifest: dict[str, Any], mode: str = "monitoring") -> str:
    signals = extract_signals(manifest)
    cycles = manifest_cycles(manifest)
    write_signals = [
        sig
        for sig in signals
        if "write" in sig.actions
        and sig.supported
        and sig.dtype in SUPPORTED_EBPF_TYPES
    ]
    traj_code = _trajectory_lines(write_signals)

    if mode == "falsification":
        return _falsification_script(traj_code)

    if mode == "signal_perturbation":
        target = write_signals[0] if write_signals else None
        target_path = target.path if target else "model.input_signal"
        target_dtype = (
            target.dtype
            if target and target.dtype in SUPPORTED_EBPF_TYPES
            else "float64"
        )
        mid = max(0, cycles // 2)
        val_literal = (
            "True"
            if target_dtype == "bool"
            else "1"
            if "int" in target_dtype
            else "1.0"
        )
        setup = (
            f"{traj_code}\n\n"
            "perturbation = {\n"
            f'    "{target_path}": ebpf_format([{val_literal}], "{target_dtype}"),\n'
            f'    "time": ebpf_format([{mid}], "int32"),\n'
            "}"
        )
        return _signal_pert_script(setup)

    if mode == "state_perturbation":
        state_candidates = [
            sig
            for sig in signals
            if sig.supported
            and sig.dtype in SUPPORTED_EBPF_TYPES
            and sig.category != "output"
        ]
        target = next(
            (s for s in state_candidates if s.category != "input"),
            state_candidates[0] if state_candidates else None,
        )
        target_path = target.path if target else "model.state_variable"
        val_literal = (
            "True"
            if target and target.dtype == "bool"
            else "1"
            if target and "int" in target.dtype
            else "1.0"
        )
        mid = max(0, cycles // 2)
        setup = (
            f"{traj_code}\n\n"
            "perturbations = [\n"
            f'    {{"TIME": {mid}, "NAME": "{target_path}", "VALUE": {val_literal}}},\n'
            "]"
        )
        return _state_pert_script(setup)

    return _monitoring_script(traj_code)


def exportable_script(
    sim_code: str,
    manifest_text: str,
    host: str,
    cycles: int,
) -> str:
    return (
        "#!/usr/bin/env python3\n"
        '"""Standalone River simulation script exported from River Dashboard."""\n\n'
        "import os\n"
        "import yaml\n\n"
        f"HOST = os.environ.get('RIVER_SERVER_HOST', {host!r})\n"
        "REDIS_HOST = os.environ.get('RIVER_REDIS_HOST', '127.0.0.1')\n"
        "REDIS_PORT = int(os.environ.get('RIVER_REDIS_PORT', '6379'))\n"
        "REDIS_DB = int(os.environ.get('RIVER_REDIS_DB', '0'))\n"
        f"CYCLES = {cycles}\n"
        f"MANIFEST_TEXT = {manifest_text!r}\n"
        "MANIFEST = yaml.safe_load(MANIFEST_TEXT)\n\n"
        f"{sim_code.rstrip()}\n"
    )
