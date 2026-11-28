#!/usr/bin/env python3

import argparse
import random
import sys
import time

import numpy as np
from active_manifest import manifest_cycles, read_manifest_text
from river_api import RiverSession, ebpf_format, get_time_array


def generate_trajectory(model: str, config: str, cycles: int) -> dict:
    """
    You can use native numpy/pandas directly and format trajectory for eBPF.
    """
    t = get_time_array(cycles)

    if model == "1" and config == "2":
        return {"egoCar.egoCar_Y.d_rel": ebpf_format(t / 1000.0, "float64")}

    elif model == "2" and config == "1":
        return {
            "Simulink2Code.Simulink2Code_U.x": ebpf_format(
                10 + 0.0001 * (t + 1), "float64"
            ),
            "Simulink2Code.Simulink2Code_U.y": ebpf_format(
                np.full(cycles, 20), "float64"
            ),
        }

    elif model == "3" and config == "2":
        return {
            "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": ebpf_format(
                t / 100000.0, "float64"
            ),
            "AbstractFuelControl_M1.AbstractFuelControl_M1_U.EngineSpeed": ebpf_format(
                t / 100000.0, "float64"
            ),
        }

    elif model == "3" and config == "4":
        return {
            "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": ebpf_format(
                np.zeros(cycles), "float64"
            )
        }

    elif model == "5" and config == "2":
        return {
            "narmamaglev_v1.narmamaglev_v1_U.Ref": ebpf_format(
                np.zeros(cycles), "float64"
            )
        }

    else:
        print(
            f"Warning: No predefined trajectory for m{model}_c{config}. Sending empty."
        )
        return {}


def generate_perturbation(
    model: str, config: str, period: int, iterno: int
) -> dict | None:
    """Generates a live perturbation dictionary."""
    if model == "1" and config == "2":
        return {
            "egoCar.egoCar_Y.d_rel": ebpf_format([100.0], "float64"),
            "time": ebpf_format([798], "int32"),
        }

    elif model == "2" and config == "1":
        t_sub = get_time_array(period // 2)
        period_start = 0 if iterno == 0 else period + random.randint(0, period // 2)
        return {
            "Simulink2Code.Simulink2Code_U.x": ebpf_format(
                0.001 * (t_sub + 1), "float64"
            ),
            "Simulink2Code.Simulink2Code_U.y": ebpf_format(
                np.full(period // 2, 0.02), "float64"
            ),
            "time": ebpf_format(
                np.arange(period_start, period_start + period // 2), "int32"
            ),
        }

    elif model == "3" and config == "2":
        return {
            "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": ebpf_format(
                [-float(i) for i in range(10)], "float64"
            ),
            "time": ebpf_format(np.arange(990, 1000), "int32"),
        }

    elif model == "3" and config == "4":
        return {
            "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": ebpf_format(
                [float(i) / 30 for i in range(450)], "float64"
            ),
            "time": ebpf_format(np.arange(50, 500), "int32"),
        }

    elif model == "5" and config == "2":
        # Inject resonant +/-0.30 jitter onto Ref during t = 1.4..2.6 s.
        times = np.arange(1400, 2600)
        chatter = np.where(((times - 1400) // 150) % 2 == 0, 0.30, -0.30)
        return {
            "narmamaglev_v1.narmamaglev_v1_U.Ref": ebpf_format(chatter, "float64"),
            "time": ebpf_format(times, "int32"),
        }

    return None


def main():
    parser = argparse.ArgumentParser(
        description="Run a signal perturbation experiment (refactored)."
    )
    parser.add_argument("host", help="Server hostname or IP address")
    parser.add_argument("model", help="Model id")
    parser.add_argument("config", help="Config id")
    args = parser.parse_args()

    cycles = manifest_cycles(args.model, args.config)

    # 1. Create Trajectory Locally (No network connection yet)
    print(
        f"[*] Generating trajectory for Model {args.model}, Config {args.config} "
        + f" (Cycles: {cycles})"
    )
    initial_trajectory = generate_trajectory(args.model, args.config, cycles)
    manifest_text = read_manifest_text(args.model, args.config)

    injections = 2 if int(args.model) == 2 else 1

    # 2. Setup Simulation (Network Phase)
    print(f"[*] Connecting to {args.host}:8083...")
    try:
        with RiverSession(args.host, 8083) as session:
            print("[+] Connected successfully!")

            # Send initial trajectory and WAIT for the start ACK
            session.send_payload(
                {"manifest": manifest_text, "trajectory": initial_trajectory}
            )
            ack = session.wait_for_ack(expected_status="started")
            print(f"[Server]: {ack}")

            # 3. Live Perturbations Loop
            for iterno in range(injections):
                period = cycles // 2
                perturbation = generate_perturbation(
                    args.model, args.config, period, iterno
                )

                if perturbation is None:
                    break

                print(f"[*] Sending perturbation {iterno + 1}/{injections}...")
                session.send_payload(perturbation)

                # WAIT for perturbation ACK
                p_ack = session.wait_for_ack(expected_status="ack")
                print(f"[Server]: {p_ack}")

                if iterno + 1 != injections:
                    time.sleep(random.randint(1, period // 2))

            # WAIT for final response
            final_resp = session.wait_for_ack(expected_status="completed")
            print(f"[Final]: {final_resp}")

    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
