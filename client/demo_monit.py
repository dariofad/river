#!/usr/bin/env python3

import argparse
import sys

import numpy as np
from active_manifest import read_manifest_text
from river_api import RiverSession, ebpf_format, get_time_array


def generate_trajectory(model: str, config: str) -> dict:
    if model == "1" and config == "1":
        t = get_time_array(800, step=1.0)
        return {"egoCar.egoCar_Y.d_rel": ebpf_format(t / 1000.0, "float64")}

    elif model == "2" and config == "2":
        return {}

    elif model == "3" and config == "1":
        t = get_time_array(1001, step=1.0)
        return {
            "AbstractFuelControl_M1.AbstractFuelControl_M1_U.PedalAngle": ebpf_format(
                t / 100000.0, "float64"
            )
        }

    elif model == "4" and config == "1":
        return {
            "Tester.extU.y": ebpf_format(np.full(10, 10.0), "float64"),
            "Tester.extU.z": ebpf_format(np.full(10, 100.0), "float64"),
        }

    elif model == "5" and config == "1":
        # Baseline Ref in main.cpp is [1.5, 2.5] every 2000 steps.
        # Add an offline customization reshaping the trajectory to [2.3, 1.3].
        delta = np.zeros(4001, dtype=np.float64)
        delta[:2000] = 0.8
        delta[2000:4000] = -1.2
        return {"narmamaglev_v1.narmamaglev_v1_U.Ref": ebpf_format(delta, "float64")}

    print(f"Warning: No predefined trajectory for m{model}_c{config}. Sending empty.")
    return {}


def main():
    parser = argparse.ArgumentParser(description="Run a monitoring experiment.")
    parser.add_argument("host", help="Server hostname or IP address")
    parser.add_argument("model", help="Model id")
    parser.add_argument("config", help="Config id")
    args = parser.parse_args()

    print(f"host:\t{args.host}\nmodel:\t{args.model}\nconfig:\t{args.config}")

    trajectory = generate_trajectory(args.model, args.config)
    manifest_text = read_manifest_text(args.model, args.config)

    try:
        with RiverSession(args.host, 8080) as session:
            print(f"[*] Connecting to {args.host}:8080...", file=sys.stderr)
            session.send_payload({"manifest": manifest_text, "trajectory": trajectory})

            start_msg = session.wait_for_ack(expected_status="started")
            print(f"[Server]: {start_msg}")

            final_msg = session.wait_for_ack(expected_status="completed")
            print(f"[Final]: {final_msg}")

    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
