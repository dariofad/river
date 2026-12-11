#!/usr/bin/env python3
"""NARMA-L2 Maglev showcase demonstrating RIVER extended-version features.

All scenarios run over a 4.0 s (4001-cycle) horizon:
  baseline        Nominal execution (Ref: 1.5 -> 2.5 at t=2.0 s) with deep
                  inspection of internal continuous (_X) and NN delay (_DW) states.
  offline         Offline trajectory customization (Ref: 2.3 -> 1.3 at t=2.0 s)
                  applied without modifying or recompiling the model binary.
  online-signal   Online input signal perturbation (port 8083): injects resonant
                  +/-0.30 jitter onto Ref over t=1.4..2.6 s.
  attack-nn-bias  Adversarial attack via live state perturbation:
                  corrupts the NARMA-L2 output bias NARMAL2Controller_B2 at 1.5 s.
  attack-actuator Adversarial attack via live state perturbation:
                  throttles coil saturation NARMAL2Controller_max_i at 1.8 s.
  attack-memory   Adversarial attack via live state perturbation:
                  alter internal NN control delay state UnitDelay4_DSTATE at 1.5 s.
  defense-enforce Closed-loop runtime enforcement:
                  detects both the NN bias and actuator saturation attacks in real
                  time and injects live state/parameter restorations + velocity
                  damping to preserve tracking within the STL safety region.
"""

import argparse
import os
import sys
import time
from pathlib import Path
from typing import cast

import msgpack
import numpy as np
import redis
from active_manifest import manifest_cycles, read_manifest_text
from plots.plotnarma import (
    SCENARIOS,
    evaluate_nnreq_stl,
    render_from_csv_dir,
    sanitize_final_ref_jump,
    save_plot,
    save_trace_csv,
)
from river_api import RiverSession, ebpf_format

REF_PATH = "narmamaglev_v1.narmamaglev_v1_U.Ref"
BIAS_B2_PATH = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_B2"
MAX_I_PATH = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_max_i"
DELAY_STATE_PATH = "narmamaglev_v1.narmamaglev_v1_DW.UnitDelay4_DSTATE"
VEL_STATE_PATH = "narmamaglev_v1.narmamaglev_v1_X.Velocity_CSTATE"

NOMINAL_B2 = 0.90790507647934138
NOMINAL_MAX_I = 4.0


def make_redis_client(host: str) -> redis.Redis:
    port = int(os.environ.get("RIVER_REDIS_PORT", os.environ.get("REDIS_PORT", "6379")))
    return redis.Redis(host=host, port=port, db=0)


def read_redis_signal_names(client: redis.Redis) -> list[str]:
    """Reads the msgpack-encoded signal list from simulation:0:signals."""
    raw = cast(bytes | None, client.get("simulation:0:signals"))
    if raw is None:
        return []
    unpacked = msgpack.unpackb(raw, raw=False)
    if isinstance(unpacked, list):
        return [str(name) for name in unpacked]
    return []


def read_redis_status(client: redis.Redis) -> str:
    """Reads the msgpack-encoded status string from simulation:0:status."""
    raw = cast(bytes | None, client.get("simulation:0:status"))
    if raw is None:
        return ""
    unpacked = msgpack.unpackb(raw, raw=False)
    if isinstance(unpacked, dict):
        return str(unpacked.get("status", ""))
    return ""


def read_redis_trace(
    client: redis.Redis,
) -> tuple[list[str], np.ndarray, dict[str, np.ndarray]]:
    names = read_redis_signal_names(client)
    raw_records = cast(list[bytes], client.zrange("simulation:0", 0, -1))
    if not raw_records or not names:
        return names, np.array([], dtype=np.int64), {}

    times: list[int] = []
    rows: list[list[float]] = []
    for raw in raw_records:
        rec = msgpack.unpackb(raw, raw=False)
        if not isinstance(rec, dict):
            continue
        times.append(int(rec["TIME"]))
        rows.append([float(v) for v in rec["VALUES"]])

    t_arr = np.asarray(times, dtype=np.int64)
    mat = np.asarray(rows, dtype=np.float64)
    signals = {name: mat[:, idx] for idx, name in enumerate(names)}
    return names, t_arr, signals


def build_ref_delta(cycles: int, scenario: str = "baseline") -> np.ndarray:
    """Builds the Ref delta trajectory without the final wraparound jump.

    The compiled narmamaglev binary steps nominal Ref through [1.5, 2.5, 1.5, 2.5]
    every 2000 cycles, wrapping from 2.5 back to 1.5 at cycle 4000 (t = 4.000 s).
    Compensating cycles >= 4000 keeps the second plateau flat through t = 4.0 s.
    """
    delta = np.zeros(cycles, dtype=np.float64)
    if scenario == "offline":
        # Reshape nominal [1.5, 2.5] to [2.3, 1.3] without recompiling the model.
        delta[: min(2000, cycles)] = 0.8
        if cycles > 2000:
            delta[2000 : min(4000, cycles)] = -1.2
        if cycles > 4000:
            delta[4000:] = -0.2
    elif cycles > 4000:
        delta[4000:] = 1.0
    return delta


def run_monitoring_scenario(host: str, scenario: str) -> None:
    cycles = manifest_cycles("5", "1")
    manifest_text = read_manifest_text("5", "1")
    delta = build_ref_delta(cycles, scenario)

    trajectory = {REF_PATH: ebpf_format(delta, "float64")}
    with RiverSession(host, 8080) as session:
        session.send_payload({"manifest": manifest_text, "trajectory": trajectory})
        print(f"[Server]: {session.wait_for_ack(expected_status='started')}")
        print(f"[Final]:  {session.wait_for_ack(expected_status='completed')}")


def run_online_signal_scenario(host: str) -> None:
    cycles = manifest_cycles("5", "2")
    manifest_text = read_manifest_text("5", "2")
    trajectory = {REF_PATH: ebpf_format(build_ref_delta(cycles), "float64")}

    times = np.arange(1400, 2600)
    jitter = np.where(((times - 1400) // 150) % 2 == 0, 0.30, -0.30)
    perturbation = {
        REF_PATH: ebpf_format(jitter, "float64"),
        "time": ebpf_format(times, "int32"),
    }

    with RiverSession(host, 8083) as session:
        session.send_payload({"manifest": manifest_text, "trajectory": trajectory})
        print(f"[Server]: {session.wait_for_ack(expected_status='started')}")
        print("[*] Injecting live resonant jitteringon Ref (t = 1.4..2.6 s)...")
        session.send_payload(perturbation)
        print(f"[Server]: {session.wait_for_ack(expected_status='ack')}")
        print(f"[Final]:  {session.wait_for_ack(expected_status='completed')}")


def run_attack_scenario(host: str, scenario: str) -> None:
    cycles = manifest_cycles("5", "3")
    manifest_text = read_manifest_text("5", "3")
    trajectory = {REF_PATH: ebpf_format(build_ref_delta(cycles), "float64")}

    if scenario == "attack-nn-bias":
        perturbations = [
            {"TIME": 1500, "NAME": BIAS_B2_PATH, "VALUE": 0.50},
        ]
    elif scenario == "attack-actuator":
        perturbations = [
            {"TIME": 1800, "NAME": MAX_I_PATH, "VALUE": 1.70},
        ]
    else:  # attack-memory
        # Inject a physical impulse into Velocity_CSTATE at t = 1.6 s
        # while altering UnitDelay4_DSTATE out of range across t = 1.60..1.80 s.
        perturbations = [
            {"TIME": 1600, "NAME": VEL_STATE_PATH, "VALUE": -4.5},
            *[
                {"TIME": 1610 + step, "NAME": DELAY_STATE_PATH, "VALUE": -5.0}
                for step in range(0, 200, 10)
            ],
        ]

    with RiverSession(host, 8082) as session:
        session.send_payload({"manifest": manifest_text, "trajectory": trajectory})
        print(f"[Server]: {session.wait_for_ack(expected_status='started')}")
        print(f"[*] Injecting {len(perturbations)} live state perturbation(s)...")
        session.send_payload(perturbations)
        print(f"[Server]: {session.wait_for_ack(expected_status='ack')}")
        print(f"[Final]:  {session.wait_for_ack(expected_status='completed')}")


def run_defense_enforcement_scenario(host: str, redis_client: redis.Redis) -> None:
    """Runs active attacks while a live Redis monitor enforces safety at runtime."""
    cycles = manifest_cycles("5", "3")
    manifest_text = read_manifest_text("5", "3")
    trajectory = {REF_PATH: ebpf_format(build_ref_delta(cycles), "float64")}

    # Schedule two attacks during the 4.0 s run:
    #   1) t = 1.4 s: NN output bias tampering (B2: 0.9079 -> 0.50)
    #   2) t = 2.2 s: Actuator saturation throttling (max_i: 4.0 -> 1.7)
    attacks = [
        {"TIME": 1400, "NAME": BIAS_B2_PATH, "VALUE": 0.50},
        {"TIME": 2200, "NAME": MAX_I_PATH, "VALUE": 1.70},
    ]

    with RiverSession(host, 8082) as session:
        session.send_payload({"manifest": manifest_text, "trajectory": trajectory})
        print(f"[Server]: {session.wait_for_ack(expected_status='started')}")

        session.send_payload(attacks)
        print(f"[Attack scheduled]: {session.wait_for_ack(expected_status='ack')}")

        b2_restored = False
        max_i_restored = False
        damping_cooldown_until = 0
        lead_cycles = 80  # >50 ms Redis flush interval so eBPF drains on time
        interventions = 0

        print("[*] Live closed-loop runtime monitor & enforcer active...")
        while True:
            if read_redis_status(redis_client) in {"completed", "error"}:
                break

            names = read_redis_signal_names(redis_client)
            latest = cast(list[bytes], redis_client.zrange("simulation:0", -1, -1))
            if names and latest:
                rec = msgpack.unpackb(latest[0], raw=False)
                if isinstance(rec, dict):
                    t_now = int(rec["TIME"])
                    vals = {
                        name: float(rec["VALUES"][i])
                        for i, name in enumerate(names)
                        if i < len(rec["VALUES"])
                    }
                    target_t = t_now + lead_cycles
                    if target_t >= cycles - 20:
                        break

                    actions: list[dict[str, object]] = []
                    b2_val = vals.get("NARMAL2Controller_B2", NOMINAL_B2)
                    max_i_val = vals.get("NARMAL2Controller_max_i", NOMINAL_MAX_I)
                    ref_val = vals.get("Ref", 1.5)
                    pos_val = vals.get("Pos", 1.5)
                    vel_val = vals.get("Velocity_CSTATE", 0.0)

                    # Defense 1: detect & fix compromised NN output bias
                    if not b2_restored and abs(b2_val - NOMINAL_B2) > 0.05:
                        print(
                            f"[Enforcer @ t={t_now * 0.001:.3f}s] Detected NN bias "
                            f"tampering (B2={b2_val:.3f}) -> restoring {NOMINAL_B2:.4f}"
                        )
                        actions.append(
                            {
                                "TIME": target_t,
                                "NAME": BIAS_B2_PATH,
                                "VALUE": NOMINAL_B2,
                            }
                        )
                        b2_restored = True
                        target_t += 2

                    # Defense 2: detect & fix actuator saturation throttling
                    if not max_i_restored and max_i_val < 3.5:
                        print(
                            f"[Enforcer @ t={t_now * 0.001:.3f}s] Detected coil limit "
                            f"attack (max_i={max_i_val:.2f}) -> "
                            f"restoring {NOMINAL_MAX_I:.1f}"
                        )
                        actions.append(
                            {
                                "TIME": target_t,
                                "NAME": MAX_I_PATH,
                                "VALUE": NOMINAL_MAX_I,
                            }
                        )
                        max_i_restored = True
                        target_t += 2

                    # Defense 3: active velocity damping on large outward overshoot
                    err = pos_val - ref_val
                    if (
                        t_now >= 1200
                        and t_now >= damping_cooldown_until
                        and abs(err) > 0.35
                        and err * vel_val > 0.4
                    ):
                        print(
                            f"[Enforcer @ t={t_now * 0.001:.3f}s] Outward overshoot "
                            f"(err={err:+.3f}, vel={vel_val:+.2f}) -> damping velocity"
                        )
                        actions.append(
                            {
                                "TIME": target_t,
                                "NAME": VEL_STATE_PATH,
                                "VALUE": 0.0,
                            }
                        )
                        damping_cooldown_until = t_now + 300

                    if actions:
                        session.send_payload(actions)
                        session.wait_for_ack(expected_status="ack")
                        interventions += len(actions)

            time.sleep(0.015)

        print(f"[Enforcer] Applied {interventions} live state defense action(s).")
        print(f"[Final]:  {session.wait_for_ack(expected_status='completed')}")


def execute_scenario(
    host: str,
    scenario: str,
    redis_client: redis.Redis,
    plot: bool,
    save_csv: bool,
    plots_dir: Path,
) -> None:
    print(f"[*] Running NARMA-L2 showcase scenario: {scenario}")
    if scenario in {"baseline", "offline"}:
        run_monitoring_scenario(host, scenario)
    elif scenario == "online-signal":
        run_online_signal_scenario(host)
    elif scenario in {"attack-nn-bias", "attack-actuator", "attack-memory"}:
        run_attack_scenario(host, scenario)
    elif scenario == "defense-enforce":
        run_defense_enforcement_scenario(host, redis_client)

    names, times, signals = read_redis_trace(redis_client)
    if len(times) > 0 and "Ref" in signals and "Pos" in signals:
        ref_eval = sanitize_final_ref_jump(signals["Ref"])
        summary = evaluate_nnreq_stl(times, ref_eval, signals["Pos"])
        print(
            f"[STL NNreq] satisfied={summary['satisfied']} | "
            f"violations={summary['violations']} | "
            f"first_violation_s={summary['first_violation_s']:.3f} | "
            f"max_settled_err={summary['max_err_settled']:.4f} | "
            f"pos_range=[{summary['min_pos']:.3f}, {summary['max_pos']:.3f}]"
        )
        if save_csv:
            csv_path = plots_dir / f"narma_{scenario}.csv"
            save_trace_csv(times, names, signals, csv_path)
        if plot:
            plot_path = plots_dir / f"narma_{scenario}.png"
            save_plot(scenario, times, signals, plot_path)
    else:
        print(f"[!] Could not read trace from Redis (signals={names}, n={len(times)})")


def main() -> None:
    valid_scenarios = (*SCENARIOS, "all")
    parser = argparse.ArgumentParser(
        description="Run NARMA-L2 Maglev showcase scenarios or plot saved CSV traces."
    )
    parser.add_argument(
        "host",
        nargs="?",
        help="RIVER server hostname/IP (not required with --from-csv)",
    )
    parser.add_argument(
        "scenario",
        nargs="?",
        help=f"Scenario to run or plot: {{{','.join(valid_scenarios)}}}",
    )
    parser.add_argument(
        "--plot",
        action="store_true",
        help="Save PNG plot(s) to client/plots/narma_<scenario>.png",
    )
    parser.add_argument(
        "--save-csv",
        action="store_true",
        help="Export collected trace(s) to client/plots/narma_<scenario>.csv",
    )
    parser.add_argument(
        "--from-csv",
        action="store_true",
        help=(
            "Generate plot(s) directly from client/plots/narma_<scenario>.csv "
            "without running RIVER or connecting to Redis"
        ),
    )
    args = parser.parse_args()
    plots_dir = Path(__file__).resolve().parent / "plots"

    if args.from_csv:
        target = args.scenario or args.host or "all"
        if target not in valid_scenarios:
            opts = ", ".join(valid_scenarios)
            parser.error(f"invalid scenario {target!r} (choose from {opts})")
        selected = SCENARIOS if target == "all" else (target,)
        if render_from_csv_dir(selected, plots_dir, plots_dir) == 0:
            sys.exit(1)
        return

    if not args.host or not args.scenario:
        parser.error("host and scenario are required unless --from-csv is specified")
    if args.scenario not in valid_scenarios:
        parser.error(
            f"invalid scenario {args.scenario!r} "
            f"(choose from {', '.join(valid_scenarios)})"
        )

    redis_client = make_redis_client(args.host)
    selected = SCENARIOS if args.scenario == "all" else (args.scenario,)

    try:
        for scenario in selected:
            execute_scenario(
                args.host,
                scenario,
                redis_client,
                args.plot,
                args.save_csv,
                plots_dir,
            )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
