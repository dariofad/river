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
from river_api import RiverSession, ebpf_format

REF_PATH = "narmamaglev_v1.narmamaglev_v1_U.Ref"
BIAS_B2_PATH = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_B2"
MAX_I_PATH = "narmamaglev_v1.narmamaglev_v1_P.NARMAL2Controller_max_i"
DELAY_STATE_PATH = "narmamaglev_v1.narmamaglev_v1_DW.UnitDelay4_DSTATE"
VEL_STATE_PATH = "narmamaglev_v1.narmamaglev_v1_X.Velocity_CSTATE"

NOMINAL_B2 = 0.90790507647934138
NOMINAL_MAX_I = 4.0

SCENARIOS = (
    "baseline",
    "offline",
    "online-signal",
    "attack-nn-bias",
    "attack-actuator",
    "attack-memory",
    "defense-enforce",
)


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


def evaluate_nnreq_stl(
    times: np.ndarray,
    ref: np.ndarray,
    pos: np.ndarray,
    alpha: float = 0.005,
    beta: float = 0.03,
    ts: float = 0.001,
    reach_s: float = 1.6,
    hold_s: float = 0.3,
) -> dict[str, float | int | bool]:
    """Evaluates compliance over the collected discrete trace.

    Checks: alw_[1.0, T - reach_s - hold_s] (
        (not close_ref) => ev_[0, reach_s] alw_[0, hold_s] close_ref
    ) where close_ref(t) := |Pos(t) - Ref(t)| < alpha + beta * |Ref(t)|.
    """
    n = len(times)
    if n == 0:
        return {"satisfied": False, "violations": 0, "max_err_settled": float("nan")}

    tol = alpha + beta * np.abs(ref)
    err = np.abs(pos - ref)
    close = err < tol

    hold_steps = int(round(hold_s / ts))
    reach_steps = int(round(reach_s / ts))
    start_idx = int(round(1.0 / ts))
    end_idx = max(start_idx, n - reach_steps - hold_steps)

    prefix_bad = np.concatenate(([0], np.cumsum((~close).astype(np.int64))))
    hold_ok = np.zeros(n, dtype=bool)
    if n > hold_steps:
        bad_in_hold = prefix_bad[hold_steps + 1 :] - prefix_bad[: n - hold_steps]
        hold_ok[: n - hold_steps] = bad_in_hold == 0

    violations = 0
    first_violation_s = -1.0
    for idx in range(start_idx, end_idx):
        if close[idx]:
            continue
        window = hold_ok[idx : min(n, idx + reach_steps + 1)]
        if not np.any(window):
            violations += 1
            if first_violation_s < 0:
                first_violation_s = float(times[idx]) * ts

    settled_mask = ((times % 2000) >= 1600) & ((times % 2000) < 1980)
    max_settled_err = float(np.max(err[settled_mask])) if np.any(settled_mask) else 0.0
    return {
        "satisfied": violations == 0,
        "violations": violations,
        "first_violation_s": first_violation_s,
        "max_err_settled": max_settled_err,
        "max_pos": float(np.max(pos)),
        "min_pos": float(np.min(pos)),
    }


def save_plot(
    scenario: str,
    times: np.ndarray,
    signals: dict[str, np.ndarray],
    output_path: Path,
) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    t_s = times.astype(np.float64) * 0.001
    ref = signals["Ref"]
    pos = signals["Pos"]
    tol = 0.005 + 0.03 * np.abs(ref)

    has_params = (
        "NARMAL2Controller_B2" in signals or "NARMAL2Controller_max_i" in signals
    )
    nrows = 3 if has_params else 2
    fig, axes = plt.subplots(nrows, 1, figsize=(10, 3.0 * nrows), sharex=True)

    ax0 = axes[0]
    ax0.plot(t_s, ref, "--", label="Ref (input)", color="#222222", linewidth=1.4)
    ax0.fill_between(
        t_s,
        ref - tol,
        ref + tol,
        color="#2ca02c",
        alpha=0.15,
        label="STL tolerance region",
    )
    ax0.plot(t_s, pos, label="Pos (output)", color="#1f77b4", linewidth=1.6)
    ax0.set_ylabel("Position")
    ax0.set_title(f"NARMA-L2 Maglev — RIVER Scenario: {scenario}")
    ax0.legend(loc="best")
    ax0.grid(True, alpha=0.3)

    ax1 = axes[1]
    if "Velocity_CSTATE" in signals:
        ax1.plot(
            t_s,
            signals["Velocity_CSTATE"],
            label="Velocity_CSTATE (_X)",
            color="#d62728",
            linewidth=1.2,
        )
    if "UnitDelay4_DSTATE" in signals:
        ax1.plot(
            t_s,
            signals["UnitDelay4_DSTATE"],
            label="UnitDelay4_DSTATE (_DW)",
            color="#9467bd",
            linewidth=1.2,
        )
    ax1.set_ylabel("Internal States")
    ax1.legend(loc="best")
    ax1.grid(True, alpha=0.3)

    if has_params:
        ax2 = axes[2]
        if "NARMAL2Controller_B2" in signals:
            ax2.plot(
                t_s,
                signals["NARMAL2Controller_B2"],
                label="NARMAL2Controller_B2 (_P)",
                color="#ff7f0e",
                linewidth=1.4,
            )
        if "NARMAL2Controller_max_i" in signals:
            ax2.plot(
                t_s,
                signals["NARMAL2Controller_max_i"],
                label="NARMAL2Controller_max_i (_P)",
                color="#17becf",
                linewidth=1.4,
            )
        ax2.set_ylabel("Controller Params")
        ax2.legend(loc="best")
        ax2.grid(True, alpha=0.3)

    axes[-1].set_xlabel("Time [s]")
    fig.tight_layout()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output_path, dpi=150)
    plt.close(fig)
    print(f"[+] Saved plot to {output_path}")


def run_monitoring_scenario(host: str, scenario: str) -> None:
    cycles = manifest_cycles("5", "1")
    manifest_text = read_manifest_text("5", "1")
    delta = np.zeros(cycles, dtype=np.float64)
    if scenario == "offline":
        # Reshape nominal [1.5, 2.5] to [2.3, 1.3] without recompiling the model.
        delta[:2000] = 0.8
        delta[2000:4000] = -1.2

    trajectory = {REF_PATH: ebpf_format(delta, "float64")}
    with RiverSession(host, 8080) as session:
        session.send_payload({"manifest": manifest_text, "trajectory": trajectory})
        print(f"[Server]: {session.wait_for_ack(expected_status='started')}")
        print(f"[Final]:  {session.wait_for_ack(expected_status='completed')}")


def run_online_signal_scenario(host: str) -> None:
    cycles = manifest_cycles("5", "2")
    manifest_text = read_manifest_text("5", "2")
    trajectory = {REF_PATH: ebpf_format(np.zeros(cycles), "float64")}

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
    trajectory = {REF_PATH: ebpf_format(np.zeros(cycles), "float64")}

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
    trajectory = {REF_PATH: ebpf_format(np.zeros(cycles), "float64")}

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


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run NARMA-L2 Maglev showcase scenarios on RIVER."
    )
    parser.add_argument("host", help="RIVER server hostname or IP address")
    parser.add_argument("scenario", choices=SCENARIOS, help="Showcase scenario to run")
    parser.add_argument(
        "--plot",
        action="store_true",
        help="Save a PNG plot to client/plots/narma_<scenario>.png",
    )
    args = parser.parse_args()

    redis_client = make_redis_client(args.host)
    print(f"[*] Running NARMA-L2 showcase scenario: {args.scenario}")

    try:
        if args.scenario in {"baseline", "offline"}:
            run_monitoring_scenario(args.host, args.scenario)
        elif args.scenario == "online-signal":
            run_online_signal_scenario(args.host)
        elif args.scenario in {"attack-nn-bias", "attack-actuator", "attack-memory"}:
            run_attack_scenario(args.host, args.scenario)
        elif args.scenario == "defense-enforce":
            run_defense_enforcement_scenario(args.host, redis_client)

        names, times, signals = read_redis_trace(redis_client)
        if len(times) > 0 and "Ref" in signals and "Pos" in signals:
            summary = evaluate_nnreq_stl(times, signals["Ref"], signals["Pos"])
            print(
                f"[STL NNreq] satisfied={summary['satisfied']} | "
                f"violations={summary['violations']} | "
                f"first_violation_s={summary['first_violation_s']:.3f} | "
                f"max_settled_err={summary['max_err_settled']:.4f} | "
                f"pos_range=[{summary['min_pos']:.3f}, {summary['max_pos']:.3f}]"
            )
            if args.plot:
                plot_path = (
                    Path(__file__).resolve().parent
                    / "plots"
                    / f"narma_{args.scenario}.png"
                )
                save_plot(args.scenario, times, signals, plot_path)
        else:
            print(
                f"[!] Could not read trace from Redis (signals={names}, n={len(times)})"
            )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
