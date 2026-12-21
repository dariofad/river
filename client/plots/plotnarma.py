#!/usr/bin/env python3
"""Offline CSV trace loader and figure generator for NARMA-L2 Maglev showcase.

uv run client/plots/plotnarma.py
python3 plotnarma.py              # from client/plots/
python3 plotnarma.py baseline     # single scenario
"""

import argparse
import csv
import sys
from pathlib import Path

import numpy as np

SCENARIOS = (
    "baseline",
    "offline",
    "online-signal",
    "attack-nn-bias",
    "attack-actuator",
    "attack-memory",
    "defense-enforce",
)


def sanitize_final_ref_jump(ref: np.ndarray) -> np.ndarray:
    """Removes a single-sample trailing reference jump if present in legacy traces."""
    cleaned = ref.copy()
    if (
        len(cleaned) >= 3
        and np.isclose(cleaned[-2], cleaned[-3])
        and not np.isclose(cleaned[-1], cleaned[-2])
    ):
        cleaned[-1] = cleaned[-2]
    return cleaned


def save_trace_csv(
    times: np.ndarray,
    names: list[str],
    signals: dict[str, np.ndarray],
    csv_path: Path,
) -> None:
    """Saves a collected NARMA-L2 trace to CSV for offline plotting and sharing."""
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    ordered_names = [name for name in names if name in signals]
    cols = [
        sanitize_final_ref_jump(signals[name]) if name == "Ref" else signals[name]
        for name in ordered_names
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["cycle", "time_s", *ordered_names])
        for idx, cycle in enumerate(times):
            c_int = int(cycle)
            row: list[int | str] = [c_int, f"{c_int * 0.001:.3f}"]
            row.extend(f"{float(col[idx]):.17g}" for col in cols)
            writer.writerow(row)
    print(f"[+] Saved CSV trace to {csv_path}")


def load_trace_csv(
    csv_path: Path,
) -> tuple[list[str], np.ndarray, dict[str, np.ndarray]]:
    """Loads a NARMA-L2 trace previously exported with save_trace_csv."""
    with csv_path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if not header:
            return [], np.array([], dtype=np.int64), {}

        meta_cols = {"cycle", "time_s", "TIME"}
        signal_indices = [
            (idx, col) for idx, col in enumerate(header) if col not in meta_cols
        ]
        cycle_idx = (
            header.index("cycle")
            if "cycle" in header
            else (header.index("TIME") if "TIME" in header else None)
        )
        time_s_idx = header.index("time_s") if "time_s" in header else None

        times_list: list[int] = []
        data_Lists: dict[str, list[float]] = {name: [] for _, name in signal_indices}

        for row_num, row in enumerate(reader):
            if not row:
                continue
            if cycle_idx is not None:
                times_list.append(int(float(row[cycle_idx])))
            elif time_s_idx is not None:
                times_list.append(int(round(float(row[time_s_idx]) * 1000.0)))
            else:
                times_list.append(row_num)

            for idx, name in signal_indices:
                data_Lists[name].append(float(row[idx]))

    names = [name for _, name in signal_indices]
    t_arr = np.asarray(times_list, dtype=np.int64)
    signals = {
        name: np.asarray(vals, dtype=np.float64) for name, vals in data_Lists.items()
    }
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

    ref_clean = sanitize_final_ref_jump(ref)
    tol = alpha + beta * np.abs(ref_clean)
    err = np.abs(pos - ref_clean)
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
    """Renders single-column figure without internal titles and with Y units."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.axes import Axes

    t_s = times.astype(np.float64) * 0.001
    ref = sanitize_final_ref_jump(signals["Ref"])
    pos = signals["Pos"]
    tol = 0.005 + 0.03 * np.abs(ref)

    has_params = (
        "NARMAL2Controller_B2" in signals or "NARMAL2Controller_max_i" in signals
    )
    nrows = 3 if has_params else 2

    rc_overrides = {
        "font.size": 15,
        "font.family": ["NewComputerModern08", "NewComputerModernMath", "sans-serif"],
        "pdf.fonttype": 42,
        "axes.labelsize": 17,
        "xtick.labelsize": 17,
        "ytick.labelsize": 17,
        "legend.fontsize": 17,
    }
    legend_kw = {
        "framealpha": 0.9,
        "handlelength": 1.5,
        "handletextpad": 0.45,
        "borderpad": 0.3,
        "labelspacing": 0.25,
    }

    with plt.rc_context(rc_overrides):
        fig, axes = plt.subplots(
            nrows,
            1,
            figsize=(7.4, 2.4 * nrows),
            sharex=True,
        )
        right_axes: list[Axes] = []

        # Panel 1: Position tracking [m]
        ax0 = axes[0]
        ax0.plot(t_s, ref, "--", label="Target pos.", color="#222222", linewidth=2.0)
        ax0.fill_between(
            t_s,
            ref - tol,
            ref + tol,
            color="#2ca02c",
            alpha=0.18,
            label="Tolerance",
        )
        ax0.plot(t_s, pos, label="Actual pos.", color="#1f77b4", linewidth=2.2)
        ax0.set_ylabel("Vertical\nposition", multialignment="left")
        position_tick_max = {"offline": 4, "attack-nn-bias": 5}.get(scenario, 3)
        position_max = max(float(np.max(pos)), float(np.max(ref + tol)), position_tick_max)
        ax0.set_ylim(0, position_max * 1.05)
        ax0.set_yticks(range(position_tick_max + 1))
        ax0.legend(loc="best", **legend_kw)
        ax0.grid(True, alpha=0.3)

        # Panel 2: Internal states with dual Y-axes ([m/s] left, [-] right)
        ax1 = axes[1]
        vel_color = "#8c234b"
        vel_label_color = vel_color
        delay_color = "#9683c2"
        delay_label_color = delay_color

        has_vel = "Velocity_CSTATE" in signals
        has_delay = "UnitDelay4_DSTATE" in signals

        if has_vel:
            ax1.plot(
                t_s,
                signals["Velocity_CSTATE"],
                label="Velocity_CSTATE",
                color=vel_color,
                linewidth=1.8,
            )
            ax1.set_ylabel(
                "Vertical\nvelocity",
                color=vel_label_color,
                multialignment="left",
            )
            ax1.tick_params(axis="y", colors=vel_label_color)
            ax1.set_yticks([-5, 0, 5, 10])

        ax1.grid(True, alpha=0.3)

        if has_vel and has_delay:
            ax1_r = ax1.twinx()
            right_axes.append(ax1_r)
            delay_vals = signals["UnitDelay4_DSTATE"]
            ax1_r.plot(
                t_s,
                delay_vals,
                label="UnitDelay4_DSTATE",
                color=delay_color,
                linewidth=1.7,
            )
            ax1_r.set_ylabel("Unit-delay state", color=delay_label_color)
            ax1_r.tick_params(axis="y", colors=delay_label_color)
            delay_step = 5 if scenario == "attack-memory" else 1
            delay_scale = 5 / delay_step
            vel_vals = signals["Velocity_CSTATE"]
            lower = min(-5.0, float(np.min(vel_vals)), float(np.min(delay_vals)) * delay_scale)
            upper = max(10.0, float(np.max(vel_vals)), float(np.max(delay_vals)) * delay_scale)
            margin = 0.05 * (upper - lower)
            ax1.set_ylim(lower - margin, upper + margin)
            ax1_r.set_ylim((lower - margin) / delay_scale, (upper + margin) / delay_scale)
            ax1.set_yticks([-5, 0, 5, 10])
            ax1_r.set_yticks([-delay_step, 0, delay_step])

        elif has_delay:
            ax1.plot(
                t_s,
                signals["UnitDelay4_DSTATE"],
                label="UnitDelay4_DSTATE",
                color=delay_color,
                linewidth=1.7,
            )
            ax1.set_ylabel("Unit-delay state", color=delay_label_color)
            ax1.tick_params(axis="y", colors=delay_label_color)
            ax1.set_yticks([-5, 0, 5] if scenario == "attack-memory" else [-1, 0, 1])

        # Panel 3: Controller parameters with dual Y-axes ([-] left, [A] right)
        if has_params:
            ax2 = axes[2]
            b2_color = "#884007"
            b2_label_color = b2_color
            maxi_color = "#289e96"
            maxi_label_color = maxi_color

            has_b2 = "NARMAL2Controller_B2" in signals
            has_maxi = "NARMAL2Controller_max_i" in signals

            if has_b2:
                b2_vals = signals["NARMAL2Controller_B2"]
                ax2.plot(
                    t_s,
                    b2_vals,
                    label="NARMAL2Controller_B2",
                    color=b2_color,
                    linewidth=2.0,
                )
                ax2.set_ylabel(
                    "Output NN bias",
                    color=b2_label_color,
                    multialignment="left",
                )
                ax2.tick_params(axis="y", colors=b2_label_color)
                ax2.set_yticks([0, 0.5, 1])

            ax2.grid(True, alpha=0.3)

            if has_b2 and has_maxi:
                ax2_r = ax2.twinx()
                right_axes.append(ax2_r)
                maxi_vals = signals["NARMAL2Controller_max_i"]
                ax2_r.plot(
                    t_s,
                    maxi_vals,
                    label="NARMAL2Controller_max_i",
                    color=maxi_color,
                    linewidth=2.0,
                )
                ax2_r.set_ylabel("Current limit [A]", color=maxi_label_color)
                ax2_r.tick_params(axis="y", colors=maxi_label_color)
                lower = min(0.0, float(np.min(b2_vals)), float(np.min(maxi_vals)) / 4)
                upper = max(1.0, float(np.max(b2_vals)), float(np.max(maxi_vals)) / 4)
                margin = 0.05 * (upper - lower)
                ax2.set_ylim(lower - margin, upper + margin)
                ax2_r.set_ylim(4 * (lower - margin), 4 * (upper + margin))
                ax2_r.set_yticks([0, 2, 4])

            elif has_maxi:
                ax2.plot(
                    t_s,
                    signals["NARMAL2Controller_max_i"],
                    label="NARMAL2Controller_max_i",
                    color=maxi_color,
                    linewidth=2.0,
                )
                ax2.set_ylabel("Current limit [A]", color=maxi_label_color)
                ax2.tick_params(axis="y", colors=maxi_label_color)
                ax2.set_yticks([0, 2, 4])

        axes[-1].set_xlabel("Time [s]")
        axes[-1].set_xlim(float(t_s[0]) - 0.05, float(t_s[-1]) + 0.05)

        fig.align_ylabels(axes)
        if len(right_axes) > 1:
            fig.align_ylabels(right_axes)
        fig.tight_layout()

        # Place each unit after its two-line name, centered across both lines.
        unit_labels = [(ax0, "[m]")]
        if has_vel:
            unit_labels.append((ax1, "[m/s]"))
        label_parts = []
        for ax, unit in unit_labels:
            label = ax.yaxis.label
            unit_text = ax.annotate(
                unit,
                xy=(0.5, 1),
                xycoords=label,
                xytext=(0, 8),
                textcoords="offset points",
                rotation=90,
                rotation_mode="anchor",
                ha="left",
                va="center",
                fontsize=label.get_fontsize(),
                color=label.get_color(),
                annotation_clip=False,
            )
            label_parts.append((ax, label, unit_text))

        # Center the combined name and unit, rather than the name alone.
        fig.canvas.draw()
        renderer = fig.canvas.get_renderer()
        for ax, label, unit_text in label_parts:
            name_bounds = label.get_window_extent(renderer)
            unit_bounds = unit_text.get_window_extent(renderer)
            combined_center = (name_bounds.y0 + unit_bounds.y1) / 2
            axis_center = (ax.bbox.y0 + ax.bbox.y1) / 2
            label.set_y(label.get_position()[1] + (axis_center - combined_center) / ax.bbox.height)

        if has_params and has_b2:
            # Center the single-line bias label across the two-line label column.
            reference_bounds = ax0.yaxis.label.get_window_extent(renderer)
            bias_label = ax2.yaxis.label
            bias_bounds = bias_label.get_window_extent(renderer)
            label_x, label_y = bias_label.get_transform().transform(bias_label.get_position())
            label_x += (reference_bounds.x0 + reference_bounds.x1 - bias_bounds.x0 - bias_bounds.x1) / 2
            x_axes, y_axes = ax2.transAxes.inverted().transform((label_x, label_y))
            ax2.yaxis.set_label_coords(x_axes, y_axes)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        fig.savefig(output_path, dpi=300, bbox_inches="tight", pad_inches=5 / 300)
        plt.close(fig)
    print(f"[+] Saved plot to {output_path}")


def render_from_csv_dir(
    selected: tuple[str, ...],
    csv_dir: Path,
    out_dir: Path,
    ext: str = "png",
) -> int:
    """Loads CSV files for the selected scenarios and renders their figures."""
    rendered = 0
    missing: list[Path] = []

    for scenario in selected:
        csv_path = csv_dir / f"narma_{scenario}.csv"
        if not csv_path.is_file():
            missing.append(csv_path)
            continue

        _, times, signals = load_trace_csv(csv_path)
        if len(times) == 0 or "Ref" not in signals or "Pos" not in signals:
            print(f"[!] Invalid or empty CSV trace: {csv_path}", file=sys.stderr)
            continue

        summary = evaluate_nnreq_stl(times, signals["Ref"], signals["Pos"])
        print(
            f"[{scenario}] STL satisfied={summary['satisfied']} | "
            f"violations={summary['violations']} | "
            f"max_settled_err={summary['max_err_settled']:.4f} | "
            f"pos_range=[{summary['min_pos']:.3f}, {summary['max_pos']:.3f}]"
        )
        out_path = out_dir / f"narma_{scenario}.{ext}"
        save_plot(scenario, times, signals, out_path)
        rendered += 1

    if missing:
        missing_str = ", ".join(p.name for p in missing)
        print(
            f"[!] Missing CSV trace file(s) in {csv_dir}: {missing_str}\n"
            "    Run `make narma-data` from `client/` once (with RIVER running) "
            "to record and export the CSV traces.",
            file=sys.stderr,
        )
    return rendered


def main() -> None:
    default_dir = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description=(
            "Generate NARMA-L2 Maglev paper figures directly from CSV files "
            "(without running RIVER simulations)."
        )
    )
    parser.add_argument(
        "scenario",
        nargs="?",
        default="all",
        choices=(*SCENARIOS, "all"),
        help="Scenario to plot from CSV (default: all)",
    )
    parser.add_argument(
        "--csv-dir",
        type=Path,
        default=default_dir,
        help="Directory containing narma_<scenario>.csv files",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=default_dir,
        help="Output directory for generated figure files",
    )
    parser.add_argument(
        "--format",
        choices=("png", "pdf"),
        default="png",
        help="Output image format (default: png)",
    )
    args = parser.parse_args()

    selected = SCENARIOS if args.scenario == "all" else (args.scenario,)
    rendered = render_from_csv_dir(selected, args.csv_dir, args.out_dir, args.format)
    if rendered == 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
