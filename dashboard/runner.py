from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import msgpack
import pandas as pd
import redis
import yaml

REPOSITORY_ROOT = Path(__file__).resolve().parent.parent
CLIENT_DIR = REPOSITORY_ROOT / "client"

REDIS_HOST = os.environ.get("RIVER_REDIS_HOST", "127.0.0.1")
REDIS_PORT = int(os.environ.get("RIVER_REDIS_PORT", "6379"))
REDIS_DB = int(os.environ.get("RIVER_REDIS_DB", "0"))
ZSET_KEY = "simulation:0"
SIGNALS_KEY = "simulation:0:signals"
STATUS_KEY = "simulation:0:status"


def clear_results(
    host: str = REDIS_HOST,
    port: int = REDIS_PORT,
    db: int = REDIS_DB,
) -> None:
    client = redis.Redis(host=host, port=port, db=db)
    try:
        client.delete("simulation", ZSET_KEY, SIGNALS_KEY, STATUS_KEY)
    except redis.RedisError as exc:
        raise RuntimeError(
            f"Could not clear Redis at {host}:{port}: {exc}. "
            "Ensure Redis is running before starting a simulation."
        ) from exc
    finally:
        client.close()


def read_redis_status() -> tuple[str, str] | None:
    client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB)
    try:
        raw_status = cast(bytes | None, client.get(STATUS_KEY))
    except redis.RedisError:
        return None
    finally:
        client.close()

    if raw_status is None:
        return None
    unpacked = msgpack.unpackb(raw_status, raw=False)
    if not isinstance(unpacked, dict):
        return None
    status = str(unpacked.get("status", ""))
    message = str(unpacked.get("message", ""))
    category = str(unpacked.get("category", ""))
    if status == "error":
        prefix = f"[{category}] " if category else ""
        return ("error", f"{prefix}{message}")
    if status == "completed":
        return ("complete", message or "Simulation completed.")
    if status in ("starting", "started", "running"):
        return ("running", message or "Simulation is running.")
    return None


def read_signal_names(manifest: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for model in manifest.get("models", []):
        if not isinstance(model, dict) or not model.get("enabled", False):
            continue
        catalog = {
            datum["path"]: datum["name"]
            for category in ("inputs", "outputs", "states")
            for datum in (model.get(category) or [])
            if isinstance(datum, dict) and "path" in datum and "name" in datum
        }
        for hook in model.get("hooks") or []:
            if not isinstance(hook, dict) or hook.get("action") != "read":
                continue
            for path in hook.get("data") or []:
                names.append(str(catalog.get(path, path)))
    return names


def read_redis_results(manifest: dict[str, Any] | None = None) -> pd.DataFrame:
    client = redis.Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB)
    try:
        raw_data = cast(list[bytes], client.zrange(ZSET_KEY, 0, -1))
        raw_signals = cast(bytes | None, client.get(SIGNALS_KEY))
    except redis.RedisError as exc:
        raise RuntimeError(
            f"Could not read Redis at {REDIS_HOST}:{REDIS_PORT}: {exc}"
        ) from exc
    finally:
        client.close()

    rows: list[list[Any]] = []
    max_signals = 0
    for item in raw_data:
        record = msgpack.unpackb(item, raw=False)
        values = record["VALUES"]
        max_signals = max(max_signals, len(values))
        rows.append([record["TIME"], *values])
    if not rows:
        return pd.DataFrame()

    names: list[str] = []
    if raw_signals is not None:
        unpacked = msgpack.unpackb(raw_signals, raw=False)
        if isinstance(unpacked, list):
            names = [str(name) for name in unpacked]
    if not names and manifest is not None:
        names = read_signal_names(manifest)
    if len(names) != max_signals:
        names = [
            names[i] if i < len(names) else f"signal_{i}" for i in range(max_signals)
        ]

    return pd.DataFrame(rows, columns=["time", *names])


class SimulationRun:
    """Manages a subprocess executing a user `river_api` script."""

    def __init__(self, label: str, workdir: Path, proc: subprocess.Popen[str]) -> None:
        self.label = label
        self._workdir = workdir
        self._result_path = workdir / "response.msgpack"
        self._meta_path = workdir / "meta.msgpack"
        self._proc = proc
        self._lock = threading.Lock()
        self._state: tuple[str, str] = ("starting", "Starting simulation script…")
        self._logs: list[str] = []
        self._stopped = False

        threading.Thread(target=self._monitor, daemon=True).start()

    def _monitor(self) -> None:
        stdout = self._proc.stdout
        last_error = ""
        if stdout is not None:
            for raw_line in stdout:
                line = raw_line.rstrip("\r\n")
                with self._lock:
                    self._logs.append(line)
                    if self._state[0] == "starting":
                        self._state = ("running", "Simulation script is running…")
                if line.startswith("ERROR:"):
                    last_error = line.removeprefix("ERROR:").strip()
                elif line:
                    last_nonempty = line
                    if not last_error:
                        last_error = last_nonempty

        rc = self._proc.wait()
        with self._lock:
            if self._stopped:
                self._state = ("stopped", "Simulation stopped by user.")
            elif rc == 0:
                done_msg = "Simulation completed."
                for entry in reversed(self._logs):
                    if entry.startswith("[Final]:"):
                        done_msg = entry.removeprefix("[Final]:").strip() or done_msg
                        break
                self._state = ("complete", done_msg)
            else:
                self._state = (
                    "error",
                    last_error or f"Simulation script exited with status {rc}.",
                )

    @property
    def state(self) -> tuple[str, str]:
        with self._lock:
            return self._state

    @property
    def is_active(self) -> bool:
        return self.state[0] in ("starting", "running")

    @property
    def logs(self) -> str:
        with self._lock:
            return "\n".join(self._logs)

    @property
    def results_mode(self) -> str:
        if self._result_path.is_file():
            return "response"
        if self._meta_path.is_file():
            try:
                meta = msgpack.unpackb(self._meta_path.read_bytes(), raw=False)
                if isinstance(meta, dict) and meta.get("results") == "response":
                    return "response"
            except Exception:
                pass
        return "redis"

    def read_response_dataframe(self) -> pd.DataFrame:
        if not self._result_path.is_file():
            return pd.DataFrame()
        unpacked = msgpack.unpackb(self._result_path.read_bytes(), raw=False)
        if not isinstance(unpacked, dict):
            return pd.DataFrame()
        signals = unpacked.get("OUT_SIGNALS", [])
        if not signals:
            return pd.DataFrame()
        columns = {signal["NAME"]: signal["VALUES"] for signal in signals}
        columns = {"time": range(len(signals[0]["VALUES"])), **columns}
        return pd.DataFrame(columns)

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                self._proc.kill()

    def cleanup(self) -> None:
        self.stop()
        shutil.rmtree(self._workdir, ignore_errors=True)


def launch_simulation(
    script: str,
    manifest_text: str,
    host: str,
    label: str = "Custom simulation",
) -> SimulationRun:
    workdir = Path(tempfile.mkdtemp(prefix="river-dashboard-run-"))
    payload_path = workdir / "payload.msgpack"
    payload = {
        "script": script,
        "manifest_text": manifest_text,
        "host": host,
        "redis_host": REDIS_HOST,
        "redis_port": REDIS_PORT,
        "redis_db": REDIS_DB,
        "result_path": str(workdir / "response.msgpack"),
        "meta_path": str(workdir / "meta.msgpack"),
    }
    payload_path.write_bytes(cast(bytes, msgpack.packb(payload)))

    env = os.environ.copy()
    existing_py = env.get("PYTHONPATH", "")
    client_str = str(CLIENT_DIR)
    env["PYTHONPATH"] = f"{client_str}:{existing_py}" if existing_py else client_str

    proc = subprocess.Popen(
        [sys.executable, "-u", str(Path(__file__).resolve()), str(payload_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    return SimulationRun(label=label, workdir=workdir, proc=proc)


def _atomic_write_msgpack(path: Path, data: Any) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(cast(bytes, msgpack.packb(data)))
    tmp.replace(path)


def _format_user_traceback(exc: BaseException) -> str:
    tb_entries = traceback.extract_tb(exc.__traceback__)
    user_frames = [f for f in tb_entries if f.filename == "simulation_script.py"]
    lines = ["Traceback (in simulation_script.py):"]
    for frame in user_frames or tb_entries[-3:]:
        lines.append(f"  Line {frame.lineno}, in {frame.name}")
    lines.append(f"ERROR: {type(exc).__name__}: {exc}")
    return "\n".join(lines)


def _script_env(
    manifest_text: str,
    host: str,
    r_host: str = REDIS_HOST,
    r_port: int = REDIS_PORT,
    r_db: int = REDIS_DB,
) -> tuple[dict[str, Any], int, dict[str, Any]]:
    raw_m = yaml.safe_load(manifest_text)
    manifest = raw_m if isinstance(raw_m, dict) else {}
    st_cfg = manifest.get("settings")
    cycles = int(st_cfg.get("cycles", 100)) if isinstance(st_cfg, dict) else 100
    env = dict(
        __name__="__main__",
        __file__="simulation_script.py",
        HOST=host,
        REDIS_HOST=r_host,
        REDIS_PORT=r_port,
        REDIS_DB=r_db,
        MANIFEST_TEXT=manifest_text,
        MANIFEST=manifest,
        CYCLES=cycles,
    )
    return manifest, cycles, env


def _worker_main(payload_file: str) -> int:
    if str(CLIENT_DIR) not in sys.path:
        sys.path.insert(0, str(CLIENT_DIR))

    import river_api

    raw_payload = Path(payload_file).read_bytes()
    payload = msgpack.unpackb(raw_payload, raw=False)
    if not isinstance(payload, dict):
        print("ERROR: Invalid simulation runner payload.", flush=True)
        return 1

    script = str(payload["script"])
    manifest_text = str(payload["manifest_text"])
    host = str(payload["host"])
    redis_host = str(payload["redis_host"])
    redis_port = int(payload["redis_port"])
    redis_db = int(payload["redis_db"])
    result_path = Path(str(payload["result_path"]))
    meta_path = Path(str(payload["meta_path"]))

    redis_cleared = False
    base_session_cls = river_api.RiverSession

    class TrackedRiverSession(base_session_cls):
        def connect(self) -> None:
            nonlocal redis_cleared
            mode = "response" if self.port == 8081 else "redis"
            _atomic_write_msgpack(meta_path, {"results": mode, "port": self.port})
            if mode == "redis" and not redis_cleared:
                clear_results(host=redis_host, port=redis_port, db=redis_db)
                redis_cleared = True
            try:
                sock = socket.create_connection((self.host, self.port), timeout=4.0)
            except OSError as exc:
                raise RuntimeError(
                    f"Cannot reach River server at {self.host}:{self.port} ({exc}). "
                    "Ensure the River server is running."
                ) from exc
            sock.settimeout(None)
            self.sock = sock

        def receive_response(
            self,
            expected_status: str | tuple[str, ...] | None = None,
        ) -> dict[str, Any]:
            response = super().receive_response(expected_status=expected_status)
            if "OUT_SIGNALS" in response:
                _atomic_write_msgpack(result_path, response)
            return response

    river_api.RiverSession = TrackedRiverSession  # type: ignore[misc]
    _, _, script_globals = _script_env(
        manifest_text, host, redis_host, redis_port, redis_db
    )

    try:
        compiled = compile(script, "simulation_script.py", "exec")
        exec(compiled, script_globals)
    except river_api.RiverServerError as exc:
        print(f"ERROR: {exc}", flush=True)
        return 1
    except Exception as exc:
        print(_format_user_traceback(exc), flush=True)
        return 1
    return 0


def _valid_cycle(val: Any, cycles: int) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val < cycles


def dry_run_script(
    script: str, manifest_text: str, host: str = "127.0.0.1"
) -> tuple[list[str], list[str], dict[str, list[float]], list[int]]:
    """Validates a `river_api` script in a 2.5s subprocess without sockets or Redis."""
    cmd = [sys.executable, "-u", str(Path(__file__).resolve()), "--dry"]
    packed = cast(bytes, msgpack.packb((script, manifest_text, host)))
    try:
        res = subprocess.run(
            cmd, input=packed, capture_output=True, check=False, timeout=2.5
        )
    except subprocess.TimeoutExpired:
        return ["Dry-run timed out (>2.5s)."], [], {}, []
    if res.returncode != 0 or not res.stdout:
        return ["Dry-run failed unexpectedly."], [], {}, []
    out = tuple(msgpack.unpackb(res.stdout, raw=False))
    return cast(tuple[list[str], list[str], dict[str, list[float]], list[int]], out)


def _dry_run_worker() -> int:
    if str(CLIENT_DIR) not in sys.path:
        sys.path.insert(0, str(CLIENT_DIR))
    import river_api
    from manifest_tools import SCALAR_TYPES, extract_signals

    script, m_text, host = msgpack.unpackb(sys.stdin.buffer.read(), raw=False)
    out_buf, sys.stdout = sys.stdout.buffer, sys.stderr
    manifest, cycles, ctx = _script_env(m_text, host)
    sigs = [
        s for s in extract_signals(manifest) if s.supported and s.dtype in SCALAR_TYPES
    ]
    write_map = {s.path: s.name for s in sigs if "write" in s.actions}
    catalog_set = {s.path for s in sigs}
    read_names = [s.name for s in sigs if "read" in s.actions]
    errors, warnings, preview, pert_cycles, sessions = [], [], {}, set(), 0
    rmap = {
        STATUS_KEY: msgpack.packb({"status": "completed"}),
        SIGNALS_KEY: msgpack.packb(read_names),
    }

    class _DrySession(river_api.RiverSession):
        def connect(self) -> None:
            nonlocal sessions
            sessions, self._init = sessions + 1, True
            if self.port not in {8080, 8081, 8082, 8083}:
                errors.append(f"Invalid port `{self.port}` (expected 8080–8083).")

        def close(self) -> None:
            pass

        def send_payload(self, data: dict | list) -> None:
            if getattr(self, "_init", True):
                self._init = False
                traj = data.get("trajectory") if isinstance(data, dict) else None
                if not isinstance(traj, dict):
                    errors.append("First payload must provide a `trajectory` dict.")
                    return
                matched = set()
                for path, name in write_map.items():
                    key = path if path in traj else name if name in traj else None
                    if key is None:
                        errors.append(f"Missing `trajectory` for `{path}`.")
                        continue
                    matched.add(key)
                    seq = traj[key]
                    if not isinstance(seq, list | tuple) or len(seq) != cycles:
                        errors.append(f"`{key}` must be a list of length {cycles}.")
                    else:
                        preview[name] = [float(v) for v in seq]
                for k in set(traj) - matched:
                    warnings.append(f"`{k}` has no `action: write` hook.")
            elif self.port == 8082:
                if not isinstance(data, list) or not data:
                    errors.append("Port 8082 expects a non-empty perturbation list.")
                    return
                for rec in data:
                    if not isinstance(rec, dict):
                        errors.append("Each state perturbation must be a dict.")
                        continue
                    t_val = rec.get("TIME", rec.get("time"))
                    if _valid_cycle(t_val, cycles):
                        pert_cycles.add(int(t_val))
                    else:
                        errors.append(f"Perturbation `TIME={t_val!r}` out of range.")
                    pn = str(rec.get("NAME", rec.get("name", ""))).strip()
                    if pn and pn not in catalog_set:
                        errors.append(f"Perturbation `{pn}` not in catalog.")
                    elif not pn and rec.get("ADDR") is None:
                        errors.append("State perturbation requires `NAME` or `ADDR`.")
            elif self.port == 8083:
                times = data.get("time") if isinstance(data, dict) else None
                if (
                    not isinstance(data, dict)
                    or not isinstance(times, list)
                    or not times
                ):
                    errors.append("Port 8083 requires a non-empty `time` list.")
                    return
                for t_val in times:
                    if not _valid_cycle(t_val, cycles):
                        errors.append(f"Perturbation `time` `{t_val!r}` out of range.")
                        break
                    pert_cycles.add(int(t_val))
                valid_w = set(write_map) | set(write_map.values())
                for k, vals in data.items():
                    if k != "time" and k not in valid_w:
                        errors.append(f"`{k}` is not an active `write` signal.")
                    elif k != "time" and (
                        not isinstance(vals, list) or len(vals) != len(times)
                    ):
                        errors.append(f"`{k}` length must match `time`.")
            else:
                errors.append(f"Port {self.port} does not accept perturbations.")

        def receive_response(self, expected_status: Any = None) -> dict[str, Any]:
            st_v = (
                expected_status[0]
                if isinstance(expected_status, tuple)
                else (expected_status or "completed")
            )
            return {
                "status": st_v,
                "message": "ok",
                "OUT_SIGNALS": [{"NAME": n, "VALUES": [0.0]} for n in read_names],
            }

    fake_r = SimpleNamespace(get=rmap.get, zrange=lambda *_: [], close=lambda: None)
    river_api.RiverSession = _DrySession  # type: ignore[misc]
    setattr(redis, "Redis", lambda *_a, **_kw: fake_r)
    time.sleep = lambda _s: None  # type: ignore[assignment]
    try:
        exec(compile(script, "simulation_script.py", "exec"), ctx)
    except Exception as exc:
        uf = [
            f.lineno
            for f in traceback.extract_tb(exc.__traceback__)
            if f.filename == "simulation_script.py"
        ]
        errors.append(f"{f'Line {uf[-1]}: ' if uf else ''}{type(exc).__name__}: {exc}")
    if not errors and sessions == 0:
        warnings.append("Script did not open a `RiverSession`.")
    out_buf.write(
        cast(bytes, msgpack.packb((errors, warnings, preview, sorted(pert_cycles))))
    )
    out_buf.flush()
    return 0


if __name__ == "__main__":
    sys.exit(_dry_run_worker() if sys.argv[1] == "--dry" else _worker_main(sys.argv[1]))
