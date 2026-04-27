import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from flask import Flask, jsonify, render_template, request
import urllib.request


def _load_results(path: str) -> dict:
    if not os.path.exists(path):
        return {
            "error": f"missing results file: {path}",
            "hint": "Run: python benchmark_web_compare.py --out benchmark_results.json",
        }
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        return {"error": f"could not read JSON: {e}", "path": path}


def _op_stats(results: dict, mode: str) -> dict[str, dict]:
    section = results.get(mode) or {}
    return dict(section.get("ops") or {})


@dataclass(frozen=True)
class Row:
    op: str
    pqc_mean_ms: float
    pqc_p95_ms: float
    pqc_min_ms: float
    pqc_max_ms: float
    pqc_n: int
    pqc_ok_rate: float
    rsa_mean_ms: float
    rsa_p95_ms: float
    rsa_min_ms: float
    rsa_max_ms: float
    rsa_n: int
    rsa_ok_rate: float

    @property
    def ratio_mean(self) -> float:
        if self.rsa_mean_ms <= 0:
            return 0.0
        return self.pqc_mean_ms / self.rsa_mean_ms

    @property
    def speedup(self) -> float:
        """RSA mean / PQC mean — how many times faster PQC is."""
        if self.pqc_mean_ms <= 0:
            return 0.0
        return self.rsa_mean_ms / self.pqc_mean_ms


def _build_rows(results: dict) -> list[Row]:
    pqc_ops = _op_stats(results, "pqc")
    rsa_ops = _op_stats(results, "rsa")
    ops = sorted(set(pqc_ops.keys()) | set(rsa_ops.keys()))
    rows: list[Row] = []
    for op in ops:
        p = pqc_ops.get(op) or {}
        r = rsa_ops.get(op) or {}
        rows.append(
            Row(
                op=op,
                pqc_mean_ms=float(p.get("mean_ms") or 0.0),
                pqc_p95_ms=float(p.get("p95_ms") or 0.0),
                pqc_min_ms=float(p.get("min_ms") or 0.0),
                pqc_max_ms=float(p.get("max_ms") or 0.0),
                pqc_n=int(p.get("n") or 0),
                pqc_ok_rate=float(p.get("status_ok_rate") or 0.0),
                rsa_mean_ms=float(r.get("mean_ms") or 0.0),
                rsa_p95_ms=float(r.get("p95_ms") or 0.0),
                rsa_min_ms=float(r.get("min_ms") or 0.0),
                rsa_max_ms=float(r.get("max_ms") or 0.0),
                rsa_n=int(r.get("n") or 0),
                rsa_ok_rate=float(r.get("status_ok_rate") or 0.0),
            )
        )
    return rows


def _highlights(rows: list[Row], results: dict | None = None) -> dict:
    # Biggest "RSA slower than PQC" by mean: rsa_mean / pqc_mean
    worst = None
    for row in rows:
        if row.pqc_mean_ms <= 0 or row.rsa_mean_ms <= 0:
            continue
        slowdown = row.rsa_mean_ms / row.pqc_mean_ms
        if (worst is None) or (slowdown > worst[0]):
            worst = (slowdown, row)

    # Biggest absolute delta (RSA - PQC)
    biggest_delta = None
    for row in rows:
        delta = row.rsa_mean_ms - row.pqc_mean_ms
        if (biggest_delta is None) or (delta > biggest_delta[0]):
            biggest_delta = (delta, row)

    rsa_bits = None
    if results:
        rsa_bits = (results.get("rsa") or {}).get("rsa_bits")

    return {
        "worst_slowdown": {
            "op": worst[1].op,
            "rsa_over_pqc": worst[0],
            "pqc_mean_ms": worst[1].pqc_mean_ms,
            "rsa_mean_ms": worst[1].rsa_mean_ms,
        }
        if worst
        else None,
        "biggest_delta": {
            "op": biggest_delta[1].op,
            "delta_ms": biggest_delta[0],
            "pqc_mean_ms": biggest_delta[1].pqc_mean_ms,
            "rsa_mean_ms": biggest_delta[1].rsa_mean_ms,
        }
        if biggest_delta
        else None,
        "rsa_bits": rsa_bits,
    }


def _probe_site(port: int, timeout_sec: float = 1.5) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{int(port)}/login", timeout=timeout_sec) as r:
            r.read(64)
        return True
    except Exception:
        return False


_site_lock = threading.Lock()
_managed_sites: dict[str, dict] = {"pqc": {"proc": None}, "rsa": {"proc": None}}

_bench_lock = threading.Lock()
_bench_proc: subprocess.Popen | None = None


def _start_medvault_site(*, mode: str, port: int, rsa_bits: int, db_path: str) -> subprocess.Popen:
    env = os.environ.copy()
    env["MEDVAULT_CRYPTO_MODE"] = str(mode)
    env["MEDVAULT_PORT"] = str(int(port))
    env["MEDVAULT_DB_FILE"] = str(db_path)
    env["MEDVAULT_DEBUG"] = "0"
    env["MEDVAULT_USE_RELOADER"] = "0"
    env["MEDVAULT_REENCRYPT_BACKGROUND"] = "0"
    env["MEDVAULT_RSA_BITS"] = str(int(rsa_bits))
    return subprocess.Popen([sys.executable, "app.py"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _stop_proc(proc: subprocess.Popen | None) -> None:
    if not proc:
        return
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _desired_ports(results: dict) -> dict:
    # Allow explicit override so links can point to user-run sites.
    pqc_port = os.environ.get("MEDVAULT_PQC_PORT") or (results.get("pqc") or {}).get("port") or 5010
    rsa_port = os.environ.get("MEDVAULT_RSA_PORT") or (results.get("rsa") or {}).get("port") or 5011
    return {"pqc": int(pqc_port), "rsa": int(rsa_port)}


def create_app() -> Flask:
    app = Flask(__name__, template_folder=".")
    results_path = os.environ.get("MEDVAULT_BENCHMARK_RESULTS", "benchmark_results.json")
    rsa_bits = int(os.environ.get("MEDVAULT_RSA_BITS", "3072"))

    @app.get("/")
    def index():
        results = _load_results(results_path)
        rows = _build_rows(results) if "error" not in results else []
        ports = _desired_ports(results if isinstance(results, dict) else {})
        status = {k: {"port": v, "online": _probe_site(v)} for k, v in ports.items()}
        return render_template(
            "compare_dashboard.html",
            results_path=results_path,
            generated_at=results.get("generated_at"),
            error=results.get("error"),
            hint=results.get("hint"),
            ports=ports,
            status=status,
            highlights=_highlights(rows, results) if rows else None,
        )

    @app.get("/api/results")
    def api_results():
        return jsonify(_load_results(results_path))

    @app.get("/api/rows")
    def api_rows():
        results = _load_results(results_path)
        if "error" in results:
            return jsonify(results), 400
        rows = _build_rows(results)
        return jsonify(
            {
                "generated_at": results.get("generated_at"),
                "rows": [
                    {
                        "op": r.op,
                        "pqc_mean_ms": r.pqc_mean_ms,
                        "pqc_p95_ms": r.pqc_p95_ms,
                        "pqc_min_ms": r.pqc_min_ms,
                        "pqc_max_ms": r.pqc_max_ms,
                        "pqc_n": r.pqc_n,
                        "pqc_ok_rate": r.pqc_ok_rate,
                        "rsa_mean_ms": r.rsa_mean_ms,
                        "rsa_p95_ms": r.rsa_p95_ms,
                        "rsa_min_ms": r.rsa_min_ms,
                        "rsa_max_ms": r.rsa_max_ms,
                        "rsa_n": r.rsa_n,
                        "rsa_ok_rate": r.rsa_ok_rate,
                        "ratio_mean": r.ratio_mean,
                        "speedup": r.speedup,
                    }
                    for r in rows
                ],
            }
        )

    @app.get("/api/sites/status")
    def api_sites_status():
        results = _load_results(results_path)
        ports = _desired_ports(results if isinstance(results, dict) else {})
        out = {}
        with _site_lock:
            for mode, port in ports.items():
                proc = _managed_sites.get(mode, {}).get("proc")
                managed = bool(proc) and (proc.poll() is None)
                out[mode] = {
                    "port": port,
                    "online": _probe_site(port),
                    "managed": managed,
                    "pid": (proc.pid if managed else None),
                }
        return jsonify(out)

    @app.post("/api/sites/start")
    def api_sites_start():
        # Start the PQC and RSA sites if they are not already reachable.
        # Safe defaults: isolated DB files so the compare dashboard doesn't touch your main demo DBs.
        results = _load_results(results_path)
        ports = _desired_ports(results if isinstance(results, dict) else {})
        db_dir = os.environ.get("MEDVAULT_COMPARE_DB_DIR", os.getcwd())
        pqc_db = os.path.join(db_dir, "compare_pqc.db")
        rsa_db = os.path.join(db_dir, "compare_rsa.db")

        with _site_lock:
            for mode, db_path in (("pqc", pqc_db), ("rsa", rsa_db)):
                port = ports[mode]
                if _probe_site(port):
                    continue
                proc = _managed_sites.get(mode, {}).get("proc")
                if proc and proc.poll() is None:
                    continue
                _managed_sites.setdefault(mode, {})["proc"] = _start_medvault_site(
                    mode=mode,
                    port=port,
                    rsa_bits=rsa_bits,
                    db_path=db_path,
                )
        return api_sites_status()

    @app.post("/api/sites/stop")
    def api_sites_stop():
        with _site_lock:
            for mode in ("pqc", "rsa"):
                proc = _managed_sites.get(mode, {}).get("proc")
                _stop_proc(proc)
                _managed_sites.setdefault(mode, {})["proc"] = None
        return api_sites_status()

    @app.get("/api/benchmark/status")
    def api_benchmark_status():
        global _bench_proc
        with _bench_lock:
            running = bool(_bench_proc) and (_bench_proc.poll() is None)
            return jsonify(
                {
                    "running": running,
                    "pid": (_bench_proc.pid if running else None),
                    "results_path": results_path,
                }
            )

    @app.post("/api/benchmark/start")
    def api_benchmark_start():
        global _bench_proc
        results = _load_results(results_path)
        ports = _desired_ports(results if isinstance(results, dict) else {})

        runs = int(request.args.get("runs", "8"))
        warmup = int(request.args.get("warmup", "2"))
        every_sec = float(request.args.get("every_sec", "10"))
        include_writes = request.args.get("include_writes", "").strip().lower() in ("1", "true", "yes", "on")
        include_keyops = request.args.get("include_keyops", "").strip().lower() in ("1", "true", "yes", "on")

        cmd = [
            sys.executable,
            "benchmark_web_compare.py",
            "--live",
            "--watch",
            "--runs",
            str(runs),
            "--warmup",
            str(warmup),
            "--every-sec",
            str(every_sec),
            "--pqc-port",
            str(int(ports["pqc"])),
            "--rsa-port",
            str(int(ports["rsa"])),
            "--rsa-bits",
            str(int(rsa_bits)),
            "--out",
            str(results_path),
        ]
        if include_writes:
            cmd.append("--include-writes")
        if include_keyops:
            cmd.append("--include-keyops")

        with _bench_lock:
            if _bench_proc and (_bench_proc.poll() is None):
                return api_benchmark_status()
            _bench_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return api_benchmark_status()

    @app.post("/api/benchmark/stop")
    def api_benchmark_stop():
        global _bench_proc
        with _bench_lock:
            _stop_proc(_bench_proc)
            _bench_proc = None
        return api_benchmark_status()

    @app.get("/health")
    def health():
        return jsonify({"ok": True, "ts": time.time()})

    return app


if __name__ == "__main__":
    port = int(os.environ.get("MEDVAULT_COMPARE_PORT", "5050"))
    debug = os.environ.get("MEDVAULT_COMPARE_DEBUG", "1").strip().lower() in ("1", "true", "yes", "on")
    # Avoid Flask reloader spawning duplicate managed site processes.
    use_reloader = False
    create_app().run(host="127.0.0.1", port=port, debug=debug, use_reloader=use_reloader)
