import argparse
import dataclasses
import json
import os
import re
import sqlite3
import statistics
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import http.cookiejar


def _url(port: int, path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    return f"http://127.0.0.1:{port}{path}"


@dataclasses.dataclass(frozen=True)
class Sample:
    label: str
    seconds: float
    status: int
    bytes_in: int


def _normalize_path_label(path: str) -> str:
    # Normalize dynamic IDs so PQC/RSA results line up in comparisons.
    if re.fullmatch(r"/patients/PT-[A-Z0-9]{8}", path):
        return "GET /patients/:id"
    return f"GET {path}"


def _http(
    opener,
    method: str,
    url: str,
    data: dict | None = None,
    timeout: int = 20,
    *,
    extra_headers: dict | None = None,
) -> tuple[Sample, str, str]:
    body = None
    headers = dict(extra_headers or {})
    if data is not None:
        body = urllib.parse.urlencode(data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    t0 = time.perf_counter()
    resp = opener.open(req, timeout=timeout)
    content = resp.read()
    dt = time.perf_counter() - t0

    try:
        text = content.decode("utf-8", errors="ignore")
    except Exception:
        text = ""
    sample = Sample(label=f"{method.upper()} {urllib.parse.urlparse(url).path}", seconds=dt, status=getattr(resp, "status", 0), bytes_in=len(content))
    return sample, text, resp.geturl()


def _extract_csrf_token(html: str) -> str:
    # Matches: <meta name="csrf-token" content="...">
    m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html or "", re.IGNORECASE)
    return (m.group(1) if m else "").strip()


def _wait_ready(port: int, timeout_sec: int = 45) -> float:
    t0 = time.perf_counter()
    opener = urllib.request.build_opener()
    last_err = None
    while time.perf_counter() - t0 < timeout_sec:
        try:
            r = opener.open(_url(port, "/login"), timeout=2)
            r.read()
            return time.perf_counter() - t0
        except Exception as e:
            last_err = e
            time.sleep(0.25)
    raise RuntimeError(f"server not ready on port {port}: {last_err}")


def _extract_any_patient_id(html: str) -> str | None:
    m = re.search(r"(PT-[A-Z0-9]{8})", html)
    if not m:
        return None
    return m.group(1)


def _extract_patient_id(url: str, html: str) -> str:
    m = re.search(r"/patients/(PT-[A-Z0-9]{8})", url)
    if m:
        return m.group(1)
    m = re.search(r"(PT-[A-Z0-9]{8})", html)
    if m:
        return m.group(1)
    raise RuntimeError("could not extract patient id")


def _p95(values: list[float]) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    k = int(round(0.95 * (len(xs) - 1)))
    return xs[k]


def _summarize(samples: list[Sample]) -> dict:
    times = [s.seconds for s in samples]
    bytes_in = [s.bytes_in for s in samples]
    return {
        "n": len(samples),
        "mean_ms": (statistics.mean(times) * 1000) if times else 0.0,
        "p50_ms": (statistics.median(times) * 1000) if times else 0.0,
        "p95_ms": (_p95(times) * 1000) if times else 0.0,
        "min_ms": (min(times) * 1000) if times else 0.0,
        "max_ms": (max(times) * 1000) if times else 0.0,
        "bytes_in_mean": statistics.mean(bytes_in) if bytes_in else 0.0,
        "bytes_in_max": max(bytes_in) if bytes_in else 0,
        "status_ok_rate": (sum(1 for s in samples if 200 <= s.status < 400) / len(samples)) if samples else 0.0,
    }


def _sqlite_stats(db_path: str) -> dict:
    if not os.path.exists(db_path):
        return {"db_exists": False}
    out = {"db_exists": True, "db_bytes": os.path.getsize(db_path)}
    try:
        con = sqlite3.connect(db_path)
        try:
            con.row_factory = sqlite3.Row
            for table in ("records", "kms_keys", "kms_transactions"):
                try:
                    cur = con.execute(f"SELECT COUNT(*) AS n FROM {table}")
                    out[f"sqlite_{table}_rows"] = int(cur.fetchone()["n"])
                except Exception:
                    out[f"sqlite_{table}_rows"] = None
        finally:
            con.close()
    except Exception:
        pass
    return out


def _start_server(mode: str, port: int, db_path: str, rsa_bits: int) -> subprocess.Popen:
    env = os.environ.copy()
    env["MEDVAULT_CRYPTO_MODE"] = mode
    env["MEDVAULT_PORT"] = str(port)
    env["MEDVAULT_DB_FILE"] = db_path
    env["MEDVAULT_DEBUG"] = "0"
    env["MEDVAULT_USE_RELOADER"] = "0"
    env["MEDVAULT_REENCRYPT_BACKGROUND"] = "0"
    env["MEDVAULT_RSA_BITS"] = str(rsa_bits)
    return subprocess.Popen([sys.executable, "app.py"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _terminate(proc: subprocess.Popen) -> None:
    try:
        proc.terminate()
        proc.wait(timeout=12)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _bench_mode(
    mode: str,
    port: int,
    runs: int,
    warmup: int,
    rsa_bits: int,
    *,
    live: bool,
    include_writes: bool,
    include_keyops: bool,
) -> dict:
    mode = mode.strip().lower()
    db_path = "" if live else os.path.join(os.getcwd(), f"bench_{mode}.db")
    admin_pw = os.environ.get("MEDVAULT_BENCH_ADMIN_PW", "admin123")

    if not live:
        for p in (db_path, db_path + ".bak"):
            try:
                os.remove(p)
            except FileNotFoundError:
                pass

    proc = None if live else _start_server(mode=mode, port=port, db_path=db_path, rsa_bits=rsa_bits)
    try:
        startup_sec = 0.0 if live else _wait_ready(port)
        results: dict[str, list[Sample]] = {}

        def record(sample: Sample):
            results.setdefault(sample.label, []).append(sample)

        # Benchmark login (fresh cookies each time)
        for i in range(warmup + runs):
            cj = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

            s1, login_html, _ = _http(opener, "GET", _url(port, "/login"))
            csrf = _extract_csrf_token(login_html)
            hdr = {"X-CSRF-Token": csrf} if csrf else {}
            s2, html, _ = _http(
                opener,
                "POST",
                _url(port, "/login"),
                {"hospital_id": "tkh", "email": "admin@tkh.edu.eg", "password": admin_pw},
                extra_headers=hdr,
            )
            if "Invalid" in html or "error-message" in html:
                raise RuntimeError(f"{mode} login failed")

            if i >= warmup:
                record(s1)
                record(s2)

        # Create a stable session for read/write ops
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        _, login_html, _ = _http(opener, "GET", _url(port, "/login"))
        csrf = _extract_csrf_token(login_html)
        hdr = {"X-CSRF-Token": csrf} if csrf else {}
        _, html, _ = _http(
            opener,
            "POST",
            _url(port, "/login"),
            {"hospital_id": "tkh", "email": "admin@tkh.edu.eg", "password": admin_pw},
            extra_headers=hdr,
        )
        if "Invalid" in html or "error-message" in html:
            raise RuntimeError(f"{mode} login failed (setup)")

        # Find a patient for decrypt/read paths.
        # In live mode, prefer using existing data (non-mutating). If none exists and writes are enabled, create one.
        patient_id = None
        _, patients_html, _ = _http(opener, "GET", _url(port, "/patients"))
        patient_id = _extract_any_patient_id(patients_html)
        if (not patient_id) and include_writes:
            _, _, final_url = _http(
                opener,
                "POST",
                _url(port, "/patients/add"),
                {
                    "name": f"Bench Seed {mode.upper()}",
                    "age": "45",
                    "gender": "Male",
                    "blood": "A+",
                    "phone": "01001234567",
                    "address": "12 Nile St, Cairo",
                    "diagnosis": "Hypertension",
                    "ward": "General",
                    "status": "admitted",
                    "notes": "bench seed",
                },
                extra_headers=hdr,
            )
            _, patients_html, _ = _http(opener, "GET", _url(port, "/patients"))
            patient_id = _extract_patient_id(final_url, patients_html)

        # Read-only endpoints
        read_paths = ["/dashboard", "/patients", "/encryption", "/admin/keys"]
        if patient_id:
            read_paths.insert(2, f"/patients/{patient_id}")
        for path in read_paths:
            for i in range(warmup + runs):
                s, _, _ = _http(opener, "GET", _url(port, path))
                if i >= warmup:
                    record(dataclasses.replace(s, label=_normalize_path_label(path)))

        if include_writes:
            # Write: add patient (encryption + db write) - fewer iterations if runs is huge
            # Keep the dataset small so /admin/keys/reencrypt completes quickly and consistently.
            write_runs = min(runs, 10)
            for i in range(warmup + write_runs):
                s, html, final_url = _http(
                    opener,
                    "POST",
                    _url(port, "/patients/add"),
                    {
                        "name": f"Bench Add {mode.upper()} {i}",
                        "age": "45",
                        "gender": "Male",
                        "blood": "A+",
                        "phone": "01001234567",
                        "address": "12 Nile St, Cairo",
                        "diagnosis": "Hypertension",
                        "ward": "General",
                        "status": "admitted",
                        "notes": "bench add",
                    },
                    extra_headers=hdr,
                )
                try:
                    _extract_patient_id(final_url, html)
                except Exception:
                    pass
                if i >= warmup:
                    record(dataclasses.replace(s, label="POST /patients/add"))

        if include_keyops:
            # Key rotation + reencrypt (single-shot)
            if mode == "rsa":
                s, _, _ = _http(
                    opener,
                    "POST",
                    _url(port, "/admin/keys/rotate"),
                    {"purpose": "rsa_wrap", "perm": "patients", "confirm_password": admin_pw},
                    timeout=180,
                    extra_headers=hdr,
                )
            else:
                s, _, _ = _http(
                    opener,
                    "POST",
                    _url(port, "/admin/keys/rotate"),
                    {"purpose": "pqc_kem", "perm": "patients", "kem": "ml_kem_768", "confirm_password": admin_pw},
                    timeout=180,
                    extra_headers=hdr,
                )
            record(dataclasses.replace(s, label="POST /admin/keys/rotate"))
            s, _, _ = _http(
                opener,
                "POST",
                _url(port, "/admin/keys/reencrypt"),
                {"confirm_password": admin_pw},
                timeout=240,
                extra_headers=hdr,
            )
            record(dataclasses.replace(s, label="POST /admin/keys/reencrypt"))

        summary = {k: _summarize(v) for k, v in results.items()}
        return {
            "mode": mode,
            "port": port,
            "rsa_bits": rsa_bits if mode == "rsa" else None,
            "startup_ms": startup_sec * 1000,
            "db": (_sqlite_stats(db_path) if (not live) else {"db_exists": None}),
            "ops": summary,
            "live": bool(live),
        }
    finally:
        if proc is not None:
            _terminate(proc)


def _print_table(pqc: dict, rsa: dict) -> None:
    all_ops = sorted(set(pqc["ops"].keys()) | set(rsa["ops"].keys()))
    header = f"{'op':40} | {'pqc mean(ms)':>12} {'pqc p95':>10} | {'rsa mean(ms)':>12} {'rsa p95':>10} | {'pqc/rsa':>8}"
    print(header)
    print("-" * len(header))
    for op in all_ops:
        p = pqc["ops"].get(op)
        r = rsa["ops"].get(op)
        p_mean = p["mean_ms"] if p else 0.0
        p_p95 = p["p95_ms"] if p else 0.0
        r_mean = r["mean_ms"] if r else 0.0
        r_p95 = r["p95_ms"] if r else 0.0
        ratio = (p_mean / r_mean) if (r_mean and p_mean) else 0.0
        print(f"{op[:40]:40} | {p_mean:12.2f} {p_p95:10.2f} | {r_mean:12.2f} {r_p95:10.2f} | {ratio:8.2f}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Benchmark MedVault PQC vs RSA web flows (localhost).")
    ap.add_argument("--runs", type=int, default=20, help="Measured iterations per operation (default: 20)")
    ap.add_argument("--warmup", type=int, default=3, help="Warmup iterations per operation (default: 3)")
    ap.add_argument("--pqc-port", type=int, default=5010)
    ap.add_argument("--rsa-port", type=int, default=5011)
    ap.add_argument("--rsa-bits", type=int, default=3072, help="RSA bits for RSA mode (default: 3072)")
    ap.add_argument("--out", type=str, default="", help="Optional JSON output path")
    ap.add_argument("--live", action="store_true", help="Benchmark already-running sites (do not start/stop servers).")
    ap.add_argument("--watch", action="store_true", help="Continuously re-run and overwrite the output JSON.")
    ap.add_argument("--every-sec", type=float, default=10.0, help="When --watch, rerun every N seconds (default: 10).")
    ap.add_argument("--include-writes", action="store_true", help="Include POST /patients/add (mutates DB).")
    ap.add_argument("--include-keyops", action="store_true", help="Include key rotation + reencrypt (mutates DB; can be slow).")
    args = ap.parse_args()

    out_path = args.out.strip() or os.path.join(os.getcwd(), "benchmark_results.json")

    def _run_once() -> dict:
        pqc = _bench_mode(
            "pqc",
            port=args.pqc_port,
            runs=args.runs,
            warmup=args.warmup,
            rsa_bits=args.rsa_bits,
            live=bool(args.live),
            include_writes=bool(args.include_writes),
            include_keyops=bool(args.include_keyops),
        )
        rsa = _bench_mode(
            "rsa",
            port=args.rsa_port,
            runs=args.runs,
            warmup=args.warmup,
            rsa_bits=args.rsa_bits,
            live=bool(args.live),
            include_writes=bool(args.include_writes),
            include_keyops=bool(args.include_keyops),
        )
        out = {"pqc": pqc, "rsa": rsa, "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False, indent=2)
        return out

    if args.watch:
        print(f"Watching (every {args.every_sec}s). Writing: {out_path}")
        while True:
            t0 = time.perf_counter()
            out = _run_once()
            pqc_ms = (out.get('pqc') or {}).get('ops', {}).get('POST /login', {}).get('mean_ms')
            rsa_ms = (out.get('rsa') or {}).get('ops', {}).get('POST /login', {}).get('mean_ms')
            print(f"[{out.get('generated_at')}] login_mean_ms pqc={pqc_ms} rsa={rsa_ms}")
            dt = time.perf_counter() - t0
            time.sleep(max(0.0, float(args.every_sec) - dt))
    else:
        out = _run_once()
        print(f"\nstartup_ms: pqc={out['pqc']['startup_ms']:.1f}  rsa={out['rsa']['startup_ms']:.1f}")
        _print_table(out["pqc"], out["rsa"])
        print(f"\nWrote {out_path}")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
