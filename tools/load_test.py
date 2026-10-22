"""SEC-19 — Local-only protected-request load harness, with aggregate evidence.

Credentials stay in memory. No external targets, redirects, automatic retries,
hardware-sensitive pass thresholds or database resets are supported.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookies import SimpleCookie
import ipaddress
import json
import math
import os
from pathlib import Path
import statistics
import sys
from threading import Barrier, Lock
import time
import urllib.error
import urllib.parse
import urllib.request

PROFILES = {
    "normal": {"concurrency": 20, "requests": 500, "think_time": 1.25},
    "overload": {"concurrency": 50, "requests": 1000, "think_time": 0.0},
}
SCENARIOS = {
    "dashboard": (("/voter/", b"<h1>Voter dashboard</h1>"),),
    "mixed": (("/voter/", b"<h1>Voter dashboard</h1>"),
              ("/voter/card", b"<h1>My voter card</h1>"),
              ("/voter/elections/1", b'id="preferential-ballot"')),
}


def local_base_url(value):
    parsed = urllib.parse.urlsplit(value)
    if (parsed.scheme != "http" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or parsed.path not in ("", "/")):
        raise ValueError("Use an HTTP base URL without credentials, path or query")
    host = parsed.hostname
    if host not in {"localhost", "proxy"}:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("Only loopback, private IPv4 or the local proxy service is allowed") from None
        private_ranges = (ipaddress.ip_network("10.0.0.0/8"),
                          ipaddress.ip_network("172.16.0.0/12"),
                          ipaddress.ip_network("192.168.0.0/16"))
        if not address.is_loopback and not any(address in network for network in private_ranges):
            raise ValueError("External load-test targets are forbidden")
    parsed.port  # Validate the port before any network or database operation.
    return value.rstrip("/")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class Response:
    status: int
    elapsed_ms: float
    body: bytes = field(default=b"", repr=False)
    error: str | None = None


class Browser:
    """One independent authenticated client, owned by one load worker."""

    def __init__(self, base_url, cookie=None, timeout=10):
        self.base_url = local_base_url(base_url)
        self.cookie = cookie
        self.timeout = timeout
        # Do not send local benchmark traffic through an environment HTTP proxy.
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path, data=None):
        encoded = urllib.parse.urlencode(data).encode() if data is not None else None
        headers = {"Cookie": f"session={self.cookie}"} if self.cookie else {}
        request = urllib.request.Request(self.base_url + path, data=encoded, headers=headers)
        start = time.perf_counter()
        try:
            try:
                response = self.opener.open(request, timeout=self.timeout)
            except urllib.error.HTTPError as error:
                response = error
            with response:
                body = response.read(1_048_577)
                for header in response.headers.get_all("Set-Cookie", []):
                    cookies = SimpleCookie()
                    cookies.load(header)
                    if "session" in cookies:
                        self.cookie = cookies["session"].value
                oversized = len(body) > 1_048_576
                return Response(response.status, (time.perf_counter() - start) * 1000,
                                body, "oversized_response" if oversized else None)
        except (urllib.error.URLError, TimeoutError, OSError):
            # Never print exception diagnostics containing request/cookie data.
            return Response(0, (time.perf_counter() - start) * 1000, error="transport_error")


def category(response, marker):
    if response.error:
        return "unexpected"
    if response.status == 200:
        return "successful" if marker in response.body else "unexpected"
    if response.status == 429:
        return "throttled" if response.body == b'{"status":"throttled"}' else "unexpected"
    if response.status == 503:
        return "unavailable"
    return "unexpected"  # Includes login redirects, 4xx and unexpected 5xx.


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = math.floor(position)
    high = math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def latency_summary(values):
    if not values:
        return {key: None for key in ("average", "p50", "p95", "maximum")}
    return {"average": round(statistics.mean(values), 3),
            "p50": round(percentile(values, 0.5), 3),
            "p95": round(percentile(values, 0.95), 3),
            "maximum": round(max(values), 3)}


def summarize(samples, elapsed, concurrency, peak):
    categories = Counter(kind for _, kind in samples)
    successful = [response.elapsed_ms for response, kind in samples if kind == "successful"]
    rejected = [response.elapsed_ms for response, kind in samples if kind in {"throttled", "unavailable"}]
    return {
        "total_requests": len(samples), "concurrency": concurrency, "peak_in_flight": peak,
        "successful": categories["successful"], "throttled_429": categories["throttled"],
        "controlled_503": categories["unavailable"], "unexpected": categories["unexpected"],
        "status_counts": dict(sorted(Counter(str(response.status) if response.status else "transport_error"
                                             for response, _ in samples).items())),
        "elapsed_seconds": round(elapsed, 3),
        "requests_per_second": round(len(samples) / elapsed, 3) if elapsed > 0 else None,
        "successful_requests_per_second": round(len(successful) / elapsed, 3) if elapsed > 0 else None,
        "latency_ms": latency_summary([response.elapsed_ms for response, _ in samples]),
        "successful_latency_ms": latency_summary(successful),
        "rejected_latency_ms": latency_summary(rejected),
    }


def run_workload(clients, request_count, scenario, think_time):
    concurrency = len(clients)
    if not clients or request_count < concurrency or scenario not in SCENARIOS:
        raise ValueError("Require a known scenario and at least one request per client")
    if not math.isfinite(think_time) or think_time < 0:
        raise ValueError("Think time must be finite and nonnegative")
    barrier = Barrier(concurrency, timeout=30)
    guard = Lock()
    activity = {"current": 0, "peak": 0}
    count, remainder = divmod(request_count, concurrency)

    def worker(index, client):
        results = []
        total = count + (index < remainder)
        barrier.wait()
        for sequence in range(total):
            path, marker = SCENARIOS[scenario][sequence % len(SCENARIOS[scenario])]
            with guard:
                activity["current"] += 1
                activity["peak"] = max(activity["peak"], activity["current"])
            try:
                response = client.request(path)
            finally:
                with guard:
                    activity["current"] -= 1
            results.append((response, category(response, marker)))
            if think_time and sequence + 1 < total:
                time.sleep(think_time)
        return results

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(worker, index, client) for index, client in enumerate(clients)]
        samples = [sample for future in futures for sample in future.result()]
    return summarize(samples, time.perf_counter() - start, concurrency, activity["peak"])


def profile_passes(profile, metrics):
    if metrics["unexpected"] or not metrics["successful"]:
        return False
    if profile == "normal":
        return metrics["successful"] == metrics["total_requests"]
    return metrics["throttled_429"] > 0


def parser():
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument("--profile", choices=PROFILES, required=True)
    command.add_argument("--base-url", default="http://proxy:5056")
    command.add_argument("--scenario", choices=SCENARIOS, default="mixed")
    command.add_argument("--concurrency", type=int)
    command.add_argument("--requests", type=int)
    command.add_argument("--think-time", type=float)
    command.add_argument("--timeout", type=float, default=10)
    command.add_argument("--output", type=Path)
    return command


def main(argv=None):
    command = parser()
    args = command.parse_args(argv)
    defaults = PROFILES[args.profile]
    concurrency = args.concurrency if args.concurrency is not None else defaults["concurrency"]
    requests = args.requests if args.requests is not None else defaults["requests"]
    think_time = args.think_time if args.think_time is not None else defaults["think_time"]
    try:
        base_url = local_base_url(args.base_url)
        if concurrency <= 0 or requests < concurrency:
            raise ValueError("Requests must be at least the positive client count")
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ValueError("Timeout must be finite and positive")
        if not math.isfinite(think_time) or think_time < 0:
            raise ValueError("Think time must be finite and nonnegative")
    except ValueError as error:
        command.error(str(error))
    if os.environ.get("EVP_DISPOSABLE_LOAD") != "1":
        command.error("Use the disposable docker/compose.sec19-load.yaml stack")

    # Import database/application tooling only after rejecting unsafe targets.
    from .load_fixtures import LoadFixture
    fixture = None
    metrics = None
    phase = "setup"
    try:
        print(f"Preparing {concurrency} independent synthetic clients; setup is outside timing.", file=sys.stderr)
        fixture = LoadFixture(concurrency, base_url, args.timeout)
        fixture.seed_committed_vote()
        before = fixture.snapshot()
        pre_health = fixture.health()
        if not all(pre_health.values()):
            raise RuntimeError("pre_load_health")
        phase = "load"
        metrics = run_workload(fixture.clients, requests, args.scenario, think_time)
        # Default proxy burst=40 at 20r/s drains in 2s. This unmeasured recovery
        # pause permits meaningful usability checks without retrying any ballot.
        time.sleep(3)
        phase = "post_load_verification"
        preserved = fixture.snapshot() == before
        post_health = fixture.health()
        verification = fixture.verify_ballots()
        usable = fixture.confirm_fresh_vote()
        final = fixture.verify_ballots()
        passed = (profile_passes(args.profile, metrics) and preserved
                  and all(post_health.values()) and usable
                  and final["votes"] == verification["votes"] + 1)
        report = {
            "profile": args.profile, "scenario": args.scenario, "base_url": base_url,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "think_time_seconds": think_time, "request_timeout_seconds": args.timeout,
            "metrics": metrics,
            "validation": {"pre_health": pre_health, "post_health": post_health,
                           "protected_state_preserved_during_load": preserved,
                           "before_post_load_vote": verification,
                           "fresh_distinct_voter_can_vote_after_load": usable,
                           "after_post_load_vote": final},
            "runtime": fixture.runtime(), "passed": passed,
        }
        encoded = json.dumps(report, indent=2, sort_keys=True)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(encoded + "\n")
        print(encoded)
        return 0 if passed else 1
    except Exception as error:
        # No traceback/exception strings: they can contain request/fixture data.
        failed = json.dumps({"passed": False, "phase": phase,
                             "error_type": type(error).__name__, "metrics": metrics}, indent=2)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(failed + "\n")
        print(failed, file=sys.stderr)
        return 1
    finally:
        if fixture is not None:
            fixture.close()


if __name__ == "__main__":
    raise SystemExit(main())
