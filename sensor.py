#!/usr/bin/env python3
"""
AeroWatch Sensor
-----------------
Kernel layer: eBPF (BCC) catches process exec events at the source
(sched_process_exec tracepoint) for lifecycle tracking, then samples
CPU/RSS for tracked PIDs from /proc on a fixed interval and streams
newline-delimited JSON to the Java backend over a TCP socket.

Note on process naming: the eBPF exec event only gives us the kernel's
task_comm, which is hard-capped at 16 characters (TASK_COMM_LEN) - a
kernel constant, not something we can work around from eBPF. For the
human-readable name shown on the dashboard, we instead read the full
argv from /proc/<pid>/cmdline at sample time, which is untruncated.
This is a deliberate two-source design: eBPF gives the lifecycle
event trigger, /proc enriches it with a readable name.

FLEET MODE: every telemetry line is tagged with a "host" field so the
backend can safely route kill commands back to the machine that
reported a given PID (PIDs are only unique per-machine). By default
this is the machine's own hostname; override with --device-name if you
want a friendlier label on the dashboard.

Run with: sudo python3 sensor.py --host <backend-ip> --port 9090
Requires: bcc (apt install bpfcc-tools linux-headers-$(uname -r) python3-bpfcc)
"""

import argparse
import json
import os
import signal
import socket
import time
import threading

from bcc import BPF

BPF_PROGRAM = r"""
#include <linux/sched.h>

BPF_PERF_OUTPUT(exec_events);
BPF_PERF_OUTPUT(fork_events);

struct data_t {
    u32 pid;
    char comm[TASK_COMM_LEN];
};

struct fork_data_t {
    u32 parent_pid;
    u32 child_pid;
    char comm[TASK_COMM_LEN]; // parent's comm at fork time - fallback only,
                              // the real name comes from /proc/<pid>/cmdline
                              // once the child is actually sampled
};

TRACEPOINT_PROBE(sched, sched_process_exec) {
    struct data_t data = {};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    exec_events.perf_submit(args, &data, sizeof(data));
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_fork) {
    // Catches children created via fork() that never call execve() -
    // e.g. stress-ng's worker processes. Without this, our exec-only
    // hook is blind to memory/CPU load that actually happens in a
    // forked child, not the parent. Tradeoff: this tracepoint fires on
    // every fork system-wide (shells, cron, ssh sessions, etc.), not
    // just the ones we care about - so this does increase event volume
    // compared to exec-only tracking. We accept that here because
    // correctness (catching the real workload) matters more than
    // event-count minimalism for this specific gap.
    struct fork_data_t data = {};
    data.parent_pid = args->parent_pid;
    data.child_pid = args->child_pid;
    // NOTE: this kernel's sched_process_fork tracepoint format does not
    // expose a usable child_comm field directly (verified: BCC compile
    // fails referencing args->child_comm on this kernel/arch combo). We
    // don't actually need it - bpf_get_current_comm() here gives us the
    // PARENT's comm (we're still executing in the parent's context at
    // the moment of fork), used only as a placeholder until the child
    // gets its first /proc sample, which supplies the real name.
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    fork_events.perf_submit(args, &data, sizeof(data));
    return 0;
}
"""

tracked_pids = {}   # pid -> last known comm (short, from eBPF, used only as fallback)
tracked_lock = threading.Lock()

MAX_NAME_LEN = 60

# Set once in main() from --device-name (or the machine's own hostname).
# Included in every telemetry line so the backend can route kill commands
# back to the correct machine in fleet mode. Validated client-side against
# the same pattern the backend enforces, so a bad --device-name fails
# fast here instead of silently being dropped by the backend later.
DEVICE_NAME = "unknown"


def handle_exec_event(cpu, data, size):
    event = b["exec_events"].event(data)
    pid = event.pid
    comm = event.comm.decode("utf-8", "replace")
    with tracked_lock:
        tracked_pids[pid] = comm
    print(f"[eBPF] exec: pid={pid} comm={comm}")


def handle_fork_event(cpu, data, size):
    event = b["fork_events"].event(data)
    pid = event.child_pid
    comm = event.comm.decode("utf-8", "replace")  # parent's comm, placeholder only
    with tracked_lock:
        if pid not in tracked_pids:
            tracked_pids[pid] = comm
            print(f"[eBPF] fork: child pid={pid} parent_pid={event.parent_pid} comm={comm}")


def read_full_name(pid, fallback_comm):
    """Full argv from /proc/pid/cmdline, untruncated. Falls back to the
    short eBPF comm (bracketed, ps-style) for kernel threads / zombies
    that have no cmdline."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            raw = f.read()
        if raw:
            parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
            name = " ".join(parts).strip()
            if name:
                return name[:MAX_NAME_LEN]
    except (FileNotFoundError, ProcessLookupError):
        pass
    return f"[{fallback_comm}]"


def read_proc_metrics(pid):
    """Read CPU ticks and RSS (KB) for a pid from /proc. Returns None if gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            raw_stat = f.read().strip()
        # comm (field 2) is parenthesized and may itself contain spaces
        # or ')' characters. Split only after its final closing parenthesis.
        closing_paren = raw_stat.rfind(")")
        if closing_paren < 0:
            return None
        fields = raw_stat[closing_paren + 2:].split()  # starts at field 3 (state)
        # utime/stime are fields 14/15; relative to field 3 these are 11/12.
        utime = int(fields[11])
        stime = int(fields[12])
        with open(f"/proc/{pid}/status") as f:
            status = f.read()
        rss_kb = 0
        for line in status.splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
                break
        return {"cpu_ticks": utime + stime, "rss_kb": rss_kb}
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return None


def sampler_loop(sock, interval_sec):
    hertz = os.sysconf("SC_CLK_TCK")
    prev_ticks = {}
    prev_sample_time = {}  # pid -> wall-clock time of its last sample

    while True:
        time.sleep(interval_sec)
        with tracked_lock:
            pids = list(tracked_pids.items())

        for pid, comm in pids:
            metrics = read_proc_metrics(pid)
            if metrics is None:
                with tracked_lock:
                    tracked_pids.pop(pid, None)
                prev_ticks.pop(pid, None)
                prev_sample_time.pop(pid, None)
                continue

            now = time.time()
            # Use ACTUAL elapsed wall-clock time since this pid's last
            # sample, not the assumed interval_sec constant. time.sleep()
            # doesn't guarantee exact timing - eBPF polling and /proc reads
            # eat into the loop, so real elapsed time can drift below the
            # nominal interval, which was inflating cpu_pct past 100% even
            # for genuinely single-core-bound processes.
            last_time = prev_sample_time.get(pid, now - interval_sec)
            elapsed = max(now - last_time, 0.1)  # floor to avoid div-by-near-zero on rapid re-samples
            prev_sample_time[pid] = now

            delta_ticks = metrics["cpu_ticks"] - prev_ticks.get(pid, metrics["cpu_ticks"])
            prev_ticks[pid] = metrics["cpu_ticks"]
            cpu_pct = round((delta_ticks / hertz) / elapsed * 100, 2)

            full_name = read_full_name(pid, comm)

            payload = {
                "host": DEVICE_NAME,
                "pid": pid,
                "comm": full_name,
                "cpu_pct": cpu_pct,
                "rss_kb": metrics["rss_kb"],
                "ts": now,
            }
            try:
                sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            except (BrokenPipeError, ConnectionResetError):
                print("[sensor] backend connection lost")
                return


def kill_listener_loop(sock):
    """Reads newline-delimited 'KILL <pid>' commands sent by the backend
    on this same TCP connection, and executes the actual local
    termination. This is the receiving half of fleet-mode remediation:
    the backend never kills a PID itself - it only ever dispatches
    host+pid to the sensor that owns that host over this socket, and
    THIS loop is what turns that into a real os.kill() on this machine.

    Without this loop, a dispatched kill command sits unread on the
    socket forever and nothing actually happens to the target process -
    the backend correctly reports "dispatched", but dispatched is not
    the same as executed.
    """
    try:
        sock_file = sock.makefile("r")
    except OSError:
        return
    for line in sock_file:
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] != "KILL":
            print(f"[sensor] ignoring unrecognized command: {line!r}")
            continue
        try:
            pid = int(parts[1])
        except ValueError:
            print(f"[sensor] ignoring KILL with non-numeric pid: {line!r}")
            continue
        # Only allow termination of processes this sensor currently tracks.
        # This is a safety guard, not strong authorization: the TCP ingest
        # channel itself must be protected by a trusted network/VPN in production.
        with tracked_lock:
            is_tracked = pid in tracked_pids
        if pid <= 1 or pid == os.getpid() or not is_tracked:
            print(f"[sensor] KILL rejected for pid={pid} -> not an eligible tracked process")
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            print(f"[sensor] KILL received for pid={pid} -> SIGTERM sent")
        except ProcessLookupError:
            print(f"[sensor] KILL received for pid={pid} -> process already gone")
        except PermissionError:
            print(f"[sensor] KILL received for pid={pid} -> permission denied (sensor not running as root?)")
        except Exception as e:
            print(f"[sensor] KILL received for pid={pid} -> failed: {e}")
    print("[sensor] kill-listener loop ended (backend connection closed)")


def connect_backend(host, port, retry_sec=3):
    while True:
        try:
            sock = socket.create_connection((host, port), timeout=5)
            print(f"[sensor] connected to backend {host}:{port}")
            return sock
        except OSError as e:
            print(f"[sensor] backend unreachable ({e}), retrying in {retry_sec}s")
            time.sleep(retry_sec)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1", help="backend IP/hostname to connect to (not this device's own name)")
    parser.add_argument("--port", type=int, default=9090)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--device-name", default=None,
                         help="label for THIS device shown on the dashboard and used for kill routing "
                              "(defaults to this machine's hostname). Letters, digits, dot, underscore, "
                              "dash only, max 64 chars - must match the backend's validation pattern.")
    args = parser.parse_args()
    if args.port < 1 or args.port > 65535:
        parser.error("--port must be between 1 and 65535")
    if args.interval <= 0:
        parser.error("--interval must be greater than zero")

    global DEVICE_NAME
    DEVICE_NAME = args.device_name or socket.gethostname()
    # Keep this in sync with HOST_PATTERN in AeroWatchBackend.java.
    import re
    if not re.fullmatch(r"[A-Za-z0-9._\-]{1,64}", DEVICE_NAME):
        safe = re.sub(r"[^A-Za-z0-9._-]", "-", DEVICE_NAME)[:64] or "sensor"
        print(f"[sensor] WARNING: device name '{DEVICE_NAME}' isn't backend-safe, using '{safe}' instead")
        DEVICE_NAME = safe
    print(f"[sensor] reporting telemetry as host={DEVICE_NAME}")

    global b
    b = BPF(text=BPF_PROGRAM)
    b["exec_events"].open_perf_buffer(handle_exec_event)
    b["fork_events"].open_perf_buffer(handle_fork_event)
    print("[sensor] eBPF programs attached to sched_process_exec and sched_process_fork")

    sock = connect_backend(args.host, args.port)
    threading.Thread(target=sampler_loop, args=(sock, args.interval), daemon=True).start()
    # Reads on this same socket concurrently with the sampler's writes -
    # safe, since TCP read and write are independent directions on the
    # same connection. This is the piece that makes Kill actually kill.
    threading.Thread(target=kill_listener_loop, args=(sock,), daemon=True).start()

    # Seed with currently running USER-SPACE processes only, so the dashboard
    # isn't empty on cold start. Kernel threads (no /proc/<pid>/cmdline - they
    # have no argv, since they're not launched via execve) are deliberately
    # excluded here. Confirmed via real telemetry output that without this
    # filter, every kworker/ksmd/kswapd/etc. on the box gets tracked - noise
    # that directly contradicts the "filter noise at the kernel boundary"
    # design claim, and clutters the dashboard with irrelevant system internals.
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    has_cmdline = len(f.read()) > 0
                if not has_cmdline:
                    continue  # kernel thread - skip
                with open(f"/proc/{pid}/comm") as f:
                    comm = f.read().strip()
                with tracked_lock:
                    tracked_pids[int(pid)] = comm
            except (FileNotFoundError, ProcessLookupError):
                continue

    try:
        while True:
            b.perf_buffer_poll(timeout=1000)
    except KeyboardInterrupt:
        print("\n[sensor] shutting down")


if __name__ == "__main__":
    main()
