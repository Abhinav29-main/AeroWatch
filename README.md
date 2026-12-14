# AeroWatch — eBPF Process Watchdog for Embedded Linux

A kernel-level process watchdog for embedded Linux. An eBPF sensor detects
process lifecycle events and sustained resource anomalies (CPU/RSS) in
real time, a zero-framework Java backend explains *why* something was
flagged and safely routes remote termination requests, and a single-page
dashboard shows it all live.

## Architecture

```
Linux Device A                         Dashboard
   │                                        │
eBPF + sensor.py                   authenticated POST /kill
   │  telemetry (TCP, :9090)               │
   ▼                                        ▼
        AeroWatch Backend (Java, :8080)
        - anomaly detection + reason strings
        - fleet state (host|pid keyed)
        - host+PID routing back to the owning sensor
   │
   └─ sends "KILL <pid>" back down the owning sensor's TCP connection
      (the backend never runs kill -9 itself — see Security below)
```

## Repo layout

```
AeroWatchBackend.java   # Java backend (zero framework, JDK 11+)
dashboard.html          # served by the backend at GET /
sensor.py               # Python/eBPF sensor (requires root + BCC)
README.md               # this file
```

## Requirements

- **Backend**: JDK 11+ (only `java`/`javac`, no build tool needed)
- **Sensor**: Python 3, BCC (`apt install bpfcc-tools linux-headers-$(uname -r) python3-bpfcc`),
  and root (eBPF attach is a privileged operation). Tested on ARM64 and x86_64 Ubuntu.
- **Dashboard**: any modern browser. No build step — it's plain HTML/JS
  loaded from CDNs (Tailwind, Chart.js, Lucide).

## Keeping your own deployment safe on GitHub

This repo is designed to be public-safe out of the box: there is **no
hard-coded IP, hostname, or token anywhere in the source**. Before you
push your own copy, double-check:

- **API token** — never commit a real token. Set `AEROWATCH_API_TOKEN` as
  an environment variable (or in a local `.env` you `.gitignore`) on the
  machine that runs the backend. If you forget to set it, the backend
  generates a random one at startup and prints it once to the console —
  it still works for a demo, but nobody reading your repo gets a usable
  credential for free.
- **VPS / device IP addresses** — the dashboard's "backend" field and the
  sensor's `--host` default to `localhost` / `127.0.0.1`. Don't bake your
  real public IP into `dashboard.html` or into any committed docs/slides —
  type it into the dashboard's backend field at demo time instead, or pass
  it as a `--host` flag to the sensor.
- **`.gitignore`** — suggested minimum:

  ```
  *.class
  .env
  *.log
  __pycache__/
  ```

## Security model (read this before your "how secure is this" question)

This is a **hackathon prototype**, and it's honest about that:

- The `Authorization: Bearer <token>` check is pre-shared-token auth, not
  mutual TLS or per-device identity. Anyone with the token can dispatch a
  kill to any host the backend currently has a live sensor connection
  for.
- There is **no TLS** on either the ingest port or the HTTP port. On a
  real network, add a reverse proxy (nginx/Caddy) with TLS in front of
  port 8080, and treat port 9090 as internal/VPN-only.
- Host identity is **format-validated only** (`[A-Za-z0-9._-]{1,64}`) —
  it stops obviously malformed or injection-shaped input, but a
  compromised sensor could still claim any hostname that matches the
  pattern. There's no cryptographic proof a given TCP connection really
  is the device it claims to be.
- The backend **never runs `kill -9` locally**. It only ever routes a
  `host + pid` pair to the TCP connection registered for that host; the
  sensor on that specific machine executes the OS-level kill. This
  matters because PIDs are only unique per-machine — a naive local kill
  by raw PID number would be actively dangerous with more than one
  device connected.
- A `POST /kill` response means the command was **dispatched** to the
  sensor, not that the OS has confirmed the process is dead. Actual
  termination is inferred the same way the rest of the dashboard works:
  the process's telemetry simply stops arriving and it's pruned as stale
  within a few poll cycles.

**Production roadmap** (good material for a "what's next" slide, not
implemented here): mTLS between sensors and the backend, authenticated/
enrolled sensors instead of trust-on-first-connect, RBAC for who can
dispatch kills, and signed/attested sensor binaries.

## How to run

```bash
# 1. Backend
javac AeroWatchBackend.java
export AEROWATCH_API_TOKEN="pick-a-real-token-here"   # or skip this and use the printed random one
export AEROWATCH_CPU_THRESHOLD="40"                    # optional, defaults to 40 (percent)
java AeroWatchBackend
# -> ingest on :9090, http (dashboard + API) on :8080

# 2. Sensor — separate terminal, needs root for eBPF
sudo python3 sensor.py --host 127.0.0.1 --port 9090
# optional: --device-name my-device   (defaults to this machine's hostname)

# 3. Dashboard
# open http://<backend-host>:8080 in a browser
# paste the same AEROWATCH_API_TOKEN into the "api token" field
# (only needed to click Kill — viewing telemetry needs no token)
```

### Demo script

1. Start the backend, then the sensor, then open the dashboard.
2. Run something CPU-heavy: `stress-ng --cpu 1`. It appears in the table,
   climbs in CPU%, and flags red after 3 consecutive samples over the
   threshold (~6–8s), with a reason string explaining why. Default
   threshold is 40% total CPU — tuned so a single-threaded burner
   reliably crosses it even on a 2-core VPS; raise it with
   `AEROWATCH_CPU_THRESHOLD` if you're demoing on a beefier box.
3. Click **Kill** → confirm. The dashboard shows "termination requested /
   dispatched" immediately — that's honest phrasing, not a lie about
   instant confirmation. Watch `ps` (or just watch the row) — it
   disappears from the dashboard within a couple of poll cycles once the
   OS actually kills it and telemetry for that PID stops arriving.
4. Let something exit naturally — same disappearance mechanism, no
   special-cased "kill" logic needed for it.

### Multiple devices (fleet mode)

Run `sensor.py` on more than one machine (or twice on one, with different
`--device-name` values), all pointed `--host` at the same backend. Each
row in the dashboard now shows which host reported it, and Kill routes
correctly per host+PID even if two devices happen to report the same PID
number.

## Fixes applied in this revision (for your team / submission notes)

1. `POST /kill` requires `Authorization: Bearer <token>` (or a `token=`
   param for backward compatibility); `GET /` and `GET /telemetry` stay open.
2. Kill is now `POST /kill` (was `GET`); `GET /kill` returns 405.
3. Sensor-writer removal on disconnect is now conditional
   (`sensorWriters.remove(host, thisWriter)`), fixing a reconnect race
   that could silently break kill routing for a host.
4. Host identifiers are validated against `[A-Za-z0-9._-]{1,64}` before
   being trusted; invalid telemetry lines are dropped, not stored.
5. Kill responses report `dispatched` + `status` (e.g.
   `TERMINATION_REQUESTED`), never a false `killed: true`.
6. Actual termination is still confirmed only via telemetry going stale —
   a lightweight optional `pendingTerminations` map tracks request
   timestamps for future UI use.
7. CPU/RSS anomaly logic is unchanged (verified: current sample still
   counts toward its own 3-sample streak). CPU threshold is now
   configurable via `AEROWATCH_CPU_THRESHOLD` and defaults to 40% instead
   of 80% — 80% total CPU is unreachable for a single-threaded demo load
   on a 2-core box, which would have made the anomaly demo silently fail.
8. Backend never kills a raw local PID — always routes host+pid to the
   owning sensor. Unchanged, now called out explicitly in comments.
9. Malformed/truncated HTTP requests (bad method, missing path, bad
   Content-Length, missing/garbage host or pid) are handled defensively
   and never crash the HTTP server thread.
10. HTTP responses now use correct reason phrases (`400 Bad Request`,
    `401 Unauthorized`, etc.), not always `<code> OK`.
11. Dashboard updated: POST + Authorization header for kill, a Host
    column, an API-token input field, and status-aware event log text
    ("dispatched" language instead of claiming instant "killed" fact).
12. Zero-framework design preserved — no new dependencies.
13. Added targeted helper methods (`isAuthenticated`, `parseParams`,
    `reasonPhrase`, `isValidHost`) rather than restructuring the file.
14. No claims made anywhere in code/docs about cryptographic identity,
    TLS, RBAC, or tamper-proof logging — see Security model above.

Sensor-side changes beyond the backend spec:

- `sensor.py` now sends a `host` field (defaulting to the machine's real
  hostname, overridable with `--device-name`) with every telemetry line,
  since fleet-mode kill routing depends on it and the original sensor
  didn't send one.
- `sensor.py` now actually **reads** from the backend socket. The
  original sensor only ever wrote telemetry — the backend could dispatch
  `KILL <pid>` all day and nothing would happen, because nothing on the
  sensor side was listening. There's now a dedicated `kill_listener_loop`
  thread that reads newline-delimited `KILL <pid>` commands off the same
  TCP connection and calls `os.kill(pid, signal.SIGTERM)` locally after checking that the PID is tracked and is not PID 1 or the sensor itself. This
  was the one gap that would have made the live demo's "kill" step
  silently do nothing — fixed now.
