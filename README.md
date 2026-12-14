# AeroWatch

**A Linux process monitor that watches what is running, spots unusual resource usage, and gives you a live dashboard to investigate it.**

AeroWatch is a learning-focused systems project built around three pieces:

- **Python + eBPF** to notice process activity and collect CPU and memory information.
- **Java** to receive telemetry, keep track of processes across connected machines, and flag resource anomalies.
- **A browser dashboard** to view the data and request process termination through the sensor running on the relevant machine.

The project started as an exploration of how kernel events, operating-system metrics, networking, backend logic and a frontend can work together in one system.

> **Project status:** prototype / learning project. It is useful for demonstrations and experimentation, but it is not a production endpoint-security or fleet-management product. Read [Limitations and security](#limitations-and-security) before exposing it to a network.

## What it does

- Watches process execution and fork events using Linux kernel tracepoints through eBPF.
- Samples CPU time and resident memory (RSS) from the Linux `/proc` filesystem.
- Streams measurements to a Java backend over TCP using newline-delimited JSON.
- Tracks processes using a `host + PID` identity, since PIDs are only unique on an individual machine.
- Flags sustained CPU usage and high memory usage using configurable thresholds.
- Shows process information, resource usage, and anomaly status in a browser dashboard.
- Routes a termination request back to the sensor that reported the process. The sensor checks that the PID is tracked and requests `SIGTERM` locally.

## How the pieces fit together

```text
  Linux machine(s)
  ┌─────────────────────────────┐
  │ Python sensor               │
  │                             │
  │ eBPF process events         │
  │ /proc CPU + memory samples  │
  └──────────────┬──────────────┘
                 │ TCP :9090
                 │ newline-delimited JSON
                 ▼
  ┌─────────────────────────────┐
  │ Java backend                │
  │                             │
  │ telemetry ingestion         │
  │ process/fleet state         │
  │ anomaly detection           │
  │ termination request routing │
  └──────────────┬──────────────┘
                 │ HTTP :8080
                 ▼
  ┌─────────────────────────────┐
  │ Browser dashboard           │
  │                             │
  │ process table + CPU chart   │
  │ anomaly indicators          │
  │ termination controls        │
  └─────────────────────────────┘
```

The backend does not use its own operating-system PID namespace to terminate a remote process. It sends a command over the TCP connection belonging to the sensor that registered the host. That sensor performs the local operating-system call.

## Repository layout

| File | Purpose |
|---|---|
| `sensor.py` | eBPF event handling, `/proc` sampling and sensor-to-backend communication |
| `AeroWatchBackend.java` | TCP ingestion, process tracking, anomaly analysis and HTTP endpoints |
| `dashboard.html` | Browser-based monitoring dashboard |
| `README.md` | Setup, architecture and project notes |

## Requirements

### Backend

- JDK 11 or newer
- `javac` and `java`

### Sensor

- Linux
- Python 3
- BCC Python bindings and compatible kernel headers
- Permissions to load/attach eBPF programs (typically run with `sudo`)

On Ubuntu, the package names commonly used are:

```bash
sudo apt update
sudo apt install python3 python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
```

BCC package names and kernel support vary by Linux distribution and version. The sensor is Linux-specific; it will not run as-is on Windows or macOS.

### Dashboard

A modern browser. There is no frontend build step. The page loads its UI libraries from CDNs, so the browser needs network access to those CDN hosts.

## Run it locally

Open three terminals on a Linux machine.

### 1. Start the backend

From the repository directory:

```bash
javac AeroWatchBackend.java
java AeroWatchBackend
```

The backend listens for sensor telemetry on TCP port `9090` and serves the dashboard/API on HTTP port `8080`.

For a demo, the backend can generate a temporary API token if one is not configured. Check the backend startup output and use the displayed token for the dashboard's termination control.

You can set your own token before starting the backend:

```bash
export AEROWATCH_API_TOKEN="replace-with-a-local-demo-token"
java AeroWatchBackend
```

Optional CPU threshold:

```bash
export AEROWATCH_CPU_THRESHOLD="40"
```

The default CPU threshold is 40 percent. The backend's anomaly logic also checks memory usage; see the constants/configuration in `AeroWatchBackend.java` for the current implementation.

### 2. Start the sensor

In another terminal:

```bash
sudo python3 sensor.py --host 127.0.0.1 --port 9090
```

Optional arguments:

- `--host`: address of the machine running the Java backend.
- `--port`: backend ingestion port (default `9090`).
- `--interval`: sampling interval in seconds (default `2.0`).
- `--device-name`: friendly label for this sensor. By default, the machine hostname is used.

Example:

```bash
sudo python3 sensor.py --host 192.168.1.20 --port 9090 --device-name dev-machine
```

### 3. Open the dashboard

Visit:

```text
http://localhost:8080
```

Enter the backend API token in the dashboard if you want to use the termination control. Viewing telemetry does not require that token in the current prototype.

## Try a simple demo

On Linux, install `stress-ng` if it is not already available:

```bash
sudo apt install stress-ng
```

Then run a short CPU workload:

```bash
stress-ng --cpu 1 --timeout 30s
```

Watch the dashboard for the process and its CPU usage. A sustained high-CPU workload should eventually be marked as an anomaly according to the configured threshold and consecutive-sample logic.

For a termination demonstration, use only a disposable test process that you started yourself. The dashboard requests termination; the sensor checks the PID and sends `SIGTERM`. A successful dispatch response is not the same as confirmed process exit.

## Multiple machines (fleet mode)

To monitor more than one Linux machine:

1. Run the Java backend on a machine reachable by the sensors.
2. Start `sensor.py` on each Linux machine.
3. Point each sensor's `--host` argument at the backend machine.
4. Give each sensor a distinct `--device-name` if hostnames are not already unique.

The backend identifies a process by `host|pid`. This avoids treating the same numeric PID on two different machines as the same process.

For a real multi-machine deployment, put the sensor traffic on a trusted private network or VPN. Do not expose the current raw TCP sensor port to the public internet.

## Design choices

**Why eBPF?** It lets the sensor observe selected kernel events through tracepoints, rather than discovering every new process only by repeatedly scanning the process list.

**Why read `/proc` as well?** The event hook tells the sensor when a process appears. The proc filesystem provides the resource measurements and fuller command information needed by the dashboard.

**Why Java sockets without a framework?** This keeps the networking path visible and makes the project a practical exercise in TCP connections, request handling and concurrency.

**Why use `host|pid`?** A PID is local to a machine. Adding the host identity makes the key usable across multiple connected machines.

## Limitations and security

AeroWatch is a prototype. A few important limitations are intentional and should be understood:

- **No transport encryption:** the current sensor TCP connection and HTTP service do not provide TLS. Keep them on localhost or a trusted private network for experimentation.
- **Prototype authentication:** the dashboard termination endpoint uses a shared API token. This is not a full user, device or role-based identity system.
- **Host identity is not cryptographically verified:** the backend validates the host label's format and binds a connection to the first host it reports, but this does not prove the machine's identity.
- **Termination is a request, not a guarantee:** the sensor uses `SIGTERM` for an eligible tracked PID. The backend reports dispatch; the current protocol does not provide a definitive OS-level completion acknowledgement.
- **PID reuse is still a concern:** a PID can exit and later be reused. A production design should identify a process using a stronger identity, such as PID plus process start time, and verify it immediately before acting.
- **Linux/BCC dependency:** sensor functionality depends on Linux kernel features, BCC and appropriate permissions.
- **Not a replacement for established monitoring/security tools:** the goal is to learn and demonstrate the architecture, not to claim production-grade protection.

### Possible next steps

- Authenticate and enrol sensors individually.
- Add TLS/mTLS for sensor and dashboard traffic.
- Use a structured JSON library and stricter input validation.
- Add explicit command IDs and termination acknowledgements.
- Track process start time to reduce PID-reuse risk.
- Add bounded connection handling, timeouts and graceful shutdown.
- Add automated tests for parsing, anomaly rules and host/PID routing.

## Troubleshooting

**The sensor cannot import BCC**

Install the BCC Python package for your distribution and check that your kernel headers match the running kernel.

**The sensor cannot attach its eBPF programs**

Confirm that you are running on a supported Linux kernel with the required permissions and BCC support.

**The dashboard says the backend is unreachable**

Make sure the Java backend is running, the dashboard URL points to the correct machine, and port `8080` is reachable.

**No processes appear**

Check the sensor terminal for connection errors and confirm that it is connected to the backend's port `9090`.

**The CPU anomaly does not appear immediately**

The detector checks sustained usage over multiple samples. A short burst may not meet the configured threshold or consecutive-sample requirement.

---

## A note

AeroWatch is a hands-on project about connecting Linux internals with backend systems and a usable interface. The most valuable part of building it has been learning how the individual pieces behave, where they can fail, and how to make their boundaries clearer.
