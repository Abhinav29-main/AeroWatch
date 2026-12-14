import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;

/**
 * AeroWatch Analytical Engine
 * ----------------------------
 * Zero-framework Java backend. Two raw ServerSockets:
 *   - INGEST_PORT (9090): sensor(s) stream newline-delimited JSON telemetry.
 *       Multiple sensors (multiple devices) can connect simultaneously -
 *       this is FLEET MODE. Each telemetry line is tagged with the sending
 *       device's hostname.
 *   - HTTP_PORT   (8080): dashboard is served AND polled from here
 *       GET  /                     -> serves dashboard.html
 *       GET  /telemetry            -> JSON array of current process metrics, fleet-wide
 *       POST /kill                 -> routes a kill command back to device H (auth required)
 *
 * FLEET-MODE SAFETY NOTE: this backend does NOT run "kill -9" on its own
 * OS by raw PID number. PID numbers are only unique per-machine, so a
 * naive local kill by PID would be actively dangerous with more than one
 * device connected - PID 1234 on device A and PID 1234 on device B are
 * different, unrelated processes, and a raw local kill could hit the
 * wrong one. Instead, every kill request is dispatched down the TCP
 * socket belonging to the specific device that reported that PID, and
 * that device's sensor executes the kill locally on its own OS. This is
 * correct even for the single-device case (sensor on the same VPS,
 * connected via loopback) - the round trip is sub-millisecond on
 * localhost, so demo behavior is unchanged, but the mechanism is now
 * safe to scale to a real fleet.
 *
 * No Spring, no servlet container, no external JSON library.
 *
 * Compile:  javac AeroWatchBackend.java
 * Run:      java AeroWatchBackend
 * Then open http://<this-host>:8080 in a browser - dashboard.html
 * must be in the same directory this is run from.
 */
public class AeroWatchBackend {

    static final int INGEST_PORT = 9090;
    static final int HTTP_PORT = 8080;
    static final String DASHBOARD_FILE = "dashboard.html";

    // sustained-anomaly thresholds - tune these for your VPS's actual specs.
    // Configurable via env var because "80%" assumes a lot of cores: a
    // single-threaded burner on a 2-core box only ever shows ~50% total
    // CPU, so on small VPS instances 80% can be literally unreachable by
    // a single-thread demo load. Default lowered to something that fires
    // reliably on a typical 1-2 core hackathon VPS; override with
    // AEROWATCH_CPU_THRESHOLD if your box has more cores.
    static final double CPU_ANOMALY_PCT = resolveDoubleEnv("AEROWATCH_CPU_THRESHOLD", 40.0);
    static final int RSS_ANOMALY_KB = 300_000; // 300MB
    static final int SUSTAINED_SAMPLES_REQUIRED = 3;
    static final double STALE_SECONDS = 8.0; // ~4 missed 2s samples = treat as exited

    // SECURITY: API token authentication.
    // Prototype pre-shared-token auth, NOT production-grade auth. There is
    // no cryptographic device identity, no TLS, and no RBAC here - see the
    // "SECURITY HONESTY" note in the README for what a real deployment
    // would need (mTLS, authenticated sensors, TLS, RBAC, signed
    // components, policy-based remediation).
    //
    // The token is read ONLY from the environment. Nothing is hard-coded
    // here for a reason: this file is going on GitHub. If you don't set
    // AEROWATCH_API_TOKEN, a random token is generated at startup and
    // printed once to the server console (never logged again, never
    // echoed in any HTTP response) so the demo still works but nobody
    // reading the source or the repo gets a working credential for free.
    static final String API_TOKEN = resolveApiToken();

    // host must be a short, plain identifier - see FIX 4. This is input
    // validation only, NOT cryptographic device identity.
    static final Pattern HOST_PATTERN = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    // key = "host|pid" composite string, so PID numbers from different
    // devices never collide with each other in this map.
    static final ConcurrentHashMap<String, ProcessMetrics> processes = new ConcurrentHashMap<>();

    // host -> the PrintWriter for that device's live sensor connection,
    // so a kill command can be routed back to the exact device that
    // reported the target PID.
    static final ConcurrentHashMap<String, PrintWriter> sensorWriters = new ConcurrentHashMap<>();

    // VERIFICATION: termination is confirmed through telemetry, not by this
    // map. This is just a lightweight, optional record of what's been
    // REQUESTED, so the backend (or a future dashboard feature) can show
    // "termination requested at HH:MM:SS" rather than nothing at all.
    // key = "host|pid" -> request timestamp (epoch millis).
    static final ConcurrentHashMap<String, Long> pendingTerminations = new ConcurrentHashMap<>();

    static String key(String host, int pid) {
        return host + "|" + pid;
    }

    static double resolveDoubleEnv(String name, double fallback) {
        String raw = System.getenv(name);
        if (raw == null || raw.isBlank()) return fallback;
        try {
            return Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            System.out.println("[backend] WARNING: " + name + "=\"" + raw + "\" isn't a valid number, using default " + fallback);
            return fallback;
        }
    }

    static String resolveApiToken() {
        String fromEnv = System.getenv("AEROWATCH_API_TOKEN");
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv;
        }
        // No token configured - generate a random one per run so the demo
        // still works, but nothing usable is baked into the source.
        String generated = UUID.randomUUID().toString();
        System.out.println("[backend] WARNING: AEROWATCH_API_TOKEN not set in environment.");
        System.out.println("[backend] Generated a random token for THIS RUN ONLY:");
        System.out.println("[backend]   " + generated);
        System.out.println("[backend] Set AEROWATCH_API_TOKEN yourself for a stable token across restarts.");
        return generated;
    }

    public static void main(String[] args) throws IOException {
        new Thread(AeroWatchBackend::runIngestServer, "ingest-server").start();
        new Thread(AeroWatchBackend::runHttpServer, "http-server").start();
        System.out.println("[backend] AeroWatch analytical engine started (fleet mode).");
        System.out.println("[backend] ingest on :" + INGEST_PORT + "  http on :" + HTTP_PORT);
        if (!Files.exists(Paths.get(DASHBOARD_FILE))) {
            System.out.println("[backend] WARNING: " + DASHBOARD_FILE + " not found in working directory — GET / will 404 until it's placed here.");
        }
    }

    // ---------- Sensor ingestion ----------

    static void runIngestServer() {
        try (ServerSocket server = new ServerSocket(INGEST_PORT)) {
            while (true) {
                Socket client = server.accept();
                System.out.println("[backend] sensor connected: " + client.getInetAddress());
                new Thread(() -> handleSensor(client)).start();
            }
        } catch (IOException e) {
            System.err.println("[backend] ingest server error: " + e.getMessage());
        }
    }

    static void handleSensor(Socket client) {
        String registeredHost = null;
        PrintWriter registeredWriter = null;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(client.getInputStream()))) {
            PrintWriter writer = new PrintWriter(new OutputStreamWriter(client.getOutputStream()), true);
            String line;
            while ((line = reader.readLine()) != null) {
                ProcessMetrics m = ProcessMetrics.fromJsonLine(line);
                if (m == null) continue;

                // FIX 4: validate host identity before trusting anything about it.
                if (!isValidHost(m.host)) {
                    System.out.println("[backend] rejected telemetry line: invalid host=" + m.host);
                    continue;
                }

                if (registeredHost == null) {
                    registeredHost = m.host;
                    registeredWriter = writer;
                    sensorWriters.put(registeredHost, writer);
                    System.out.println("[backend] registered sensor for host=" + registeredHost);
                } else if (!registeredHost.equals(m.host)) {
                    // A TCP sensor connection is bound to the first host identity
                    // it reports. Do not let one connection inject telemetry for
                    // another host and corrupt fleet routing/state.
                    System.out.println("[backend] rejected host change on sensor connection: registered="
                            + registeredHost + " reported=" + m.host);
                    continue;
                }
                if (m.pid <= 0 || !Double.isFinite(m.cpuPct) || m.cpuPct < 0
                        || m.cpuPct > 10000 || m.rssKb < 0 || !Double.isFinite(m.ts)) {
                    System.out.println("[backend] rejected invalid metrics from host=" + registeredHost);
                    continue;
                }
                evaluateAnomaly(m);
                processes.put(key(m.host, m.pid), m);
                // Telemetry is still arriving for this pid, so any pending
                // termination request for it hasn't been confirmed by an
                // absence yet - leave it as-is; it'll be cleared naturally
                // once the process actually stops reporting (see telemetryJson()).
            }
        } catch (IOException e) {
            System.out.println("[backend] sensor disconnected: " + e.getMessage());
        } finally {
            // CONCURRENCY: conditional removal. Only remove the host->writer
            // mapping if it still points at THIS exact writer. Without this,
            // a fast reconnect under the same host name can race: the new
            // sensor's writer gets inserted, then the OLD connection's
            // cleanup runs an unconditional remove() and deletes the NEW
            // writer, silently breaking kill routing for that host until
            // the next reconnect.
            if (registeredHost != null && registeredWriter != null) {
                boolean removed = sensorWriters.remove(registeredHost, registeredWriter);
                if (removed) {
                    System.out.println("[backend] sensor for host=" + registeredHost + " disconnected, removed from routing table");
                } else {
                    System.out.println("[backend] sensor for host=" + registeredHost + " disconnected, but a newer connection already replaced it - routing table left untouched");
                }
            }
        }
    }

    static boolean isValidHost(String host) {
        return host != null && HOST_PATTERN.matcher(host).matches();
    }

    static void evaluateAnomaly(ProcessMetrics m) {
        ProcessMetrics prev = processes.get(key(m.host, m.pid));
        // streak = count of consecutive samples (INCLUDING this one) at/above threshold.
        // Must check m.cpuPct itself, not just prev's - otherwise the current high
        // sample never counts toward its own streak, requiring one extra sample
        // before flagging (verified via test: was silently requiring 4 samples,
        // not the documented 3).
        int streak = (m.cpuPct >= CPU_ANOMALY_PCT)
                ? (prev != null ? prev.anomalyStreak : 0) + 1
                : 0;
        m.anomalyStreak = streak;

        boolean cpuFlag = m.cpuPct >= CPU_ANOMALY_PCT && streak >= SUSTAINED_SAMPLES_REQUIRED;
        boolean rssFlag = m.rssKb >= RSS_ANOMALY_KB;
        m.isAnomaly = cpuFlag || rssFlag;

        if (cpuFlag && rssFlag) {
            m.reason = String.format("sustained CPU %.0f%% for %d+ samples, and RSS %.0fMB over %dMB threshold",
                    m.cpuPct, SUSTAINED_SAMPLES_REQUIRED, m.rssKb / 1024.0, RSS_ANOMALY_KB / 1024);
        } else if (cpuFlag) {
            m.reason = String.format("sustained CPU %.0f%% for %d+ consecutive samples (threshold %.0f%%)",
                    m.cpuPct, SUSTAINED_SAMPLES_REQUIRED, CPU_ANOMALY_PCT);
        } else if (rssFlag) {
            m.reason = String.format("RSS %.0fMB exceeded %dMB threshold", m.rssKb / 1024.0, RSS_ANOMALY_KB / 1024);
        } else {
            m.reason = "";
        }

        if (m.isAnomaly) {
            System.out.printf("[ANOMALY] host=%s pid=%d comm=%s reason=%s%n", m.host, m.pid, m.comm, m.reason);
        }
    }

    // ---------- Minimal HTTP server for dashboard + telemetry + kill ----------

    static void runHttpServer() {
        try (ServerSocket server = new ServerSocket(HTTP_PORT)) {
            while (true) {
                Socket client = server.accept();
                new Thread(() -> handleHttp(client)).start();
            }
        } catch (IOException e) {
            System.err.println("[backend] http server error: " + e.getMessage());
        }
    }

    // FIX 9: the whole request is now handled defensively - a malformed or
    // truncated request from any client should never take down the HTTP
    // server thread, it should just get a 400 and the connection closes.
    static void handleHttp(Socket client) {
        try (BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));
             OutputStream out = client.getOutputStream()) {

            String requestLine = in.readLine();
            if (requestLine == null || requestLine.isBlank()) {
                return; // client opened and closed without sending anything - nothing to respond to
            }

            String[] requestParts = requestLine.split(" ");
            if (requestParts.length < 2) {
                writeResponse(out, 400, "text/plain", "malformed request line");
                return;
            }
            String method = requestParts[0];
            String rawPath = requestParts[1];

            // Split off the query string once, up front.
            String path = rawPath;
            String query = "";
            int qIdx = rawPath.indexOf('?');
            if (qIdx != -1) {
                path = rawPath.substring(0, qIdx);
                query = rawPath.substring(qIdx + 1);
            }

            // Parse headers (needed for Content-Length and Authorization).
            Map<String, String> headers = new HashMap<>();
            String header;
            while ((header = in.readLine()) != null && !header.isEmpty()) {
                int colon = header.indexOf(':');
                if (colon > 0) {
                    headers.put(header.substring(0, colon).trim().toLowerCase(),
                                header.substring(colon + 1).trim());
                }
            }

            // Read the body, if any, based on Content-Length. Bounded and
            // defensively parsed so a bad/huge/missing header can't wedge
            // or crash this thread.
            String body = "";
            String clHeader = headers.get("content-length");
            if (clHeader != null) {
                try {
                    int contentLength = Integer.parseInt(clHeader.trim());
                    if (contentLength > 0 && contentLength <= 8192) {
                        char[] buf = new char[contentLength];
                        int read = 0;
                        while (read < contentLength) {
                            int n = in.read(buf, read, contentLength - read);
                            if (n == -1) break;
                            read += n;
                        }
                        body = new String(buf, 0, read);
                    }
                } catch (NumberFormatException ignored) {
                    // malformed Content-Length - just treat as no body
                }
            }

            route(method, path, query, body, headers, out);

        } catch (IOException e) {
            // client disconnected mid-request - nothing to do
        } catch (Exception e) {
            // Last-resort catch-all: malformed input of a shape we didn't
            // anticipate should still never crash the server thread.
            try {
                writeResponse(client.getOutputStream(), 400, "text/plain", "bad request");
            } catch (IOException ignored) {
            }
        }
    }

    static void route(String method, String path, String query, String body,
                       Map<String, String> headers, OutputStream out) throws IOException {

        if (method.equals("GET") && (path.equals("/") || path.isEmpty())) {
            serveDashboard(out);

        } else if (method.equals("GET") && path.equals("/telemetry")) {
            writeJsonResponse(out, telemetryJson());

        } else if (path.equals("/kill")) {
            if (!method.equals("POST")) {
                // FIX 2 / FIX 10: kill is a state-changing operation, GET is rejected.
                writeResponse(out, 405, "text/plain", "use POST /kill");
                return;
            }
            handleKillRequest(query, body, headers, out);

        } else {
            writeResponse(out, 404, "text/plain", "not found");
        }
    }

    static void handleKillRequest(String query, String body, Map<String, String> headers, OutputStream out) throws IOException {
        // SECURITY: authenticate before doing anything else state-changing.
        if (!isAuthenticated(headers, query, body)) {
            writeJsonResponse(out, 401,
                "{\"dispatched\":false,\"status\":\"UNAUTHORIZED\"}");
            return;
        }

        // Parameters may arrive in the POST body (preferred) or, for
        // backward compatibility, as query-string parameters.
        Map<String, String> params = parseParams(body);
        if (params.isEmpty()) {
            params = parseParams(query);
        }

        String host = params.get("host");
        String pidStr = params.get("pid");

        if (host == null || !isValidHost(host) || pidStr == null) {
            writeJsonResponse(out, 400,
                "{\"dispatched\":false,\"status\":\"INVALID_REQUEST\"}");
            return;
        }

        int pid;
        try {
            pid = Integer.parseInt(pidStr.trim());
        } catch (NumberFormatException e) {
            writeJsonResponse(out, 400,
                "{\"dispatched\":false,\"status\":\"INVALID_REQUEST\"}");
            return;
        }
        if (pid <= 0) {
            writeJsonResponse(out, 400,
                "{\"dispatched\":false,\"status\":\"INVALID_REQUEST\"}");
            return;
        }

        // SAFETY: host+PID fleet routing. We never touch a local PID here -
        // we only ever look up which sensor owns this host and hand the
        // request off to it. See killProcess() and the class-level comment.
        boolean dispatched = killProcess(host, pid);

        if (!dispatched) {
            // Distinguish "no sensor for this host" (409 - target unreachable)
            // from other failures; both report dispatched:false either way.
            boolean sensorKnown = sensorWriters.containsKey(host);
            int status = sensorKnown ? 409 : 404;
            writeJsonResponse(out, status, String.format(
                "{\"host\":\"%s\",\"pid\":%d,\"dispatched\":false,\"status\":\"NOT_DISPATCHED\"}",
                ProcessMetrics.jsonEscape(host), pid));
            return;
        }

        pendingTerminations.put(key(host, pid), System.currentTimeMillis());

        // FIX 5: report what actually happened - the command was DISPATCHED,
        // not that the OS has confirmed termination. Actual confirmation is
        // inferred later, from telemetry going stale/missing for this pid
        // (see telemetryJson()).
        writeJsonResponse(out, 200, String.format(
            "{\"host\":\"%s\",\"pid\":%d,\"dispatched\":true,\"status\":\"TERMINATION_REQUESTED\"}",
            ProcessMetrics.jsonEscape(host), pid));
    }

    /**
     * SECURITY: API token authentication. Prefers the Authorization: Bearer
     * header; also accepts a token=... parameter (in the body or query
     * string) for backward compatibility with simple clients that can't
     * easily set custom headers. Never logs the supplied token, and no
     * response ever echoes the configured token back.
     */
    static boolean isAuthenticated(Map<String, String> headers, String query, String body) {
        String authHeader = headers.get("authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String supplied = authHeader.substring("Bearer ".length()).trim();
            if (constantTimeEquals(supplied, API_TOKEN)) return true;
        }
        Map<String, String> bodyParams = parseParams(body);
        String tokenFromBody = bodyParams.get("token");
        if (tokenFromBody != null && constantTimeEquals(tokenFromBody, API_TOKEN)) return true;

        Map<String, String> queryParams = parseParams(query);
        String tokenFromQuery = queryParams.get("token");
        return tokenFromQuery != null && constantTimeEquals(tokenFromQuery, API_TOKEN);
    }

    static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        byte[] aBytes = a.getBytes();
        byte[] bBytes = b.getBytes();
        if (aBytes.length != bBytes.length) return false;
        int result = 0;
        for (int i = 0; i < aBytes.length; i++) {
            result |= aBytes[i] ^ bBytes[i];
        }
        return result == 0;
    }

    static void serveDashboard(OutputStream out) throws IOException {
        Path path = Paths.get(DASHBOARD_FILE);
        if (!Files.exists(path)) {
            writeResponse(out, 404, "text/plain",
                    DASHBOARD_FILE + " not found. Place your dashboard HTML file at this path, next to the running backend.");
            return;
        }
        String html = new String(Files.readAllBytes(path), "UTF-8");
        writeResponse(out, 200, "text/html", html);
    }

    static String telemetryJson() {
        double now = System.currentTimeMillis() / 1000.0;
        StringBuilder sb = new StringBuilder("[");
        boolean first = true;
        Iterator<Map.Entry<String, ProcessMetrics>> it = processes.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, ProcessMetrics> entry = it.next();
            ProcessMetrics m = entry.getValue();
            if (now - m.ts > STALE_SECONDS) {
                it.remove(); // process stopped sending telemetry - it exited, prune the ghost row
                // VERIFICATION: this stale-pruning IS the termination confirmation
                // mechanism. If we'd previously dispatched a kill for this
                // host|pid, its disappearance here is the closest thing to
                // proof we have - clear the pending-request record.
                pendingTerminations.remove(entry.getKey());
                continue;
            }
            if (!first) sb.append(",");
            sb.append(m.toJson());
            first = false;
        }
        sb.append("]");
        return sb.toString();
    }

    /** Parses "a=b&c=d" style strings (URL-decoded) from either a query string or a form-encoded body. */
    static Map<String, String> parseParams(String raw) {
        Map<String, String> result = new HashMap<>();
        if (raw == null || raw.isBlank()) return result;
        for (String pair : raw.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k, v;
            if (eq == -1) {
                k = pair;
                v = "";
            } else {
                k = pair.substring(0, eq);
                v = pair.substring(eq + 1);
            }
            try {
                k = java.net.URLDecoder.decode(k, "UTF-8");
                v = java.net.URLDecoder.decode(v, "UTF-8");
            } catch (UnsupportedEncodingException | IllegalArgumentException ignored) {
                // leave as-is if decoding fails on a malformed sequence
            }
            result.put(k, v);
        }
        return result;
    }

    /**
     * SAFETY: host+PID fleet routing. Routes a kill command to the device
     * that owns this (host, pid) - this backend never runs "kill -9"
     * itself. Returns true if the command was successfully DISPATCHED to
     * that device's live sensor connection - NOT that the OS-level kill
     * has been confirmed yet. Confirmation is implicit: within a couple of
     * poll cycles, the killed process simply stops appearing in that
     * device's telemetry and the stale-pruning logic removes its row.
     * This mirrors the project's own event-driven philosophy - we don't
     * block waiting for a synchronous ack, the UI reflects reality as
     * fresh telemetry arrives.
     */
    static boolean killProcess(String host, int pid) {
        if (pid <= 0 || host == null || host.isEmpty()) {
            System.out.println("[backend] kill request rejected: invalid host/pid host=" + host + " pid=" + pid);
            return false;
        }
        PrintWriter writer = sensorWriters.get(host);
        if (writer == null) {
            System.out.println("[backend] kill FAILED: no live sensor connection for host=" + host + " (pid=" + pid + ")");
            return false;
        }
        try {
            synchronized (writer) {
                writer.print("KILL " + pid + "\n");
                writer.flush();
            }
            System.out.println("[backend] kill command dispatched to host=" + host + " for pid=" + pid);
            return true;
        } catch (Exception e) {
            System.out.println("[backend] kill FAILED dispatching to host=" + host + " pid=" + pid + " error=" + e.getMessage());
            return false;
        }
    }

    static void writeJsonResponse(OutputStream out, String json) throws IOException {
        writeResponse(out, 200, "application/json", json);
    }

    static void writeJsonResponse(OutputStream out, int status, String json) throws IOException {
        writeResponse(out, status, "application/json", json);
    }

    // FIX 10: proper reason phrases per status code, instead of always
    // writing "<status> OK".
    static String reasonPhrase(int status) {
        switch (status) {
            case 200: return "OK";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 409: return "Conflict";
            case 500: return "Internal Server Error";
            default: return "Unknown";
        }
    }

    static void writeResponse(OutputStream out, int status, String contentType, String body) throws IOException {
        byte[] bodyBytes = body.getBytes("UTF-8");
        String headers = "HTTP/1.1 " + status + " " + reasonPhrase(status) + "\r\n"
                + "Content-Type: " + contentType + "; charset=utf-8\r\n"
                + "Access-Control-Allow-Origin: *\r\n"
                + "Access-Control-Allow-Headers: Authorization, Content-Type\r\n"
                + "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                + "Cache-Control: no-store, no-cache, must-revalidate\r\n"
                + "Content-Length: " + bodyBytes.length + "\r\n"
                + "Connection: close\r\n\r\n";
        out.write(headers.getBytes("UTF-8"));
        out.write(bodyBytes);
        out.flush();
    }

    // ---------- Telemetry model + hand-rolled flat-JSON parsing ----------

    static class ProcessMetrics {
        String host = "unknown";
        int pid;
        String comm;
        double cpuPct;
        long rssKb;
        double ts;
        int anomalyStreak = 0;
        boolean isAnomaly = false;
        String reason = "";

        String toJson() {
            return String.format(
                "{\"host\":\"%s\",\"pid\":%d,\"comm\":\"%s\",\"cpu_pct\":%.2f,\"rss_kb\":%d,\"ts\":%.3f,\"anomaly\":%b,\"reason\":\"%s\"}",
                jsonEscape(host), pid, jsonEscape(comm), cpuPct, rssKb, ts, isAnomaly, jsonEscape(reason));
        }

        static String jsonEscape(String s) {
            if (s == null) return "";
            return s.replace("\\", "\\\\").replace("\"", "\\\"");
        }

        // Parses the flat JSON object the sensor emits, e.g.:
        // {"host":"device-a","pid":1234,"comm":"stress-ng --cpu 1","cpu_pct":91.2,"rss_kb":40232,"ts":1699999.1}
        // comm may itself be a full command line (spaces, dashes) so we split top-level
        // on commas that are OUTSIDE double quotes, not just any comma.
        static ProcessMetrics fromJsonLine(String line) {
            try {
                String trimmed = line.trim();
                trimmed = trimmed.substring(1, trimmed.length() - 1); // strip { }

                Map<String, String> kv = new HashMap<>();
                for (String pair : splitTopLevel(trimmed)) {
                    int colonIdx = pair.indexOf(':');
                    if (colonIdx == -1) continue;
                    String key = stripQuotes(pair.substring(0, colonIdx).trim());
                    String value = stripQuotes(pair.substring(colonIdx + 1).trim());
                    kv.put(key, value);
                }
                ProcessMetrics m = new ProcessMetrics();
                m.host = kv.getOrDefault("host", "unknown");
                m.pid = Integer.parseInt(kv.get("pid"));
                m.comm = kv.getOrDefault("comm", "unknown");
                m.cpuPct = Double.parseDouble(kv.get("cpu_pct"));
                m.rssKb = Long.parseLong(kv.get("rss_kb"));
                m.ts = Double.parseDouble(kv.get("ts"));
                return m;
            } catch (Exception e) {
                return null; // malformed line, skip
            }
        }

        // Splits a flat JSON object's body on top-level commas only,
        // ignoring commas that fall inside a quoted string value.
        static List<String> splitTopLevel(String s) {
            List<String> result = new ArrayList<>();
            StringBuilder current = new StringBuilder();
            boolean inQuotes = false;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) inQuotes = !inQuotes;
                if (c == ',' && !inQuotes) {
                    result.add(current.toString());
                    current.setLength(0);
                } else {
                    current.append(c);
                }
            }
            if (current.length() > 0) result.add(current.toString());
            return result;
        }

        static String stripQuotes(String s) {
            s = s.trim();
            if (s.length() >= 2 && s.charAt(0) == '"' && s.charAt(s.length() - 1) == '"') {
                return s.substring(1, s.length() - 1);
            }
            return s;
        }
    }
}
