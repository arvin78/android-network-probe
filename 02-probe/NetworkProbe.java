package probe.net;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;

import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.URL;
import java.net.Proxy;
import java.net.InetAddress;
import java.net.NoRouteToHostException;
import java.security.MessageDigest;
import java.security.cert.CertPathValidatorException;
import java.security.cert.X509Certificate;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.FutureTask;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLPeerUnverifiedException;
import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONException;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLException;

import java.security.cert.Certificate;

public final class NetworkProbe extends Instrumentation {
    private static final long VALIDATION_WAIT_MS = 25000L;
    private static final int CONNECT_TIMEOUT_MS = 8000;
    private static final int READ_TIMEOUT_MS = 8000;

    private static final class ProbeResult {
        final String status;
        final long elapsedMs;

        ProbeResult(String status, long elapsedMs) {
            this.status = status;
            this.elapsedMs = elapsedMs;
        }
    }

    private static final class NetworkEvents extends ConnectivityManager.NetworkCallback {
        private final Network initial;
        final CountDownLatch ready = new CountDownLatch(1);
        final JSONArray timeline = new JSONArray();
        private boolean up;
        private boolean capabilities;
        private boolean properties;
        boolean changed;
        boolean lost;
        boolean validationLost;
        boolean proxySeen;
        boolean overflow;

        NetworkEvents(Network initial) { this.initial = initial; }

        private synchronized void record(String kind, Network network, Boolean validated, Boolean proxy) {
            boolean same = initial != null && initial.equals(network);
            // Every delivered callback with a different Network contradicts continuity.
            if (!same) changed = true;
            if ("AVAILABLE".equals(kind) && same) up = true;
            if ("LOST".equals(kind) && same) lost = true;
            if ("CAPABILITIES".equals(kind) && same) {
                if (Boolean.TRUE.equals(validated)) capabilities = true;
                else validationLost = true;
            }
            if ("LINK_PROPERTIES".equals(kind)) {
                if (same) properties = true;
                if (Boolean.TRUE.equals(proxy)) proxySeen = true;
            }
            if (timeline.length() >= 256) {
                overflow = true;
            } else {
                JSONObject event = new JSONObject();
                detail(event, "sequence", timeline.length() + 1);
                detail(event, "elapsed_realtime_ms", SystemClock.elapsedRealtime());
                detail(event, "kind", kind);
                detail(event, "same_initial_network", same);
                if (validated != null) detail(event, "validated", validated);
                if (proxy != null) detail(event, "proxy_configured", proxy);
                timeline.put(event);
            }
            if (up && capabilities && properties) ready.countDown();
        }

        @Override public void onAvailable(Network n) { record("AVAILABLE", n, null, null); }
        @Override public void onLost(Network n) { record("LOST", n, null, null); }
        @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities caps) {
            record("CAPABILITIES", n, hasInternetAndValidation(caps), null);
        }
        @Override public void onLinkPropertiesChanged(Network n, LinkProperties p) {
            record("LINK_PROPERTIES", n, null, p.getHttpProxy() != null);
        }

        // Snapshot on the callback handler after work already queued there.
        // A passing result means no change was observed in the delivered callbacks up to
        // this fence, and the sampled default Network identities agree at start and end.
        // Undelivered callbacks cannot be ruled out by the fence or by the snapshots.
        boolean fence(Handler handler, JSONObject dst) throws InterruptedException {
            CountDownLatch done = new CountDownLatch(1);
            if (!handler.post(() -> {
                synchronized (this) {
                    JSONArray snapshot = new JSONArray();
                    for (int i = 0; i < timeline.length(); i++) snapshot.put(timeline.opt(i));
                    detail(dst, "callback_events", snapshot);
                    detail(dst, "callback_fence_elapsed_ms", SystemClock.elapsedRealtime());
                    detail(dst, "callback_network_changed", changed);
                    detail(dst, "callback_network_lost", lost);
                    detail(dst, "callback_validation_lost", validationLost);
                    detail(dst, "callback_proxy_seen", proxySeen);
                    detail(dst, "callback_event_overflow", overflow);
                }
                done.countDown();
            })) return false;
            return done.await(3, TimeUnit.SECONDS);
        }
    }

    @Override
    public void onCreate(Bundle args) {
        super.onCreate(args);
        start();
    }

    private static boolean hasInternetAndValidation(NetworkCapabilities caps) {
        return caps != null
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
    }

    private static boolean validated(ConnectivityManager cm, Network network) {
        if (network == null) return false;
        return hasInternetAndValidation(cm.getNetworkCapabilities(network));
    }

    private static final String GOOGLE = "https://www.google.com/generate_204";
    private static final String EXAMPLE = "https://example.com/";

    // Public API if the OS exposes it. Never infer the version from a cipher suite.
    private static String tlsVersion(HttpsURLConnection connection) {
        try {
            Object value = HttpsURLConnection.class.getMethod("getSSLSession").invoke(connection);
            if (value instanceof Optional<?>) {
                Object session = ((Optional<?>) value).orElse(null);
                if (session instanceof SSLSession) {
                    String protocol = ((SSLSession) session).getProtocol();
                    if (protocol != null && protocol.matches("TLSv[0-9]+(?:[.][0-9]+)?")) return protocol;
                }
            }
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            // Not exposed by this platform/connection.
        }
        return null;
    }

    private static JSONObject detail(JSONObject obj, String key, Object value) {
        try { return obj.put(key, value == null ? JSONObject.NULL : value); }
        catch (JSONException e) { throw new IllegalStateException(e); }
    }

    private static String safeCause(Throwable error) {
        Throwable current = error;
        String last = error.getClass().getSimpleName();
        for (int i = 0; i < 8 && current != null; i++, current = current.getCause()) {
            last = current.getClass().getSimpleName();
            if (current instanceof CertPathValidatorException) {
                CertPathValidatorException e = (CertPathValidatorException) current;
                return last + ":" + String.valueOf(e.getReason());
            }
        }
        return last;
    }

    private static ProbeResult probe(Network network, String address, int expectedCode, JSONObject out) {
        long started = SystemClock.elapsedRealtime();
        HttpsURLConnection connection = null;
        String status;
        String phase = "opening_connection";
        try {
            URL url = new URL(address);
            connection = (HttpsURLConnection) network.openConnection(url, Proxy.NO_PROXY);
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(READ_TIMEOUT_MS);
            connection.setUseCaches(false);
            connection.setRequestMethod("GET");
            phase = "awaiting_https_response";
            int code = connection.getResponseCode();
            detail(out, "http_code", code);
            phase = "recording_tls_peer";
            Certificate[] chain = connection.getServerCertificates();
            if (chain == null || chain.length == 0 || !(chain[0] instanceof X509Certificate)) {
                status = "TLS_NO_CERTIFICATE";
            } else {
                X509Certificate peer = (X509Certificate) chain[0];
                byte[] sum = MessageDigest.getInstance("SHA-256").digest(peer.getEncoded());
                StringBuilder hex = new StringBuilder(64);
                for (byte value : sum) hex.append(String.format(Locale.ROOT, "%02x", value & 0xff));
                JSONObject tls = new JSONObject();
                detail(tls, "subject", peer.getSubjectX500Principal().getName());
                detail(tls, "issuer", peer.getIssuerX500Principal().getName());
                detail(tls, "sha256", hex.toString());
                detail(tls, "cipher_suite", connection.getCipherSuite());
                detail(tls, "version", tlsVersion(connection));
                detail(out, "tls", tls);
                phase = "http_response";
                status = code == expectedCode ? "HTTP_" + code + "_OK" : "HTTP_" + code + "_UNEXPECTED";
            }
        } catch (Exception e) {
            detail(out, "cause", safeCause(e));
            if (e instanceof UnknownHostException) status = "DNS_ERROR";
            else if (e instanceof SSLPeerUnverifiedException) status = "TLS_PEER_UNVERIFIED";
            else if (e instanceof SSLException) status = "TLS_ERROR";
            else if (e instanceof SocketTimeoutException) status = "TIMEOUT";
            else if (e instanceof NoRouteToHostException) status = "NO_ROUTE_TO_HOST";
            else if (e instanceof SocketException) status = "CONNECT_ERROR";
            else if (e instanceof IOException) status = "IO_ERROR";
            else status = "ERROR_" + e.getClass().getSimpleName();
        } finally {
            if (connection != null) connection.disconnect();
        }
        long elapsed = SystemClock.elapsedRealtime() - started;
        detail(out, "phase", phase);
        detail(out, "https_status", status);
        detail(out, "https_elapsed_ms", elapsed);
        return new ProbeResult(status, elapsed);
    }

    private static boolean dns(Network network, String host, JSONObject out) {
        JSONObject dns = new JSONObject();
        detail(out, "dns", dns);
        long started = SystemClock.elapsedRealtime();
        if (network == null) {
            detail(dns, "status", "NO_DEFAULT_NETWORK");
            return false;
        }
        FutureTask<InetAddress[]> task = new FutureTask<>(() -> network.getAllByName(host));
        Thread worker = new Thread(task, "probe-dns");
        worker.setDaemon(true);
        worker.start();
        try {
            InetAddress[] answers = task.get(4, TimeUnit.SECONDS);
            JSONArray ips = new JSONArray();
            for (InetAddress answer : answers) ips.put(answer.getHostAddress());
            detail(dns, "answers", ips);
            detail(dns, "status", answers.length == 0 ? "EMPTY_ANSWER" : "OK");
            return answers.length > 0;
        } catch (TimeoutException e) {
            task.cancel(true);
            detail(dns, "status", "TIMEOUT");
        } catch (InterruptedException e) {
            task.cancel(true);
            Thread.currentThread().interrupt();
            detail(dns, "status", "INTERRUPTED");
        } catch (Exception e) {
            detail(dns, "status", "ERROR");
            detail(dns, "cause", safeCause(e));
        } finally {
            detail(dns, "elapsed_ms", SystemClock.elapsedRealtime() - started);
        }
        return false;
    }

    private static boolean systemProxyConfigured(ConnectivityManager cm, Network network) {
        if (cm.getDefaultProxy() != null) return true;
        LinkProperties properties = network == null ? null : cm.getLinkProperties(network);
        return properties != null && properties.getHttpProxy() != null;
    }

    @Override
    public void onStart() {
        Bundle result = new Bundle();
        int outcome = Activity.RESULT_CANCELED;
        String output = "PROBE_RESULT=FAIL INTERNAL_ERROR=NOT_STARTED";

        JSONObject diagnostics = new JSONObject();
        JSONObject firstDetail = new JSONObject();
        JSONObject secondDetail = new JSONObject();
        detail(diagnostics, "google", firstDetail);
        detail(diagnostics, "example", secondDetail);
        detail(firstDetail, "host", "www.google.com");
        detail(secondDetail, "host", "example.com");

        ConnectivityManager cm = null;
        NetworkEvents events = null;
        boolean callbackRegistered = false;
        HandlerThread callbackThread = null;
        JSONObject callbackSnapshot = new JSONObject();
        detail(diagnostics, "mode", "DIRECT");

        try {
            cm = (ConnectivityManager) getTargetContext()
                    .getSystemService(Context.CONNECTIVITY_SERVICE);

            long deadline = SystemClock.elapsedRealtime() + VALIDATION_WAIT_MS;
            Network active = cm.getActiveNetwork();

            while (!validated(cm, active)
                    && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(500L);
                active = cm.getActiveNetwork();
            }

            Network initial = active;
            boolean validatedBefore = validated(cm, initial);
            boolean proxyConfigured = systemProxyConfigured(cm, initial);
            LinkProperties properties = initial == null ? null : cm.getLinkProperties(initial);
            detail(diagnostics, "default_network_present", initial != null);
            JSONArray dnsServers = new JSONArray();
            if (properties != null) {
                for (InetAddress server : properties.getDnsServers()) dnsServers.put(server.getHostAddress());
            }
            detail(diagnostics, "dns_servers", dnsServers);
            detail(diagnostics, "link_properties_available", properties != null);

            ProbeResult first = new ProbeResult("NO_DEFAULT_NETWORK", 0L);
            ProbeResult second = new ProbeResult("NO_DEFAULT_NETWORK", 0L);

            Handler handler = null;
            boolean callbackReady = false;
            if (initial != null) {
                events = new NetworkEvents(initial);
                callbackThread = new HandlerThread("probe-network-callback");
                callbackThread.start();
                handler = new Handler(callbackThread.getLooper());
                cm.registerDefaultNetworkCallback(events, handler);
                callbackRegistered = true;
                callbackReady = events.ready.await(4, TimeUnit.SECONDS);
            }
            detail(diagnostics, "callback_ready", callbackReady);
            boolean sameBeforeTransactions = initial != null && initial.equals(cm.getActiveNetwork());
            validatedBefore &= sameBeforeTransactions && validated(cm, initial);
            proxyConfigured |= systemProxyConfigured(cm, initial);
            if (callbackReady && validatedBefore && !proxyConfigured) {
                detail(diagnostics, "transactions_started_elapsed_ms", SystemClock.elapsedRealtime());
                first = probe(initial, GOOGLE, 204, firstDetail);
                second = probe(initial, EXAMPLE, 200, secondDetail);
            } else {
                String blocked = proxyConfigured ? "DIRECT_SYSTEM_PROXY_CONFIGURED" : initial == null
                        ? "NO_DEFAULT_NETWORK" : !callbackReady ? "CALLBACK_NOT_READY" : "DEFAULT_NETWORK_NOT_VALIDATED";
                first = new ProbeResult(blocked, 0L);
                second = new ProbeResult(blocked, 0L);
                detail(firstDetail, "https_status", blocked);
                detail(secondDetail, "https_status", blocked);
            }
            // DNS is supplemental to each transaction, but mandatory for the direct gate.
            boolean firstDnsOk = dns(initial, "www.google.com", firstDetail);
            boolean secondDnsOk = dns(initial, "example.com", secondDetail);
            long transactionsEnded = SystemClock.elapsedRealtime();
            detail(diagnostics, "transactions_ended_elapsed_ms", transactionsEnded);
            Network atFinish = cm.getActiveNetwork();
            boolean sameAtFinish = initial != null && initial.equals(atFinish);
            boolean validatedAtFinish = validated(cm, atFinish);
            proxyConfigured |= systemProxyConfigured(cm, atFinish);
            boolean callbackFenced = events != null && events.fence(handler, callbackSnapshot);
            detail(diagnostics, "callback_fenced", callbackFenced);
            if (callbackFenced) {
                java.util.Iterator<String> keys = callbackSnapshot.keys();
                while (keys.hasNext()) {
                    String key = keys.next();
                    detail(diagnostics, key, callbackSnapshot.opt(key));
                }
                proxyConfigured |= callbackSnapshot.optBoolean("callback_proxy_seen");
            }
            Network finalDefault = cm.getActiveNetwork();
            boolean validatedAfter = validatedAtFinish && validated(cm, finalDefault);
            boolean sameDefaultNetwork = sameBeforeTransactions && sameAtFinish && initial.equals(finalDefault);
            proxyConfigured |= systemProxyConfigured(cm, finalDefault);
            // NETWORK_CHANGED=false means no observed change, not absence of undelivered events.
            boolean networkChanged = !sameDefaultNetwork || !callbackFenced
                    || callbackSnapshot.optBoolean("callback_network_changed")
                    || callbackSnapshot.optBoolean("callback_network_lost")
                    || callbackSnapshot.optBoolean("callback_validation_lost");
            boolean pass = initial != null && callbackReady && callbackFenced && !proxyConfigured
                    && !callbackSnapshot.optBoolean("callback_event_overflow")
                    && properties != null
                    && dnsServers.length() > 0
                    && firstDnsOk && secondDnsOk
                    && validatedBefore
                    && validatedAfter
                    && sameDefaultNetwork
                    && !networkChanged
                    && "HTTP_204_OK".equals(first.status)
                    && "HTTP_200_OK".equals(second.status);

            output = "PROBE_RESULT=" + (pass ? "PASS" : "FAIL")
                    + " VALIDATED_BEFORE=" + validatedBefore
                    + " VALIDATED_AFTER=" + validatedAfter
                    + " SAME_DEFAULT_NETWORK=" + sameDefaultNetwork
                    + " NETWORK_CHANGED=" + networkChanged
                    + " SYSTEM_PROXY_CONFIGURED=" + proxyConfigured
                    + " DEST1=" + first.status
                    + " DEST1_MS=" + first.elapsedMs
                    + " DEST2=" + second.status
                    + " DEST2_MS=" + second.elapsedMs;

            if (pass) outcome = Activity.RESULT_OK;
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            detail(diagnostics, "internal_cause", safeCause(e));
            output = "PROBE_RESULT=FAIL INTERNAL_ERROR=" + e.getClass().getSimpleName();
        } finally {
            if (callbackRegistered && cm != null && events != null) {
                try {
                    cm.unregisterNetworkCallback(events);
                } catch (Exception ignored) {
                    // Cleanup failure does not turn an otherwise valid measurement into PASS.
                    detail(diagnostics, "cleanup_error", safeCause(ignored));
                    outcome = Activity.RESULT_CANCELED;
                }
            }
            if (callbackThread != null) callbackThread.quitSafely();
        }

        result.putString("stream", "\n" + output + "\nPROBE_DETAILS=" + diagnostics.toString() + "\n");
        finish(outcome, result);
    }
}
