#!/usr/bin/env python3
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
import textwrap
import re

ROOT = pathlib.Path(__file__).parent.resolve()
def details():
    cert = {"subject": "CN=fixture", "issuer": "CN=fixture-issuer",
            "sha256": "a"*64, "cipher_suite": "fixture", "version": None}
    timeline = [
        {"sequence":1,"kind":"AVAILABLE","same_initial_network":True,"elapsed_realtime_ms":10},
        {"sequence":2,"kind":"CAPABILITIES","same_initial_network":True,"validated":True,"elapsed_realtime_ms":11},
        {"sequence":3,"kind":"LINK_PROPERTIES","same_initial_network":True,"proxy_configured":False,"elapsed_realtime_ms":12},
    ]
    return {"mode":"DIRECT","callback_ready":True,"callback_fenced":True,
            "callback_network_changed":False,"callback_network_lost":False,"callback_validation_lost":False,
            "callback_proxy_seen":False,"callback_event_overflow":False,"callback_events":timeline,
            "transactions_started_elapsed_ms":13,"transactions_ended_elapsed_ms":30,
            "callback_fence_elapsed_ms":31,
            "default_network_present": True, "link_properties_available": True, "dns_servers": ["10.0.2.3"],
            "google": {"host": "www.google.com", "https_status": "HTTP_204_OK",
                       "http_code": 204, "https_elapsed_ms": 143, "tls": cert, "dns": {"status": "OK", "answers": ["142.250.190.4"]}},
            "example": {"host": "example.com", "https_status": "HTTP_200_OK",
                        "http_code": 200, "https_elapsed_ms": 211, "tls": cert, "dns": {"status": "OK", "answers": ["2606:4700::6810:84e5"]}}}

DETAIL = "PROBE_DETAILS=" + json.dumps(details()) + "\n"
GOOD = (
    "PROBE_RESULT=PASS VALIDATED_BEFORE=true VALIDATED_AFTER=true "
    "SAME_DEFAULT_NETWORK=true NETWORK_CHANGED=false SYSTEM_PROXY_CONFIGURED=false "
    "DEST1=HTTP_204_OK DEST1_MS=143 DEST2=HTTP_200_OK DEST2_MS=211\n"
    "INSTRUMENTATION_CODE: -1\n"
) + DETAIL

def amended(*updates):
    evidence = details()
    for path, value in updates:
        target = evidence
        parts = path.split(".")
        for key in parts[:-1]:
            target = target[key]
        target[parts[-1]] = value
    return GOOD.replace(DETAIL, "PROBE_DETAILS=" + json.dumps(evidence) + "\n")


def omitted(key):
    d = details()
    del d[key]
    return GOOD.replace(DETAIL, "PROBE_DETAILS=" + json.dumps(d) + "\n")


# Preserve both successful HTTPS responses and valid TLS in these negatives.
DNS_CASES = [
    ("both_dns_timeout_https_ok", amended(("google.dns", {"status": "TIMEOUT"}), ("example.dns", {"status": "TIMEOUT"})), "DNS_LOOKUP_TIMEOUT:google"),
    ("both_dns_error_https_ok", amended(("google.dns", {"status": "ERROR"}), ("example.dns", {"status": "ERROR"})), "DNS_LOOKUP_ERROR:google"),
    ("mixed_dns_timeout_error_https_ok", amended(("google.dns", {"status": "TIMEOUT"}), ("example.dns", {"status": "ERROR"})), "DNS_LOOKUP_TIMEOUT:google"),
    ("one_dns_error_https_ok", amended(("example.dns", {"status": "ERROR"})), "DNS_LOOKUP_ERROR:example"),
    ("dns_empty_status", amended(("google.dns", {"status": "EMPTY_ANSWER"})), "DNS_ANSWER_EMPTY:google"),
    ("dns_ok_empty_answers", amended(("example.dns.answers", [])), "DNS_ANSWER_EMPTY:example"),
    ("dns_servers_empty", amended(("dns_servers", [])), "DNS_SERVERS_EMPTY"),
    ("dns_servers_invalid", amended(("dns_servers", ["10.0.2.3", "bad-ip"])), "DNS_SERVER_INVALID_IP"),
    ("dns_servers_missing", omitted("dns_servers"), "DNS_SERVER_MISSING_OR_INVALID_LIST"),
    ("link_properties_unavailable", amended(("link_properties_available", False)), "LINK_PROPERTIES_UNAVAILABLE"),
    ("link_properties_missing", omitted("link_properties_available"), "LINK_PROPERTIES_NOT_CONFIRMED"),
    ("default_network_false", amended(("default_network_present", False)), "NO_DEFAULT_NETWORK"),
    ("default_network_missing", omitted("default_network_present"), "DEFAULT_NETWORK_NOT_CONFIRMED"),
    ("default_network_not_boolean", amended(("default_network_present", 1)), "DEFAULT_NETWORK_NOT_CONFIRMED"),
    ("link_properties_not_boolean", amended(("link_properties_available", "true")), "LINK_PROPERTIES_NOT_CONFIRMED"),
]
DNS_REASONS = {name: reason for name, _, reason in DNS_CASES}

IP_NEGATIVES = [
    ("server_v4_unspecified", "dns_servers", "0.0.0.0", "UNSPECIFIED"),
    ("server_v4_multicast", "dns_servers", "224.0.0.1", "MULTICAST"),
    ("server_v4_loopback", "dns_servers", "127.0.0.1", "LOOPBACK"),
    ("server_v4_documentation", "dns_servers", "192.0.2.1", "DOCUMENTATION"),
    ("server_v4_broadcast", "dns_servers", "255.255.255.255", "RESERVED"),
    ("server_v4_benchmark", "dns_servers", "198.18.0.1", "SPECIAL_BENCHMARK"),
    ("server_v6_unspecified", "dns_servers", "::", "UNSPECIFIED"),
    ("server_v6_loopback", "dns_servers", "::1", "LOOPBACK"),
    ("server_v6_multicast", "dns_servers", "ff02::1", "MULTICAST"),
    ("server_v6_documentation", "dns_servers", "2001:db8::1", "DOCUMENTATION"),
    ("server_v6_documentation_new", "dns_servers", "3fff::1", "DOCUMENTATION"),
    ("server_v6_reserved", "dns_servers", "fec0::1", "DEPRECATED_SITE_LOCAL"),
    ("answer_v4_unspecified", "google.dns.answers", "0.0.0.0", "UNSPECIFIED"),
    ("answer_v4_multicast", "google.dns.answers", "224.0.0.1", "MULTICAST"),
    ("answer_v4_loopback", "google.dns.answers", "127.0.0.1", "LOOPBACK"),
    ("answer_v4_private", "google.dns.answers", "10.0.2.3", "PRIVATE_OR_SHARED"),
    ("answer_v4_shared", "google.dns.answers", "100.64.0.1", "PRIVATE_OR_SHARED"),
    ("answer_v4_link_local", "google.dns.answers", "169.254.1.1", "LINK_LOCAL"),
    ("answer_v4_documentation", "google.dns.answers", "203.0.113.1", "DOCUMENTATION"),
    ("answer_v4_reserved", "google.dns.answers", "240.0.0.1", "RESERVED"),
    ("answer_v6_unspecified", "example.dns.answers", "::", "UNSPECIFIED"),
    ("answer_v6_loopback", "example.dns.answers", "::1", "LOOPBACK"),
    ("answer_v6_multicast", "example.dns.answers", "ff02::1", "MULTICAST"),
    ("answer_v6_ula", "example.dns.answers", "fd00::53", "PRIVATE_OR_SHARED"),
    ("answer_v6_link_local", "example.dns.answers", "fe80::53%eth0", "LINK_LOCAL"),
    ("answer_v6_documentation", "example.dns.answers", "2001:db8::1", "DOCUMENTATION"),
    ("answer_v6_documentation_new", "example.dns.answers", "3fff::1", "DOCUMENTATION"),
    ("answer_v6_reserved", "example.dns.answers", "100::1", "SPECIAL_DISCARD"),
    ("answer_v6_mapped_loopback", "example.dns.answers", "::ffff:127.0.0.1", "IPV4_MAPPED"),
    ("answer_v6_invalid_scope", "example.dns.answers", "2606:4700::1%eth0", "INVALID_SCOPE"),
    ("iana_v4_service_continuity", "dns_servers", "192.0.0.3", "SPECIAL_IPV4_SERVICE_CONTINUITY"),
    ("iana_v4_dummy_dns_server", "dns_servers", "192.0.0.8", "SPECIAL_IPV4_DUMMY"),
    ("iana_v4_dummy_dns_answer", "google.dns.answers", "192.0.0.8", "SPECIAL_IPV4_DUMMY"),
    ("iana_v4_6a44_dns_server", "dns_servers", "192.88.99.2", "SPECIAL_6A44_RELAY_ANYCAST"),
    ("iana_v4_6a44_dns_answer", "google.dns.answers", "192.88.99.2", "SPECIAL_6A44_RELAY_ANYCAST"),
    ("iana_v4_protocol_neighbor", "google.dns.answers", "192.0.0.11", "SPECIAL_PROTOCOL_ASSIGNMENT"),
    ("iana_v4_6to4_neighbor", "google.dns.answers", "192.88.99.3", "SPECIAL_6TO4_RELAY"),
    ("iana_v4_nat64_discovery", "google.dns.answers", "192.0.0.170", "SPECIAL_NAT64_DISCOVERY"),
    ("iana_v6_teredo", "example.dns.answers", "2001::1", "SPECIAL_TEREDO"),
    ("iana_v6_protocol_unassigned", "example.dns.answers", "2001:5::1", "SPECIAL_PROTOCOL_ASSIGNMENT"),
    ("iana_v6_benchmark", "example.dns.answers", "2001:2::1", "SPECIAL_BENCHMARK"),
    ("iana_v6_orchid_deprecated", "example.dns.answers", "2001:10::1", "DEPRECATED_ORCHID"),
    ("iana_v6_orchid", "example.dns.answers", "2001:20::1", "SPECIAL_ORCHID"),
    ("iana_v6_entity_tag", "example.dns.answers", "2001:30::1", "SPECIAL_ENTITY_TAG"),
    ("iana_v6_translation_global", "example.dns.answers", "64:ff9b::808:808", "SPECIAL_TRANSLATION"),
    ("iana_v6_translation_local", "dns_servers", "64:ff9b:1::1", "SPECIAL_TRANSLATION"),
    ("iana_v6_dummy", "dns_servers", "100:0:0:1::1", "SPECIAL_DUMMY"),
    ("iana_v6_6to4", "example.dns.answers", "2002::1", "SPECIAL_6TO4"),
    ("iana_v6_srv6", "dns_servers", "5f00::1", "SPECIAL_SRV6"),

]
def ip_reason(field, cause):
    return ("DNS_SERVER_" + cause if field == "dns_servers" else
            "DNS_ANSWER_" + cause + ":" + field.split(".")[0])

IP_REASONS = {name: ip_reason(field, cause) for name, field, _, cause in IP_NEGATIVES}
IP_CASES = [(name, amended((field, [address])), 1)
            for name, field, address, _ in IP_NEGATIVES]


CALLBACK_NEGATIVES = []
for k, reason in (
    ("callback_network_changed","DEFAULT_NETWORK_CHANGED_DURING_TEST"),
    ("callback_network_lost","DEFAULT_NETWORK_LOST_DURING_TEST"),
    ("callback_validation_lost","DEFAULT_NETWORK_VALIDATION_LOST_DURING_TEST"),
):
    CALLBACK_NEGATIVES.extend([
        (k+"_missing", omitted(k), "CALLBACK_FIELD_MISSING:"+k),
        (k+"_null", amended((k,None)), "CALLBACK_FIELD_NOT_BOOLEAN:"+k),
        (k+"_wrong_type", amended((k,"false")), "CALLBACK_FIELD_NOT_BOOLEAN:"+k),
        (k+"_true", amended((k,True)), reason),
    ])
def event_added(kind, **fields):
    trace=details()["callback_events"]
    trace.append({"sequence":4,"kind":kind,"same_initial_network":True,"elapsed_realtime_ms":23,**fields})
    return amended(("callback_events",trace))
CALLBACK_NEGATIVES += [
    ("callback_ready_missing", omitted("callback_ready"), "CALLBACK_READY_NOT_CONFIRMED"),
    ("callback_fence_missing", omitted("callback_fenced"), "CALLBACK_FENCED_NOT_CONFIRMED"),
    ("callback_timeout", amended(("callback_fenced",False)), "CALLBACK_FENCED_NOT_CONFIRMED"),
    ("callback_timeline_missing", omitted("callback_events"), "CALLBACK_TIMELINE_MISSING_OR_INVALID"),
    ("callback_fence_before_end", amended(("callback_fence_elapsed_ms",29)), "CALLBACK_FENCE_TIMESTAMPS_INVALID"),
    ("callback_bad_sequence", amended(("callback_events",[dict(details()["callback_events"][0],sequence=2)])), "CALLBACK_EVENT_INVALID"),
    ("callback_lost_hidden_by_flag", event_added("LOST"), "CALLBACK_TIMELINE_NETWORK_LOST"),
    ("callback_validation_lost_hidden_by_flag", event_added("CAPABILITIES",validated=False), "CALLBACK_TIMELINE_VALIDATION_LOST"),
    ("callback_proxy_hidden_by_flag", event_added("LINK_PROPERTIES",proxy_configured=True), "CALLBACK_TIMELINE_PROXY_OBSERVED"),
    ("callback_other_available", event_added("AVAILABLE",same_initial_network=False), "CALLBACK_TIMELINE_NETWORK_CHANGED"),
    ("callback_other_capabilities", event_added("CAPABILITIES",same_initial_network=False,validated=True), "CALLBACK_TIMELINE_NETWORK_CHANGED"),
    ("callback_other_link_properties", event_added("LINK_PROPERTIES",same_initial_network=False,proxy_configured=False), "CALLBACK_TIMELINE_NETWORK_CHANGED"),
    ("callback_other_lost", event_added("LOST",same_initial_network=False), "CALLBACK_TIMELINE_NETWORK_CHANGED"),
    ("callback_other_link_properties_proxy", event_added("LINK_PROPERTIES",same_initial_network=False,proxy_configured=True), "CALLBACK_TIMELINE_NETWORK_CHANGED"),
    ("callback_overflow", amended(("callback_event_overflow",True)), "CALLBACK_EVENT_OVERFLOW"),
    ("proxy_reports_https_ok", GOOD.replace("SYSTEM_PROXY_CONFIGURED=false","SYSTEM_PROXY_CONFIGURED=true"), "DIRECT_SYSTEM_PROXY_CONFIGURED"),
    ("proxy_tunnel_cannot_be_direct", amended(("mode","PROXY_TUNNEL")), "DIRECT_MODE_NOT_CONFIRMED"),
]
CALLBACK_REASONS={name:reason for name,_,reason in CALLBACK_NEGATIVES}


CASES = [
    ("pass", GOOD, 0),
    ("http_302", GOOD.replace("HTTP_204_OK", "HTTP_302_UNEXPECTED"), 1),
    ("http_404", GOOD.replace("HTTP_200_OK", "HTTP_404_UNEXPECTED"), 1),
    ("http_500", GOOD.replace("HTTP_200_OK", "HTTP_500_UNEXPECTED"), 1),
    ("tls_failure", GOOD.replace("HTTP_204_OK", "TLS_ERROR"), 1),
    ("dns_failure", GOOD.replace("HTTP_204_OK", "DNS_ERROR"), 1),
    ("connection_failure", GOOD.replace("HTTP_204_OK", "CONNECT_ERROR"), 1),
    ("timeout", GOOD.replace("HTTP_204_OK", "TIMEOUT"), 1),
    ("one_destination_failed", GOOD.replace("HTTP_200_OK", "IO_ERROR"), 1),
    ("not_validated_before", GOOD.replace("VALIDATED_BEFORE=true", "VALIDATED_BEFORE=false"), 1),
    ("not_validated_after", GOOD.replace("VALIDATED_AFTER=true", "VALIDATED_AFTER=false"), 1),
    ("network_changed", GOOD.replace("NETWORK_CHANGED=false", "NETWORK_CHANGED=true"), 1),
    ("wrong_instrumentation_exit", GOOD.replace("INSTRUMENTATION_CODE: -1", "INSTRUMENTATION_CODE: 0"), 1),
    ("partial", GOOD.splitlines()[0] + "\n", 1),
    ("duplicate_result", GOOD + GOOD, 1),
    ("instrumentation_abort", GOOD + "INSTRUMENTATION_ABORTED\n", 1),
    ("empty", "", 1),
    ("details_missing", GOOD.replace(DETAIL, ""), 1),
    ("details_malformed", GOOD.replace(DETAIL, "PROBE_DETAILS={oops}\n"), 1),
    ("details_duplicate", GOOD + DETAIL, 1),
    ("certificate_fingerprint_invalid", GOOD.replace("a"*64, "a"*63), 1),
    ("dns_answer_invalid", GOOD.replace("2606:4700::6810:84e5", "not-an-address"), 1),
    ("tls_version_unknown_is_valid", GOOD, 0),
    ("tls_version_malformed", GOOD.replace('"version": null', '"version": "GUESS"'), 1),
    ("tls_version_reported", GOOD.replace('"version": null', '"version": "TLSv1.3"'), 0),
    ("instrumentation_timeout", GOOD + "INSTRUMENTATION_COMMAND_EXIT=124\n", 1),
    ("adb_preflight", "PROBE_PRECHECK=ADB_LIST_FAILED\n", 1),
    ("dual_stack_dns_servers", amended(("dns_servers", ["10.0.2.3", "2606:4700:4700::1111"])), 0),
    *((name, report, 1) for name, report, _ in DNS_CASES),
    *IP_CASES,
    *((name, report, 1) for name, report, _ in CALLBACK_NEGATIVES),
    ("iana_v4_pcp_assigned_anycast", amended(("dns_servers",["192.0.0.9","192.0.0.10"])), 0),
    ("iana_v6_pcp_assigned_anycast", amended(("example.dns.answers",["2001:1::1","2001:1::2","2001:1::3"])), 0),
    ("iana_v6_amt_assigned", amended(("example.dns.answers",["2001:3::100"])), 0),
    ("iana_v6_as112_assigned", amended(("example.dns.answers",["2001:4:112::1"])), 0),
    ("iana_v4_dummy_neighbor_pcp_anycast", amended(("google.dns.answers",["192.0.0.9"])), 0),
    ("iana_v4_next_prefix_unicast", amended(("google.dns.answers",["192.88.100.2"])), 0),
    ("callback_same_link_properties_control", event_added("LINK_PROPERTIES",proxy_configured=False), 0),
    ("same_prefix_unassigned", amended(("example.dns.answers",["2001:1::4"])), 1),
    ("https_elapsed_inconsistent", amended(("google.https_elapsed_ms", 999)), 1),
    ("http_code_non_integer", amended(("google.http_code",204.0)), 1),
    ("malformed_exit_marker", GOOD+"INSTRUMENTATION_COMMAND_EXIT=garbage\n", 1),
    ("duplicate_dns_evidence_key", GOOD.replace('"mode": "DIRECT"','"mode":"PROXY_TUNNEL","mode":"DIRECT"'), 1),
    ("mixed_valid_and_invalid_ips", amended(("example.dns.answers", ["2606:4700::1111", "::1"])), 1),
    ("server_v4_private_allowed", amended(("dns_servers", ["10.0.2.3"])), 0),
    ("server_v4_link_local_allowed", amended(("dns_servers", ["169.254.1.53"])), 0),
    ("server_v6_ula_allowed", amended(("dns_servers", ["fd00::53"])), 0),
    ("server_v6_link_local_allowed", amended(("dns_servers", ["fe80::53%eth0"])), 0),
    ("server_v6_public_allowed", amended(("dns_servers", ["2606:4700:4700::1111"])), 0),
    ("answers_both_v4_public", amended(("example.dns.answers", ["104.16.132.229"])), 0),
    ("answers_both_v6_public", amended(("google.dns.answers", ["2a00:1450:4001::2004"])), 0),
]

def run_verifier_cases():
    with tempfile.TemporaryDirectory() as td:
        folder = pathlib.Path(td)
        for name, report, expected in CASES:
            print("RUN verifier fixture " + name, flush=True)
            source = folder / "result.txt"
            summary = folder / "summary.json"
            summary.unlink(missing_ok=True)
            source.write_text(report, encoding="utf-8")
            result = subprocess.run(
                [os.environ.get("PYTHON", "python3"), str(ROOT / "verify_result.py"),
                 str(source), str(summary)],
                capture_output=True, text=True, timeout=10,
            )
            assert result.returncode == expected, (
                name, result.returncode, result.stdout, result.stderr
            )
            assert summary.exists(), name + ": summary missing"
            data = json.loads(summary.read_text(encoding="utf-8"))
            assert data["gate"] == ("PASS" if expected == 0 else "FAIL"), name
            expected_reason = {
                "dns_failure": "GOOGLE_HTTPS:DNS_ERROR",
                "tls_failure": "GOOGLE_HTTPS:TLS_ERROR",
                "http_302": "GOOGLE_HTTPS:HTTP_302_UNEXPECTED",
                "certificate_fingerprint_invalid": "TLS_CERTIFICATE_DETAILS_INVALID:google",
                "instrumentation_timeout": "INSTRUMENTATION_TIMEOUT",
                "adb_preflight": "PRECHECK:ADB_LIST_FAILED",
                "https_elapsed_inconsistent":"HTTPS_DURATION_MISMATCH:google",
                "http_code_non_integer":"HTTP_CODE_MISMATCH:google",
            }.get(name) or DNS_REASONS.get(name) or IP_REASONS.get(name) or CALLBACK_REASONS.get(name)
            if expected_reason:
                assert expected_reason in data["reasons"], (name, data)
                assert data["reason"] == expected_reason, (name, data)
            if name == "mixed_dns_timeout_error_https_ok":
                assert "DNS_LOOKUP_ERROR:example" in data["reasons"], data
            assert data["classification"] == ("DIRECT_PASS" if expected==0 else "DIRECT_FAIL")
            obs = data["callback_observation"]
            assert obs["status"] == ("NO_CHANGE_OBSERVED" if expected==0 else "NOT_CONFIRMED")
            assert "queue fence" in obs["scope"] and "not delivered" in obs["limitation"]
            if name.startswith("callback_other_"):
                assert data["diagnostics"]["callback_network_changed"] is False
                assert data["fields"]["NETWORK_CHANGED"] == "false"
                assert data["fields"]["DEST1"] == "HTTP_204_OK" and data["fields"]["DEST2"] == "HTTP_200_OK"
                assert all(len(data["diagnostics"][key]["tls"]["sha256"]) == 64 for key in ("google","example"))
                expected_reasons = ["CALLBACK_TIMELINE_NETWORK_CHANGED"]
                if name == "callback_other_link_properties_proxy":
                    expected_reasons.append("CALLBACK_TIMELINE_PROXY_OBSERVED")
                assert data["reasons"] == expected_reasons, data
                assert result.stdout.strip() == "GATE_FAIL reasons=" + ";".join(expected_reasons), result.stdout
            if name in CALLBACK_REASONS:
                print("PASS negative callback/proxy " + name + " -> " + ";".join(data["reasons"]))
            elif name in IP_REASONS:
                field, _, cause = next((f, a, c) for case, f, a, c in IP_NEGATIVES if case == name)
                assert data["invalid_addresses"] == [{"field":field,"index":0,"cause":cause}], data
                print("PASS negative IP " + name + " -> " + data["reason"])
            elif name == "mixed_valid_and_invalid_ips":
                assert data["invalid_addresses"] == [
                    {"field":"example.dns.answers","index":1,"cause":"LOOPBACK"}
                ], data
                print("PASS negative IP " + name + " -> " + data["reason"])
            else:
                print("PASS verifier fixture " + name)

def run_harness_cases():
    with tempfile.TemporaryDirectory() as td:
        folder = pathlib.Path(td)
        shutil.copyfile(ROOT / "run.sh", folder / "run.sh")
        shutil.copyfile(ROOT / "verify_result.py", folder / "verify_result.py")
        (folder / "out").mkdir()
        (folder / "out" / "probe-debug.apk").write_bytes(b"fixture-only")
        stub = folder / "adb-stub"
        stub.write_text(r'''#!/bin/sh
case "$*" in
  'devices')
    printf 'List of devices attached\n%s\n' "${STUB_DEVICES:-emulator-5554 device}"
    ;;
  '-s emulator-5554 shell getprop sys.boot_completed')
    echo "${STUB_BOOT:-1}"
    ;;
  '-s emulator-5554 shell getprop ro.build.version.sdk')
    echo "${STUB_API:-33}"
    ;;
  '-s emulator-5554 shell getprop ro.product.cpu.abi')
    echo "${STUB_ABI:-x86_64}"
    ;;
  '-s emulator-5554 uninstall probe.net')
    exit 0
    ;;
  '-s emulator-5554 install -r -t out/probe-debug.apk')
    exit "${STUB_INSTALL_RC:-0}"
    ;;
  '-s emulator-5554 shell am instrument -w -r probe.net/.NetworkProbe')
    printf '%s' "${STUB_REPORT:-}"
    exit "${STUB_INSTRUMENT_RC:-0}"
    ;;
  *)
    echo "UNEXPECTED_ADB_COMMAND" >&2
    exit 99
    ;;
esac
''', encoding="utf-8")
        stub.chmod(0o755)

        cases = [
            ("entry_pass", {}, 0),
            ("entry_dns_fails_despite_https_ok", {"STUB_REPORT": amended(("example.dns", {"status": "TIMEOUT"}))}, 1),
            ("entry_dns_failure", {"STUB_REPORT": GOOD.replace("HTTP_204_OK", "DNS_ERROR")}, 1),
            ("entry_wrong_api", {"STUB_API": "34"}, 2),
            ("entry_wrong_abi", {"STUB_ABI": "arm64-v8a"}, 2),
            ("entry_boot_failure", {"STUB_BOOT": "0"}, 2),
            ("entry_no_device", {"STUB_DEVICES": "none"}, 2),
            ("entry_install_failure", {"STUB_INSTALL_RC": "1"}, 3),
            ("entry_instrumentation_command_failure", {"STUB_INSTRUMENT_RC": "7"}, 4),
        ]
        for name, extra, expected in cases:
            print("RUN harness fixture " + name, flush=True)
            env = dict(os.environ)
            env.update({
                "PATH": "/usr/bin:/bin",
                "ADB": str(stub),
                "STUB_REPORT": GOOD,
                "PYTHON": "/usr/bin/python3",
            })
            env.update(extra)
            result = subprocess.run(
                ["bash", "run.sh"], cwd=folder, env=env,
                capture_output=True, text=True, timeout=15,
            )
            assert result.returncode == expected, (
                name, result.returncode, result.stdout, result.stderr
            )
            summary = json.loads((folder/"out/probe-summary.json").read_text())
            if expected:
                assert summary["reasons"], (name, summary)
            print("PASS harness fixture " + name)


def run_host_script_cases():
    with tempfile.TemporaryDirectory() as td:
        folder = pathlib.Path(td)
        shutil.copyfile(ROOT / "host-network.sh", folder / "host-network.sh")
        (folder / "out").mkdir()
        fake_curl = folder / "curl"
        fake_curl.write_text(r"""#!/bin/sh
case "$*" in
  *www.google.com/generate_204*)
    printf '%s' "${GOOGLE_METRICS:-http=204|ip=142.250.190.4|tls_verify=0|dns_s=0.01|tcp_s=0.02|tls_s=0.03|total_s=0.04}"
    exit "${GOOGLE_RC:-0}"
    ;;
  *example.com/*)
    printf '%s' "${EXAMPLE_METRICS:-http=200|ip=104.16.132.229|tls_verify=0|dns_s=0.01|tcp_s=0.02|tls_s=0.03|total_s=0.04}"
    exit "${EXAMPLE_RC:-0}"
    ;;
  *)
    exit 99
    ;;
esac
""", encoding="utf-8")
        fake_curl.chmod(0o755)
        cases = [
            ("host_both_pass", {}, "HOST_DIRECT_GATE=PASS"),
            ("host_http_wrong", {"EXAMPLE_METRICS": "http=302|ip=104.16.132.229|tls_verify=0|dns_s=0.01|tcp_s=0.02|tls_s=0.03|total_s=0.04"}, "HOST_DIRECT_GATE=FAIL"),
            ("host_tls_invalid", {"GOOGLE_METRICS": "http=204|ip=142.250.190.4|tls_verify=60|dns_s=0.01|tcp_s=0.02|tls_s=0.03|total_s=0.04"}, "HOST_DIRECT_GATE=FAIL"),
            ("host_dns_error", {"GOOGLE_RC": "6", "GOOGLE_METRICS": ""}, "HOST_DIRECT_GATE=FAIL"),
        ]
        for name, extra, expected_marker in cases:
            print("RUN host fixture " + name, flush=True)
            env = dict(os.environ)
            env.update({"PATH": str(folder) + ":/usr/bin:/bin"})
            env.update(extra)
            result = subprocess.run(
                ["bash", "host-network.sh"], cwd=folder, env=env,
                capture_output=True, text=True, timeout=10,
            )
            assert result.returncode == 0, (name, result.returncode, result.stderr)
            report = (folder / "out" / "host-network.txt").read_text(encoding="utf-8")
            assert expected_marker in report, (name, report)
            print("PASS host fixture " + name)

def run_artifact_cases():
    workflow = pathlib.Path(os.environ.get(
        "PROBE_WORKFLOW_FILE", ROOT.parent / ".github/workflows/probe.yml"))
    source = workflow.read_text(encoding="utf-8")
    match = re.search(r'        id: diagnostics\n.*?        run: \|\n(.*?)\n      - name: Collect emergency diagnostics', source, re.S)
    assert match, "workflow collector not found"
    collector = textwrap.dedent(match.group(1))
    stages = ("source", "offline", "host", "sdk", "kvm", "boot", "build", "probe")
    minimum_files = {
        "artifact-manifest.json", "job-summary.json", "probe-result.txt", "probe-summary.json",
        "source-revision.txt", "offline-tests.txt", "sdk-install-receipt.txt",
        "kvm-check.txt", "boot-check.txt", "emulator.log", "build-receipt.txt", "apk-sha256.txt",
        "android-connectivity.txt", "android-dns.txt", "android-ipv4-route.txt",
        "android-ipv6-route.txt", "android-network-logcat.txt",
    }
    cases = (
        ("source", "SOURCE_FETCH_FAILED"),
        ("offline", "OFFLINE_FIXTURE_FAILED"),
        ("sdk", "ANDROID_SDK_SETUP_FAILED"),
        ("kvm", "KVM_DEVICE_MISSING"),
        ("boot", "EMULATOR_BOOT_TIMEOUT"),
        ("build", "APK_BUILD_FAILED"),
        ("probe", "DNS_LOOKUP_TIMEOUT:google"),
        ("invalid_summary", "PROBE_SUMMARY_INVALID"),
        ("inconsistent_pass_summary", "NO_VERIFIED_ANDROID_PROBE_RESULT"),
        ("adb_diagnostic_error", "ARTIFACT_EVIDENCE_INCOMPLETE"),
        ("success", None),
    )
    for name, cause in cases:
        print("RUN artifact fixture " + name, flush=True)
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            out = root/"probe/out"
            out.mkdir(parents=True)
            adb = root/"sdk/platform-tools/adb"
            adb.parent.mkdir(parents=True)
            adb.write_text(
                "#!/bin/sh\n"
                "if [ \"$1\" = devices ]; then printf 'List of devices attached\\nemulator-5554 device\\n'; "
                "elif [ \"$*\" = '-s emulator-5554 shell dumpsys dnsresolver' ] && [ \"${FAIL_DNS_DUMP:-0}\" = 1 ]; then "
                "echo partial-dns-diagnostic; exit 9; else echo adb-captured; fi\n")
            adb.chmod(0o755)
            failed = name if name in stages else None
            if name in {"source", "offline", "sdk", "kvm", "boot"}:
                adb.unlink()
            if name == "kvm":
                (out/"kvm-check.txt").write_text("KVM_DEVICE_MISSING\n")
            if name == "boot":
                (out/"boot-check.txt").write_text("EMULATOR_BOOT_TIMEOUT\n")
                (root/"rahyab-emulator.log").write_text("partial boot output\n")
            if name in ("probe","invalid_summary","inconsistent_pass_summary","adb_diagnostic_error","success"):
                (out/"probe-result.txt").write_text("raw fixture\n")
                (out/"probe-summary.json").write_text("{broken" if name == "invalid_summary" else
                    json.dumps({"gate":"FAIL" if name == "probe" else "PASS",
                                "classification":"DIRECT_FAIL" if name=="probe" else "DIRECT_PASS",
                                "reason":cause if name=="probe" else None,
                                "reasons":[cause] if name in {"probe","inconsistent_pass_summary"} else []}))
            if name in {"success","adb_diagnostic_error"}:
                for n in ("source-revision.txt","source-fetch.txt","offline-tests.txt","host-network.txt",
                          "sdk-install-receipt.txt","kvm-check.txt","boot-check.txt",
                          "emulator-summary.txt","build-receipt.txt","apk-sha256.txt"):
                    (out/n).write_text("fixture diagnostic\n")
                (root/"rahyab-emulator.log").write_text("fixture emulator log\n")
            # A stale APK placed beside the other outputs must never enter the artifact.
            (out/"probe-debug.apk").write_bytes(b"fixture only")
            states = {s:{"outcome":("failure" if failed==s else "skipped"
                     if failed and stages.index(s)>stages.index(failed) else "success")} for s in stages}
            env = dict(os.environ,GITHUB_WORKSPACE=td,RUNNER_TEMP=td,ANDROID_HOME=str(root/"sdk"),
                       PROBE_STEP_RESULTS=json.dumps(states),GITHUB_RUN_ID="123",
                       FAIL_DNS_DUMP="1" if name=="adb_diagnostic_error" else "0")
            subprocess.run(["bash","-e","-o","pipefail","-c",collector],
                           env=env,check=True,capture_output=True,text=True,timeout=20)
            artifact = root/"probe/artifact"
            m = json.loads((artifact/"artifact-manifest.json").read_text())
            records = {r["name"]:r for r in m["files"]}
            assert len(records)==len(m["files"])==24
            assert set(p.name for p in artifact.iterdir())==set(records)>=minimum_files, records
            assert not any(n.endswith(".apk") for n in records)
            assert all((artifact/n).stat().st_size>0 for n in records)
            assert m["stop_reason"]==cause, m
            assert re.fullmatch(r"\d+\.\d+\.\d+",(artifact/"python-version.txt").read_text().strip())
            assert m["failed_stage"]==(failed or {"invalid_summary":"probe","inconsistent_pass_summary":"probe","adb_diagnostic_error":"diagnostics"}.get(name)), m
            for n, r in records.items():
                if n != "artifact-manifest.json":
                    assert hashlib.sha256((artifact/n).read_bytes()).hexdigest()==r["sha256"]
                if r["status"] == "UNAVAILABLE":
                    assert r["reason"] and r["producer_stage"], r
                    if n.endswith(".json"):
                        assert json.loads((artifact/n).read_text())["status"]=="UNAVAILABLE"
                    else:
                        assert (artifact/n).read_text().startswith("UNAVAILABLE:")
            assert records["job-summary.json"]["status"]=="PRESENT"
            job=json.loads((artifact/"job-summary.json").read_text())
            missing=[n for n, r in records.items() if r["status"]=="UNAVAILABLE"]
            assert job["unavailable_files"]==missing
            evidence = re.search(r"      - name: Require complete evidence for a successful probe\n.*?        run: \|\n(.*)$", source, re.S)
            assert evidence
            gate=subprocess.run(["bash","-c",textwrap.dedent(evidence.group(1))],
                                env=env,capture_output=True,text=True,timeout=10)
            assert gate.returncode==(1 if name=="adb_diagnostic_error" else 0), (gate.stdout, gate.stderr)
            if name=="success": assert job["artifact_evidence"]=="COMPLETE"
            if name in {"source","offline","sdk","kvm","boot","build"}:
                assert records["probe-result.txt"]["status"]=="UNAVAILABLE"
            if name=="boot":
                assert records["emulator.log"]["status"]=="PRESENT"
            if name=="probe":
                assert records["probe-result.txt"]["status"]=="PRESENT"
                assert records["probe-summary.json"]["status"]=="PRESENT"
            if name=="invalid_summary":
                assert records["probe-summary.json"]["reason"]=="PROBE_SUMMARY_INVALID"
            if name=="adb_diagnostic_error":
                assert job["status"]=="FAIL" and job["probe"]["gate"]=="PASS"
                assert records["android-dns.txt"]["reason"]=="ADB_COLLECTION_FAILED"
                assert "partial-dns-diagnostic" in (artifact/"android-dns.txt").read_text()
            print("PASS artifact fixture " + name + " -> " + str(cause))


def workflow_step(source, step_name):
    # Read a literal run block using indentation; no PyYAML runtime dependency.
    lines=source.splitlines()
    start=lines.index("      - name: "+step_name)
    end=next((i for i in range(start+1,len(lines)) if lines[i].startswith("      - name: ")),len(lines))
    step=lines[start:end]
    code=step.index("        run: |")+1
    return textwrap.dedent("\n".join(step[code:]))+"\n"


def emergency_cases(source):
    primary=workflow_step(source,"Collect diagnostics even after failed steps")
    emergency=workflow_step(source,"Collect emergency diagnostics after collector failure")
    cases=[
        ("collector_directory_conflict", "COLLECTOR_ASSEMBLY_FAILED"),
        ("collector_invalid_json", "COLLECTOR_STEP_JSON_INVALID"),
        ("collector_malformed_step_schema", "COLLECTOR_STEP_JSON_INVALID"),
        ("collector_manifest_write_error", "COLLECTOR_MANIFEST_WRITE_OR_VALIDATION_FAILED"),
    ]
    for name,cause in cases:
        print("RUN emergency fixture "+name,flush=True)
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            out=root/"probe/out"
            out.mkdir(parents=True)
            version_path=out/"source-fetch.txt"
            version_path.write_text("SOURCE_FETCH_EXIT=0\n")
            (out/"probe-debug.apk").write_bytes(b"fixture that must be omitted")
            (out/"probe-summary.json").write_text(json.dumps({"gate":"PASS","classification":"DIRECT_PASS"}))
            env=dict(os.environ,GITHUB_WORKSPACE=td,RUNNER_TEMP=td,ANDROID_HOME=str(root/"sdk"),
                     GITHUB_RUN_ID="124",PRIMARY_COLLECTOR_OUTCOME="failure",PROBE_STEP_RESULTS="{}")
            if name=="collector_directory_conflict":
                (root/"probe/artifact").mkdir()
            elif name=="collector_invalid_json":
                env["PROBE_STEP_RESULTS"]="{broken"
            elif name=="collector_malformed_step_schema":
                env["PROBE_STEP_RESULTS"]='{"sdk":[]}'
            elif name=="collector_manifest_write_error":
                # Fault injection affects only the actual primary manifest write.
                (root/"sitecustomize.py").write_text(
                    "from pathlib import Path\n_original=Path.write_text\n"
                    "def fail_primary_manifest(self,*a,**k):\n"
                    "    if self.name=='artifact-manifest.json' and self.parent.name=='artifact':\n"
                    "        raise OSError('fixture: manifest write fault')\n"
                    "    return _original(self,*a,**k)\n"
                    "Path.write_text=fail_primary_manifest\n")
                env["PYTHONPATH"]=td
            command=["bash","-e","-o","pipefail","-c"]
            attempt=subprocess.run([*command,primary],env=env,capture_output=True,text=True,timeout=20)
            assert attempt.returncode != 0, (name,attempt.stdout)
            assert not (root/"probe/artifact/artifact-manifest.json").exists(), name
            fallback=subprocess.run([*command,emergency],env=env,capture_output=True,text=True,timeout=20)
            assert fallback.returncode == 0, (name,fallback.stdout,fallback.stderr)
            emergency_dir=root/"probe/artifact-emergency"
            manifest=json.loads((emergency_dir/"artifact-manifest.json").read_text())
            summary=json.loads((emergency_dir/"job-summary.json").read_text())
            byname={r["name"]:r for r in manifest["files"]}
            assert manifest["stop_reason"]==summary["reason"]==cause
            assert summary["status"]=="FAIL" and summary["failed_stage"]=="diagnostics"
            assert summary["primary_exit"]==str(attempt.returncode), summary
            assert len(byname)==24 and set(byname)=={p.name for p in emergency_dir.iterdir()}
            assert byname["probe-summary.json"]["status"]=="PRESENT" # preserved, does not change overall FAIL
            assert byname["source-fetch.txt"]["status"]=="PRESENT"
            assert byname["sdk-install-receipt.txt"]["status"]=="UNAVAILABLE"
            assert not any(n.endswith(".apk") for n in byname)
            for n,m in byname.items():
                b=(emergency_dir/n).read_bytes()
                assert b
                if n!="artifact-manifest.json":
                    assert hashlib.sha256(b).hexdigest()==m["sha256"]
                if m["status"]=="UNAVAILABLE":
                    assert m["stop_reason"]==cause and m["producer_stage"]
            print("PASS emergency fixture "+name+" -> "+cause)


def evidence_cases(source):
    source_cmd=workflow_step(source,"Fetch exact public source revision without checkout token")
    secret="ghp"+"_"+"not_a_real_fixture_token_12345"
    for name in ("source_fetch","sdk_install","sdk_licenses","curl_stderr"):
        print("RUN evidence fixture "+name,flush=True)
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            bin=root/"bin"
            bin.mkdir()
            env=dict(os.environ,PATH=str(bin)+":/usr/bin:/bin",GITHUB_WORKSPACE=td,RUNNER_TEMP=td,
                     GITHUB_REPOSITORY="fixture/probe",GITHUB_SHA="0"*40,ANDROID_HOME=str(root/"sdk"))
            fake_line="Authorization: Bearer "+secret
            fake_url="https://fixture-user:fixture-pass@example.invalid/api?token=fixture-secret"
            prefix="#!/bin/sh\n"
            def create(n,s):
                f=bin/n
                f.write_text(prefix+s)
                f.chmod(0o755)
            for script in ("host-network.sh","install-sdk.sh"):
                shutil.copyfile(ROOT/script,root/script)
            if name=="source_fetch":
                create("git", 'case "$*" in *fetch*) printf "%s\\n" "network fetch failed" "'+fake_line+'" "'+fake_url+'" >&2; exit 41;; *) exit 0;; esac\n')
                cmd=["bash","-e","-o","pipefail","-c",source_cmd]
                out=root/"probe/out/source-fetch.txt"
                exit_expected,excerpt=41,"SOURCE_FETCH_EXIT=41"
            elif name.startswith("sdk_"):
                failarg="--install" if name=="sdk_install" else "--licenses"
                n=43 if name=="sdk_install" else 44
                create("sdkmanager",'case "$*" in *'+failarg+'*) printf "%s\\n" "SDK diagnostic error" "'+fake_line+'" "'+fake_url+'" >&2; exit '+str(n)+';; *) exit 0;; esac\n')
                cmd=["bash","install-sdk.sh"]
                out=root/"out/sdk-install-receipt.txt"
                exit_expected,excerpt=n,"SDK_SCRIPT_EXIT="+str(n)
            else:
                create("curl",'printf "%s\\n" "curl diagnostic error" "'+fake_line+'" "'+fake_url+'" >&2; exit 6\n')
                cmd=["bash","host-network.sh"]
                out=root/"out/host-network.txt"
                exit_expected,excerpt=0,"curl_rc=6"
            attempt=subprocess.run(cmd,cwd=root,env=env,timeout=20,capture_output=True,text=True)
            assert attempt.returncode==exit_expected,(name,attempt.returncode,attempt.stderr)
            data=out.read_text()
            assert excerpt in data and ("diagnostic error" in data or "network fetch failed" in data)
            for forbidden in (secret,"fixture-user","fixture-pass","fixture-secret"):
                assert forbidden not in data,(name,forbidden)
            if name=="sdk_install": assert "SDK_INSTALL_EXIT=43" in data
            if name=="sdk_licenses": assert "SDK_LICENSES_EXIT=44" in data
            if name=="source_fetch": assert "SOURCE_PHASE=fetch" in data
            print("PASS evidence fixture "+name+" -> "+excerpt+"; credentials redacted")


def sdk_dependency_cases(source):
    sdk_step = workflow_step(source, "Install Android SDK API 35, Build Tools 35.0.0 and API 33 system image")
    collector = workflow_step(source, "Collect diagnostics even after failed steps")
    sdk_script = (ROOT/"install-sdk.sh").read_text()
    assert sdk_step.index("apt-get -o APT::Update::Error-Mode=any update") < sdk_step.index("apt-get install -y --no-install-recommends libpulse0") < sdk_step.index('readlink -e -- "$pulse_path"') < sdk_step.index("ldconfig -p") < sdk_step.index("bash install-sdk.sh --append-receipt")
    assert sdk_script.index("run_sdk_stage SDK_INSTALL") < sdk_script.index("run_logged EMULATOR_VERSION") < sdk_script.index("LC_ALL=C ldd")
    assert re.search(r"id: diagnostics\n\s+if: always\(\)", source)
    assert re.search(r"id: emergency\n\s+if: always\(\) &&", source)
    assert "if: always() && (steps.diagnostics.outcome == 'success' || steps.emergency.outcome == 'success')" in source
    print("PASS SDK fixture static dependency order and failure-safe collector")
    stages = ("source","offline","host","sdk","kvm","boot","build","probe")
    base_order = ["APT_UPDATE","APT_INSTALL","LIBPULSE_FILE","LDCONFIG","CACHE_LINK",
                  "SDK_LICENSES","SDK_INSTALL","SDK_LIST","EMULATOR_VERSION"]
    ldd_order = base_order + ["LDD_LAUNCHER","LDD_QEMU"]
    cases = (
        ("success", 0, None, ldd_order, "EMULATOR_VERSION_EXIT=0"),
        ("inherited_sigpipe_ignored", 0, None, ldd_order, "SDK_LICENSES_YES_EXIT=141"),
        ("license_feeder_real_failure", 1, "SDK_LOG_CAPTURE_FAILED", base_order[:6], "SDK_LICENSES_YES_EXIT=1"),
        ("license_feeder_and_command_failure", 44, "SDK_LICENSE_ACCEPTANCE_FAILED", base_order[:6], "SDK_LICENSES_YES_EXIT=1"),
        ("qemu_sdk_paths", 0, None, ldd_order, "EMULATOR_LDD_QEMU_BUNDLED_LIBRARY_DIRS=lib64:lib64/qt/lib"),
        ("qemu_sdk_paths_missing_dependency", 1, "SDK_EMULATOR_SHARED_LIBRARIES_MISSING", ldd_order, "EMULATOR_LDD_QEMU_BUNDLED_LIBRARY_DIRS=lib64:lib64/qt/lib"),
        ("qemu_missing_dep", 1, "SDK_EMULATOR_SHARED_LIBRARIES_MISSING", ldd_order, "EMULATOR_VERSION_EXIT=0"),
        ("launcher_missing_dep", 1, "SDK_EMULATOR_SHARED_LIBRARIES_MISSING", ldd_order, "EMULATOR_VERSION_EXIT=0"),
        ("ldd_failed_alone", 17, "SDK_EMULATOR_LDD_FAILED", ldd_order, "EMULATOR_LDD_QEMU_EXIT=17"),
        ("qemu_absent", 2, "SDK_EMULATOR_BINARY_MISSING_OR_NOT_EXECUTABLE", ldd_order[:-1], "EMULATOR_LDD_QEMU_TARGET_EXIT=2"),
        ("launcher_absent", 127, "SDK_EMULATOR_BINARY_MISSING_OR_NOT_EXECUTABLE", base_order[:-1]+["LDD_QEMU"], "EMULATOR_LDD_LAUNCHER_TARGET_EXIT=2"),
        ("license_sanitizer", 73, "SDK_LOG_CAPTURE_FAILED", base_order[:6], "SDK_LICENSES_SANITIZER_EXIT=73"),
        ("install_sanitizer", 73, "SDK_LOG_CAPTURE_FAILED", base_order[:7], "SDK_INSTALL_SANITIZER_EXIT=73"),
        ("install_tail", 74, "SDK_LOG_CAPTURE_FAILED", base_order[:7], "SDK_INSTALL_TAIL_EXIT=74"),
        ("ldd_sanitizer", 73, "SDK_LOG_CAPTURE_FAILED", ldd_order, "EMULATOR_LDD_QEMU_LOG_SANITIZER_EXIT=73"),
        ("ldd_tail", 74, "SDK_LOG_CAPTURE_FAILED", ldd_order, "EMULATOR_LDD_QEMU_LOG_TAIL_EXIT=74"),
        ("install_command_failure", 43, "SDK_INSTALL_FAILED", base_order[:7], "SDK_INSTALL_EXIT=43"),
        ("install_and_sanitizer_failure", 43, "SDK_INSTALL_FAILED", base_order[:7], "SDK_INSTALL_SANITIZER_EXIT=73"),
        ("license_command_failure", 44, "SDK_LICENSE_ACCEPTANCE_FAILED", base_order[:6], "SDK_LICENSES_EXIT=44"),
        ("list_command_failure", 45, "SDK_LIST_FAILED", base_order[:8], "SDK_LIST_EXIT=45"),
        ("sdkmanager_absent", 2, "SDKMANAGER_NOT_FOUND", base_order[:5], "SDKMANAGER_NOT_FOUND"),
        ("wrong_cache_target", 1, "SDK_LIBPULSE_NOT_REGISTERED", base_order[:5], "SDK_LIBPULSE_CACHE_EXIT=1"),
        ("unregistered", 1, "SDK_LIBPULSE_NOT_REGISTERED", base_order[:4], "SDK_LIBPULSE_CACHE_EXIT=1"),
        ("ldconfig_failure", 19, "SDK_LDCONFIG_FAILED", base_order[:4], "SDK_LDCONFIG_EXIT=19"),
        ("missing_file", 1, "SDK_LIBPULSE_FILE_NOT_FOUND", base_order[:3], "SDK_LIBPULSE_FILE_EXIT=1"),
        ("file_not_readable", 1, "SDK_LIBPULSE_FILE_NOT_READABLE", base_order[:3], "SDK_LIBPULSE_FILE_EXIT=1"),
        ("apt_update_failure", 97, "SDK_APT_UPDATE_FAILED", base_order[:1], "SDK_APT_UPDATE_EXIT=97"),
        ("apt_install_failure", 100, "SDK_APT_INSTALL_LIBPULSE0_FAILED", base_order[:2], "SDK_APT_INSTALL_LIBPULSE0_EXIT=100"),
        ("missing_other_libs", 127, "SDK_EMULATOR_SHARED_LIBRARIES_MISSING", base_order+["LDD_LAUNCHER","LDD_QEMU"], "EMULATOR_VERSION_EXIT=127"),
        ("ldd_does_not_find_problem", 23, "SDK_EMULATOR_VERSION_FAILED", base_order+["LDD_LAUNCHER","LDD_QEMU"], "EMULATOR_VERSION_EXIT=23"),
    )
    for name, rc, cause, order, marker in cases:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            folder = root/"probe"
            folder.mkdir()
            for script in ("host-network.sh", "install-sdk.sh"):
                shutil.copyfile(ROOT/script,folder/script)
            sdk=root/"sdk"
            bin=root/"bin"
            bin.mkdir()
            stub_pulse=root/"libpulse-installed"
            stub_pulse.touch()
            def stub(path, body):
                path.parent.mkdir(parents=True,exist_ok=True)
                path.write_text("#!/bin/sh\nset -eu\n"+textwrap.dedent(body))
                path.chmod(0o755)
            stub(bin/"sudo", 'exec "$@"\n')
            stub(bin/"apt-get", """
                case "$*" in
                  '-o APT::Update::Error-Mode=any update')
                    echo APT_UPDATE >> "$TRACE"
                    if [ "$CASE" = apt_update_failure ]; then echo fixture-apt-update-error >&2; exit 97; fi ;;
                  'install -y --no-install-recommends libpulse0')
                    echo APT_INSTALL >> "$TRACE"
                    if [ "$CASE" = apt_install_failure ]; then echo fixture-apt-install-error >&2; exit 100; fi ;;
                  *) exit 99 ;;
                esac
                """)
            stub(bin/"readlink", """
                case "$3" in
                  /usr/lib/x86_64-linux-gnu/libpulse.so.0)
                    echo LIBPULSE_FILE >> "$TRACE"
                    if [ "$CASE" = missing_file ]; then exit 1; fi
                    if [ "$CASE" = file_not_readable ]; then echo "$STUB_PULSE.nonexistent"; exit; fi ;;
                  /lib/x86_64-linux-gnu/libpulse.so.0)
                    echo CACHE_LINK >> "$TRACE"
                    if [ "$CASE" = wrong_cache_target ]; then echo "$STUB_PULSE.other"; exit; fi ;;
                  *) exit 98 ;;
                esac
                echo "$STUB_PULSE"
                """)
            stub(bin/"ldconfig", '''
                [ "$*" = "-p" ]
                echo LDCONFIG >> "$TRACE"
                if [ "$CASE" = ldconfig_failure ]; then echo fixture-ldconfig-error >&2; exit 19; fi
                if [ "$CASE" = unregistered ]; then
                  echo "libpulse.so.0.bad (libc6,x86-64) => /lib/x86_64-linux-gnu/libpulse.so.0"
                else
                  echo "libpulse.so.0 (libc6,x86-64) => /lib/x86_64-linux-gnu/libpulse.so.0"
                fi
                ''')
            if name!="sdkmanager_absent":
                stub(sdk/"cmdline-tools/latest/bin/sdkmanager", '''
                    case "$2" in
                      --licenses)
                        echo SDK_LICENSES >> "$TRACE"; echo fixture-licenses
                        case "$CASE" in license_command_failure|license_feeder_and_command_failure) exit 44 ;; esac ;;
                      --install)
                        echo SDK_INSTALL >> "$TRACE"; echo fixture-install
                        case "$CASE" in
                          install_sanitizer|install_and_sanitizer_failure)
                            head -c 262144 /dev/zero | tr '\\000' x; printf '\\n' ;;
                        esac
                        case "$CASE" in install_command_failure|install_and_sanitizer_failure) exit 43 ;; esac ;;
                      --list_installed)
                        echo SDK_LIST >> "$TRACE"; echo fixture-list
                        if [ "$CASE" = list_command_failure ]; then exit 45; fi ;;
                      *) exit 98 ;;
                    esac
                    ''')
            if name!="launcher_absent":
                stub(sdk/"emulator/emulator", '''
                    [ "$*" = "-version" ]
                    echo EMULATOR_VERSION >> "$TRACE"
                    if [ "$CASE" = missing_other_libs ]; then echo fixture-emulator-loader-error >&2; exit 127; fi
                    if [ "$CASE" = ldd_does_not_find_problem ]; then exit 23; fi
                    ''')
            if name!="qemu_absent":
                stub(sdk/"emulator/qemu/linux-x86_64/qemu-system-x86_64", "exit 98\n")
            if name.startswith("qemu_sdk_paths"):
                (sdk/"emulator/lib64/qt/lib").mkdir(parents=True)
            stub(bin/"ldd", '''
                case "$1" in
                  */emulator)
                    echo LDD_LAUNCHER >> "$TRACE"
                    case "$CASE" in qemu_sdk_paths*) [ "${LD_LIBRARY_PATH:-}" = /unrelated/runner/lib ] || exit 89 ;; esac
                    echo "libc.so.6 => /fixture/libc.so.6"
                    if [ "$CASE" = launcher_missing_dep ]; then echo "libfixture.so.5 => not found"; fi ;;
                  */qemu-system-x86_64)
                    echo LDD_QEMU >> "$TRACE"
                    echo fixture-ldd-qemu
                    case "$CASE" in
                      missing_other_libs) printf '%s\n' "libother.so.2 => not found" "libextra.so.7 => not found" ;;
                      qemu_sdk_paths*)
                        expected="$ANDROID_HOME/emulator/lib64:$ANDROID_HOME/emulator/lib64/qt/lib"
                        [ "${LD_LIBRARY_PATH:-}" = "$expected" ] || { echo "libbundled.so => not found"; exit; }
                        echo "libbundled.so => $ANDROID_HOME/emulator/lib64/libbundled.so"
                        if [ "$CASE" = qemu_sdk_paths_missing_dependency ]; then echo "libunavailable.so => not found"; fi ;;
                      qemu_missing_dep) echo "libfixture.so.5 => not found" ;;
                      ldd_failed_alone|ldd_does_not_find_problem) echo fixture-ldd-error >&2; exit 17 ;;
                    esac ;;
                  *) exit 98 ;;
                esac
                ''')
            (folder/"host-network.sh").rename(folder/"real-sanitizer.sh")
            stub(folder/"host-network.sh", '''
                IFS= read -r line || true
                case "$CASE:$line" in
                  license_sanitizer:fixture-licenses|install_sanitizer:fixture-install|install_and_sanitizer_failure:fixture-install|ldd_sanitizer:fixture-ldd-qemu) exit 73 ;;
                esac
                { if [ -n "$line" ]; then printf '%s\n' "$line"; fi; cat; } | bash real-sanitizer.sh "$@"
                ''')
            stub(bin/"tail", '''
                IFS= read -r line || true
                case "$CASE:$line" in
                  install_tail:fixture-install|ldd_tail:fixture-ldd-qemu) exit 74 ;;
                esac
                { if [ -n "$line" ]; then printf '%s\n' "$line"; fi; cat; } | /usr/bin/tail "$@"
                ''')
            if name in {"license_feeder_real_failure","license_feeder_and_command_failure"}:
                stub(bin/"yes", "echo fixture-feeder-write-error >&2; exit 1\n")
            trace=root/"commands.txt"
            env=dict(os.environ,PATH=str(bin)+":/usr/bin:/bin",CASE=name,TRACE=str(trace),
                     STUB_PULSE=str(stub_pulse),ANDROID_HOME=str(sdk),GITHUB_PATH=str(root/"actions-path"),
                     GITHUB_WORKSPACE=td,RUNNER_TEMP=td,GITHUB_RUN_ID="123",GITHUB_RUN_ATTEMPT="1")
            if name.startswith("qemu_sdk_paths"):
                env["LD_LIBRARY_PATH"]="/unrelated/runner/lib"
            cmd=["bash","-e","-o","pipefail","-c"]
            launch=cmd
            if name=="inherited_sigpipe_ignored":
                # Show the previous unguarded feeder really exits 1 on this exact condition.
                old=subprocess.run([*cmd, """trap '' PIPE; set +e; yes | head -n 1 >/dev/null; echo "${PIPESTATUS[*]}" """],
                                   env=env,capture_output=True,text=True,timeout=5)
                assert old.stdout.strip()=="1 0" and "Broken pipe" in old.stderr, old
                launch=["bash","-c","""trap '' PIPE; exec "$@" """, "ignored-pipe", *cmd]
            attempt=subprocess.run([*launch,sdk_step],env=env,capture_output=True,text=True,timeout=20)
            raw=(folder/"out/sdk-install-receipt.txt").read_text()
            assert attempt.returncode==rc and f"SDK_STEP_EXIT={rc}" in raw and marker in raw, (name,attempt,raw)
            assert trace.read_text().splitlines()==order, (name,trace.read_text())
            if not rc:
                assert "SDK_INSTALL_OK" in raw and "SDK_LIBPULSE_CACHE_PATH=/lib/x86_64-linux-gnu/libpulse.so.0" in raw
                assert "SDK_LICENSES_YES_EXIT=141" in raw
                for stage in ("SDK_LICENSES","SDK_INSTALL","SDK_LIST","EMULATOR_VERSION","EMULATOR_LDD_LAUNCHER_LOG","EMULATOR_LDD_QEMU_LOG"):
                    for status in ("EXIT","SANITIZER_EXIT","TAIL_EXIT"):
                        assert f"{stage}_{status}=0" in raw
                assert "EMULATOR_LDD_LAUNCHER_EXIT=0" in raw and "EMULATOR_LDD_QEMU_EXIT=0" in raw
            else:
                assert f"SDK_FAILURE_REASON={cause}" in raw
                outcomes={stage:{"outcome":"success" if i<3 else "failure" if i==3 else "skipped"}
                          for i,stage in enumerate(stages)}
                env["PROBE_STEP_RESULTS"]=json.dumps(outcomes)
                collected=subprocess.run([*cmd,collector],env=env,capture_output=True,text=True,timeout=20)
                assert collected.returncode==0,(name,collected.stderr)
                out=folder/"artifact"
                summary=json.loads((out/"job-summary.json").read_text())
                manifest=json.loads((out/"artifact-manifest.json").read_text())
                assert summary["reason"]==manifest["stop_reason"]==cause and summary["sdk_exit_code"]==rc
                assert len(manifest["files"])==24 and (out/"sdk-install-receipt.txt").read_text()==raw
                assert "SDK_INSTALL_OK" not in raw and "SDK_INSTALL_OK" not in attempt.stdout
                assert summary["sdk_exit_codes"]["SDK_STEP_EXIT"]==rc
                for file in manifest["files"]:
                    if file["name"]!="artifact-manifest.json":
                        assert hashlib.sha256((out/file["name"]).read_bytes()).hexdigest()==file["sha256"]
                if name in {"license_feeder_real_failure","license_feeder_and_command_failure"}:
                    assert "fixture-feeder-write-error" in attempt.stderr
                    assert summary["sdk_exit_codes"]["SDK_LICENSES_YES_EXIT"]==1
                    assert summary["sdk_exit_codes"]["SDK_LICENSES_EXIT"]==(44 if name.endswith("_and_command_failure") else 0)
                    assert "SDK_LICENSE_FEEDER_FAILED" in summary["sdk_diagnostic_reasons"]
                    assert "SDK_LOG_CAPTURE_FAILED" in summary["sdk_diagnostic_reasons"]
                if "SANITIZER_EXIT" in marker or "TAIL_EXIT" in marker:
                    assert "SDK_LOG_CAPTURE_FAILED" in summary["sdk_diagnostic_reasons"]
                    code, value = marker.split("=")
                    assert summary["sdk_exit_codes"][code]==int(value)
                    assert summary["sdk_exit_codes"][code.rsplit("_",2)[0]+"_EXIT"]==(43 if name=="install_and_sanitizer_failure" else 0)
                if name=="qemu_sdk_paths_missing_dependency":
                    assert [(x["library"],x["ldd_exit_code"]) for x in summary["sdk_missing_libraries"]]==[("libunavailable.so",0)]
                if name in {"qemu_missing_dep","launcher_missing_dep","missing_other_libs"}:
                    paths={x["target"] for x in summary["sdk_missing_libraries"]}
                    assert paths==({"emulator/emulator"} if name=="launcher_missing_dep" else
                                   {"emulator/qemu/linux-x86_64/qemu-system-x86_64"})
                    assert {x["library"] for x in summary["sdk_missing_libraries"]}==(
                        {"libfixture.so.5"} if name!="missing_other_libs" else {"libother.so.2","libextra.so.7"})
                    assert all(x["ldd_exit_code"]==0 for x in summary["sdk_missing_libraries"])
                if name in {"ldd_failed_alone","ldd_does_not_find_problem"}:
                    assert summary["sdk_missing_libraries"]==[]
                    assert summary["sdk_exit_codes"]["EMULATOR_LDD_QEMU_EXIT"]==17
                    assert "SDK_EMULATOR_LDD_FAILED" in summary["sdk_diagnostic_reasons"]
                assert next(x for x in manifest["files"] if x["name"]=="sdk-install-receipt.txt")["status"]=="PRESENT"
            if name=="missing_other_libs":
                assert re.findall(r"^EMULATOR_LDD_MISSING=(.+)$",raw,re.M)==["libother.so.2","libextra.so.7"]
                assert "EMULATOR_LDD_EXIT=0" in raw
            if name=="ldd_does_not_find_problem":
                assert "EMULATOR_LDD_EXIT=17" in raw and "EMULATOR_LDD_MISSING=" not in raw
            print(f"PASS SDK fixture {name} -> exit {rc}; {cause or 'SDK_INSTALL_OK'}; {marker}")


def boot_gate_cases(workflow):
    step = workflow_step(workflow, "Create and boot clean Android 13 x86_64 AVD")
    collector = workflow_step(workflow, "Collect diagnostics even after failed steps")
    cases = (
        ("registered", None, 0, True),
        ("registry_missing", "AVD_REGISTRY_INI_MISSING", 1, False),
        ("wrong_avd_home", "AVD_REGISTRY_INI_MISSING", 1, False),
        ("tools_disagree", "AVD_MANAGER_EMULATOR_REGISTRY_MISMATCH", 1, False),
        ("wrong_registered_path", "AVD_REGISTRY_PATH_MISMATCH", 1, False),
        ("config_missing", "AVD_CONFIG_INI_MISSING", 1, False),
        ("config_malformed", "AVD_CONFIG_INI_INVALID", 1, False),
        ("wrong_image_reference", "AVD_CONFIG_IMAGE_PATH_MISMATCH", 1, False),
        ("system_image_missing", "AVD_SYSTEM_IMAGE_MISSING", 1, False),
        ("wrong_image_identity", "AVD_SYSTEM_IMAGE_IDENTITY_MISMATCH", 1, False),
        ("immediate_exit", "AVD_UNKNOWN_AT_LAUNCH", 23, True),
        ("immediate_exit_while_adb_hangs", "EMULATOR_PROCESS_EXITED", 42, True),
        ("adb_delayed_then_ready", None, 0, True),
        ("wrong_runtime_release", "WRONG_ANDROID_RELEASE", 1, True),
    )
    fake = r"""
import os, pathlib, sys, time
P = pathlib.Path
case = os.environ["BOOT_CASE"]
trace = P(os.environ["BOOT_TRACE"])
def event(s):
    with trace.open("a") as f: f.write(s + "\n")
name = "rahyab_api33"
kind = P(sys.argv[0]).name
args = sys.argv[1:]
home = P(os.environ["ANDROID_AVD_HOME"])
assert home.is_absolute() and home == P(os.environ["ANDROID_USER_HOME"])/"avd"
assert home == P(os.environ["ANDROID_SDK_HOME"])/".android"/"avd"
if kind == "avdmanager":
    if args[:2] == ["create", "avd"]:
        event("CREATE")
        assert args[args.index("--package")+1] == "system-images;android-33;default;x86_64"
        avd = P(args[args.index("--path")+1])
        assert avd == home / (name+".avd")
        avd.mkdir()
        ini = home / (name+".ini")
        if case == "wrong_avd_home":
            ini = P(os.environ["GITHUB_WORKSPACE"]) / (name+".ini")
        if case != "registry_missing":
            path = avd if case != "wrong_registered_path" else home/"other.avd"
            ini.write_text(f"target=android-33\npath={path}\npath.rel=avd/{name}.avd\n")
        if case != "config_missing":
            image = "system-images/android-33/default/x86_64/" if case != "wrong_image_reference" else "system-images/android-34/default/x86_64/"
            cfg = f"abi.type=x86_64\nhw.cpu.arch=x86_64\ntag.id=default\nimage.sysdir.1={image}\n"
            if case == "config_malformed":
                cfg += "abi.type=x86_64\n"
            (avd/"config.ini").write_text(cfg)
    else:
        assert args == ["list","avd"]
        event("MANAGER_LIST")
        print(f"    Name: {name}\n  Device: pixel_2\n    Path: {home}/{name}.avd\n  Target: Default Android System Image")
elif kind == "emulator":
    if args == ["-list-avds"]:
        event("EMULATOR_LIST")
        if case != "tools_disagree": print(name)
    else:
        assert args[args.index("-port")+1] == "5554" and args[args.index("-accel")+1] == "on"
        assert "-no-snapshot" in args and "-wipe-data" in args
        event("LAUNCH")
        print("fixture complete emulator evidence", flush=True)
        if case == "immediate_exit":
            print("Unknown AVD name [rahyab_api33]", flush=True)
            sys.exit(23)
        if case == "immediate_exit_while_adb_hangs":
            time.sleep(.25)
            print("terminal fixture error", flush=True)
            sys.exit(42)
        time.sleep(8)
elif kind == "adb":
    if args == ["start-server"]: event("ADB_SERVER")
    elif args == ["devices"]: print("List of devices attached")
    else:
        assert args[:2] == ["-s","emulator-5554"]
        args = args[2:]
        if args == ["get-state"]:
            event("ADB_POLL")
            if case == "immediate_exit_while_adb_hangs":
                time.sleep(8)
            if case == "adb_delayed_then_ready" and trace.read_text().count("ADB_POLL") < 3:
                sys.exit(1)
            print("device")
        elif args[:2] == ["shell","getprop"]:
            event("PROP_"+args[-1])
            print({"sys.boot_completed":"1","ro.build.version.sdk":"33","ro.product.cpu.abi":"x86_64",
                   "ro.build.version.release":"14" if case == "wrong_runtime_release" else "13"}[args[-1]])
        else: print("null")
"""
    for case, reason, rc, launch in cases:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            work = root/"probe"
            (work/"out").mkdir(parents=True)
            sdk = root/"sdk"
            bindir = root/"bin"
            bindir.mkdir()
            image = sdk/"system-images/android-33/default/x86_64"
            image.mkdir(parents=True)
            for part in ("system.img", "vendor.img", "kernel-ranchu", "ramdisk.img", "userdata.img"):
                if not (case == "system_image_missing" and part == "system.img"):
                    (image/part).write_bytes(b"fixture")
            api = 34 if case == "wrong_image_identity" else 33
            (image/"source.properties").write_text(f"AndroidVersion.ApiLevel={api}\nSystemImage.Abi=x86_64\nSystemImage.TagId=default\n")
            for path in (bindir/"avdmanager", bindir/"adb", sdk/"emulator/emulator"):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("#!/usr/bin/env python3\n"+fake)
                path.chmod(0o755)
            trace = root/"trace"
            env = dict(os.environ, PATH=str(bindir)+":/usr/bin:/bin", GITHUB_WORKSPACE=td,
                       ANDROID_HOME=str(sdk), RUNNER_TEMP=td, BOOT_CASE=case, BOOT_TRACE=str(trace),
                       GITHUB_RUN_ID="124", GITHUB_RUN_ATTEMPT="1", ANDROID_AVD_HOME="/stale/avd",
                       ANDROID_USER_HOME="/stale/user", ANDROID_SDK_HOME="/stale/sdk")
            cmd = ["bash","-e","-o","pipefail","-c"]
            started = time.monotonic()
            result = subprocess.run([*cmd,step],env=env,capture_output=True,text=True,timeout=12)
            elapsed = time.monotonic()-started
            pid = work/"out/emulator.pid"
            if pid.exists():
                try: os.kill(int(pid.read_text()), 15)
                except ProcessLookupError: pass
            boot_log = (work/"out/boot-check.txt").read_text()
            observed = trace.read_text() if trace.exists() else ""
            assert result.returncode == rc, (case,result,boot_log)
            assert ("LAUNCH\n" in observed) is launch, (case,observed)
            assert "AVD_INHERITED_ANDROID_AVD_HOME=/stale/avd" in boot_log
            if reason:
                assert f"BOOT_FAILURE_REASON={reason}\n" in boot_log
            else:
                assert "AVD_REGISTRATION_VERIFIED" in boot_log and "BOOT_COMPLETED=1" in boot_log
                assert "ANDROID_API=33" in boot_log and "ANDROID_RELEASE=13" in boot_log
            if case.startswith("immediate_exit"):
                assert elapsed < 3, (case,elapsed)
                assert f"EMULATOR_EXIT_CODE={rc}" in boot_log and "EMULATOR_LOG_TAIL_BEGIN" in boot_log
                if case.endswith("adb_hangs"): assert "ADB_POLL" in observed
            if case == "adb_delayed_then_ready":
                assert observed.count("ADB_POLL") >= 3
            if case == "wrong_avd_home":
                assert (root/"rahyab_api33.ini").is_file()
            env["PROBE_STEP_RESULTS"] = json.dumps({k:{"outcome":v} for k,v in (
                ("source","success"),("offline","success"),("host","success"),("sdk","success"),("kvm","success"),
                ("boot","failure" if reason else "success"),("build","skipped"),("probe","skipped"))})
            col = subprocess.run([*cmd,collector],env=env,capture_output=True,text=True,timeout=10)
            assert col.returncode == 0, (case,col.stderr)
            delivered = work/"artifact"
            manifest = json.loads((delivered/"artifact-manifest.json").read_text())
            summary = json.loads((delivered/"job-summary.json").read_text())
            assert len(manifest["files"]) == len(list(delivered.iterdir())) == 24
            if reason:
                assert summary["reason"] == manifest["stop_reason"] == reason
                assert summary["boot_exit_code"] == rc
            if case.startswith("immediate_exit"):
                assert summary["emulator_exit_code"] == rc
                assert "fixture complete emulator evidence" in (delivered/"emulator.log").read_text()
            for item in manifest["files"]:
                if item["name"] != "artifact-manifest.json":
                    assert hashlib.sha256((delivered/item["name"]).read_bytes()).hexdigest() == item["sha256"]
            print(f"PASS boot fixture {case} -> {reason or 'BOOT_COMPLETED'}; exit {rc}; Artifact 24/24")


if __name__ == "__main__":
    run_verifier_cases()
    run_harness_cases()
    run_host_script_cases()
    run_artifact_cases()
    path = pathlib.Path(os.environ.get("PROBE_WORKFLOW_FILE",ROOT.parent/".github/workflows/probe.yml"))
    workflow = path.read_text(encoding="utf-8")
    emergency_cases(workflow)
    evidence_cases(workflow)
    sdk_dependency_cases(workflow)
    boot_gate_cases(workflow)
