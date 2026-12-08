#!/usr/bin/env python3
import ipaddress
import json
import pathlib
import re
import sys

# Static endpoint policy, independent of ipaddress.is_global/is_reserved.
# Reference: IANA IPv4/IPv6 Special-Purpose Address Registries (2025-10-09).
# Ordinary global unicast and explicitly assigned routing anycast are allowed.
# Translation, tunneling and identifier prefixes are not endpoint evidence here.
RULES = tuple((ipaddress.ip_network(net), cause) for net, cause in (
    ("0.0.0.0/32","UNSPECIFIED"), ("::/128","UNSPECIFIED"),
    ("127.0.0.0/8","LOOPBACK"), ("::1/128","LOOPBACK"),
    ("224.0.0.0/4","MULTICAST"), ("ff00::/8","MULTICAST"),
    ("::ffff:0:0/96","IPV4_MAPPED"),
    ("192.0.2.0/24","DOCUMENTATION"), ("198.51.100.0/24","DOCUMENTATION"),
    ("203.0.113.0/24","DOCUMENTATION"), ("2001:db8::/32","DOCUMENTATION"), ("3fff::/20","DOCUMENTATION"),
    ("192.0.0.9/32",None), ("192.0.0.10/32",None),
    ("2001:1::1/128",None), ("2001:1::2/128",None), ("2001:1::3/128",None),
    ("2001:3::/32",None), ("2001:4:112::/48",None),
    ("192.0.0.0/29","SPECIAL_IPV4_SERVICE_CONTINUITY"), ("192.0.0.170/31","SPECIAL_NAT64_DISCOVERY"),
    ("192.0.0.8/32","SPECIAL_IPV4_DUMMY"),
    ("192.0.0.0/24","SPECIAL_PROTOCOL_ASSIGNMENT"), ("2001:2::/48","SPECIAL_BENCHMARK"),
    ("198.18.0.0/15","SPECIAL_BENCHMARK"), ("2001::/32","SPECIAL_TEREDO"),
    ("2001:10::/28","DEPRECATED_ORCHID"), ("2001:20::/28","SPECIAL_ORCHID"),
    ("2001:30::/28","SPECIAL_ENTITY_TAG"), ("2001::/23","SPECIAL_PROTOCOL_ASSIGNMENT"),
    ("64:ff9b::/96","SPECIAL_TRANSLATION"), ("64:ff9b:1::/48","SPECIAL_TRANSLATION"),
    ("100::/64","SPECIAL_DISCARD"), ("100:0:0:1::/64","SPECIAL_DUMMY"),
    ("192.88.99.2/32","SPECIAL_6A44_RELAY_ANYCAST"),
    ("192.88.99.0/24","SPECIAL_6TO4_RELAY"), ("2002::/16","SPECIAL_6TO4"),
    ("5f00::/16","SPECIAL_SRV6"), ("fec0::/10","DEPRECATED_SITE_LOCAL"),
    ("0.0.0.0/8","SPECIAL_THIS_NETWORK"), ("240.0.0.0/4","RESERVED"),
    ("169.254.0.0/24","LINK_LOCAL_RESERVED"), ("169.254.255.0/24","LINK_LOCAL_RESERVED"),
))
LOCAL_LINK = tuple(map(ipaddress.ip_network, ("169.254.0.0/16","fe80::/10")))
LOCAL_PRIVATE = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
)))
V6_GLOBAL = ipaddress.ip_network("2000::/3")


def ip_issue(value, public):
    if not isinstance(value, str):
        return "INVALID_IP"
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "INVALID_IP"
    local_link = any(ip in net for net in LOCAL_LINK)
    if ip.version == 6 and ip.scope_id is not None:
        if not local_link or not re.fullmatch(r"[a-zA-Z0-9_.-]+", ip.scope_id):
            return "INVALID_SCOPE"
    for net, cause in RULES:
        if ip in net:
            return cause
    if local_link:
        return "LINK_LOCAL" if public else None
    if any(ip in net for net in LOCAL_PRIVATE):
        return "PRIVATE_OR_SHARED" if public else None
    if ip.version == 6 and ip not in V6_GLOBAL:
        return "OUTSIDE_GLOBAL_UNICAST"
    return None


def strict_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def invalid_constant(_):
    raise ValueError("nonfinite JSON value")


def callback_issues(d):
    flags = {
        "callback_network_changed": "DEFAULT_NETWORK_CHANGED_DURING_TEST",
        "callback_network_lost": "DEFAULT_NETWORK_LOST_DURING_TEST",
        "callback_validation_lost": "DEFAULT_NETWORK_VALIDATION_LOST_DURING_TEST",
        "callback_proxy_seen": "DIRECT_SYSTEM_PROXY_OBSERVED",
        "callback_event_overflow": "CALLBACK_EVENT_OVERFLOW",
    }
    out = []
    for key, reason in flags.items():
        if key not in d:
            out.append("CALLBACK_FIELD_MISSING:" + key)
        elif type(d[key]) is not bool:
            out.append("CALLBACK_FIELD_NOT_BOOLEAN:" + key)
        elif d[key] is True:
            out.append(reason)
    for k in ("callback_ready","callback_fenced"):
        if d.get(k) is not True:
            out.append(k.upper() + "_NOT_CONFIRMED")
    events = d.get("callback_events")
    start = d.get("transactions_started_elapsed_ms")
    ended = d.get("transactions_ended_elapsed_ms")
    fence = d.get("callback_fence_elapsed_ms")
    if any(type(x) is not int for x in (start, ended, fence)) or not 0 <= start <= ended <= fence:
        return out + ["CALLBACK_FENCE_TIMESTAMPS_INVALID"]
    if not isinstance(events, list) or not 1 <= len(events) <= 256:
        return out + ["CALLBACK_TIMELINE_MISSING_OR_INVALID"]
    previous = -1
    initial = set()
    for seq, event in enumerate(events, 1):
        if not isinstance(event, dict):
            return out + ["CALLBACK_EVENT_INVALID"]
        kind, t = event.get("kind"), event.get("elapsed_realtime_ms")
        same = event.get("same_initial_network")
        if (type(event.get("sequence")) is not int or event["sequence"] != seq
                or type(t) is not int or not previous <= t <= fence or t < 0
                or type(same) is not bool or kind not in ("AVAILABLE","LOST","CAPABILITIES","LINK_PROPERTIES")):
            return out + ["CALLBACK_EVENT_INVALID"]
        previous = t
        if kind == "CAPABILITIES" and type(event.get("validated")) is not bool:
            return out + ["CALLBACK_EVENT_INVALID"]
        if kind == "LINK_PROPERTIES" and type(event.get("proxy_configured")) is not bool:
            return out + ["CALLBACK_EVENT_INVALID"]
        if same and t <= start:
            if kind == "AVAILABLE" or kind == "CAPABILITIES" and event["validated"] or kind == "LINK_PROPERTIES":
                initial.add(kind)
        if not same:
            out.append("CALLBACK_TIMELINE_NETWORK_CHANGED")
        if same and kind == "LOST":
            out.append("CALLBACK_TIMELINE_NETWORK_LOST")
        if same and kind == "CAPABILITIES" and not event["validated"]:
            out.append("CALLBACK_TIMELINE_VALIDATION_LOST")
        if kind == "LINK_PROPERTIES" and event["proxy_configured"]:
            out.append("CALLBACK_TIMELINE_PROXY_OBSERVED")
    if initial != {"AVAILABLE","CAPABILITIES","LINK_PROPERTIES"}:
        out.append("CALLBACK_INITIAL_OBSERVATION_INCOMPLETE")
    return out


def ip_list_issues(values, public):
    if not isinstance(values, list) or not values:
        return [(None, "MISSING_OR_INVALID_LIST")]
    return [(i, issue) for i, value in enumerate(values)
            if (issue := ip_issue(value, public)) is not None]


def main():
    source = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("out/probe-result.txt")
    summary_path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else pathlib.Path("out/probe-summary.json")
    reasons = []
    fields = {}
    instrumentation_codes = []
    diagnostics = {}
    invalid_addresses = []
    preflight = None

    try:
        report = source.read_text(encoding="utf-8")
    except Exception as exc:
        report = ""
        reasons.append("RESULT_FILE_UNREADABLE")

    for line in report.splitlines():
        if line.startswith("PROBE_PRECHECK="):
            preflight = line.removeprefix("PROBE_PRECHECK=")
            if not re.fullmatch(r"[A-Z0-9_]+", preflight):
                preflight = "INVALID_PRECHECK_STATUS"
            reasons.append("PRECHECK:" + preflight)

    detail_lines = [line.strip().removeprefix("PROBE_DETAILS=")
                    for line in report.splitlines()
                    if line.strip().startswith("PROBE_DETAILS=")]
    if not preflight:
        if len(detail_lines) != 1:
            reasons.append("DIAGNOSTICS_LINE_COUNT_INVALID")
        else:
            try:
                diagnostics = json.loads(detail_lines[0], object_pairs_hook=strict_object, parse_constant=invalid_constant)
                if not isinstance(diagnostics, dict):
                    raise ValueError()
            except (ValueError, RecursionError):
                reasons.append("DIAGNOSTICS_JSON_INVALID")
                diagnostics = {}
    result_lines = [line.strip() for line in report.splitlines()
                    if line.strip().startswith("PROBE_RESULT=")]
    if len(result_lines) != 1:
        reasons.append("RESULT_LINE_COUNT_INVALID")
    else:
        for token in result_lines[0].split():
            if "=" not in token:
                reasons.append("RESULT_TOKEN_INVALID")
                continue
            key, value = token.split("=", 1)
            if key in fields:
                reasons.append("DUPLICATE_RESULT_FIELD")
            fields[key] = value

    required = {
        "PROBE_RESULT", "VALIDATED_BEFORE", "VALIDATED_AFTER",
        "SAME_DEFAULT_NETWORK", "NETWORK_CHANGED", "SYSTEM_PROXY_CONFIGURED",
        "DEST1", "DEST1_MS", "DEST2", "DEST2_MS"
    }
    missing = sorted(required - set(fields))
    if missing:
        reasons.append("MISSING_FIELDS:" + ",".join(missing))

    for key in ("VALIDATED_BEFORE", "VALIDATED_AFTER", "SAME_DEFAULT_NETWORK",
                "NETWORK_CHANGED", "SYSTEM_PROXY_CONFIGURED"):
        if key in fields and fields[key] not in ("true", "false"):
            reasons.append("INVALID_BOOLEAN:" + key)

    for key in ("DEST1_MS", "DEST2_MS"):
        if key in fields and not re.fullmatch(r"\d+", fields[key]):
            reasons.append("INVALID_DURATION:" + key)

    if fields.get("PROBE_RESULT") != "PASS":
        reasons.append("PROBE_NOT_PASS")
    if fields.get("VALIDATED_BEFORE") != "true":
        reasons.append("DEFAULT_NETWORK_NOT_VALIDATED_BEFORE")
    if fields.get("VALIDATED_AFTER") != "true":
        reasons.append("DEFAULT_NETWORK_NOT_VALIDATED_AFTER")
    if fields.get("SAME_DEFAULT_NETWORK") != "true":
        reasons.append("DEFAULT_NETWORK_CHANGED")
    if fields.get("NETWORK_CHANGED") != "false":
        reasons.append("NETWORK_CHANGE_DETECTED")
    if fields.get("DEST1") != "HTTP_204_OK":
        reasons.append("GOOGLE_HTTPS:" + fields.get("DEST1", "NO_RESULT"))
    if fields.get("DEST2") != "HTTP_200_OK":
        reasons.append("EXAMPLE_HTTPS:" + fields.get("DEST2", "NO_RESULT"))

    if diagnostics:
        default = diagnostics.get("default_network_present")
        if default is not True:
            reasons.append("NO_DEFAULT_NETWORK" if default is False else "DEFAULT_NETWORK_NOT_CONFIRMED")
        link = diagnostics.get("link_properties_available")
        if link is not True:
            reasons.append("LINK_PROPERTIES_UNAVAILABLE" if link is False else "LINK_PROPERTIES_NOT_CONFIRMED")
        servers = diagnostics.get("dns_servers")
        if servers == []:
            reasons.append("DNS_SERVERS_EMPTY")
        else:
            for index, issue in ip_list_issues(servers, public=False):
                reasons.append("DNS_SERVER_" + issue)
                invalid_addresses.append({"field": "dns_servers", "index": index, "cause": issue})
    elif fields.get("PROBE_RESULT") == "PASS":
        reasons.append("NETWORK_DIAGNOSTICS_MISSING")
    if "INTERNAL_ERROR" in fields:
        reasons.append("APP_INTERNAL_ERROR:" + fields["INTERNAL_ERROR"])
    for key in ("internal_cause", "cleanup_error"):
        if key in diagnostics:
            reasons.append(key.upper() + ":" + str(diagnostics[key]))
    if fields.get("SYSTEM_PROXY_CONFIGURED") == "true":
        reasons.append("DIRECT_SYSTEM_PROXY_CONFIGURED")
    if diagnostics.get("mode") != "DIRECT":
        reasons.append("DIRECT_MODE_NOT_CONFIRMED")
    reasons.extend(callback_issues(diagnostics))

    for name, host, dest, code in (("google", "www.google.com", "DEST1", 204),
                                    ("example", "example.com", "DEST2", 200)):
        d = diagnostics.get(name)
        if not isinstance(d, dict) or d.get("host") != host:
            if fields.get("PROBE_RESULT") == "PASS":
                reasons.append("DESTINATION_DETAILS_MISSING:" + name)
            continue
        if d.get("https_status") != fields.get(dest):
            reasons.append("DESTINATION_STATUS_MISMATCH:" + name)
        elapsed = d.get("https_elapsed_ms")
        if fields.get(dest) == f"HTTP_{code}_OK" and (
            type(elapsed) is not int or elapsed < 0
            or str(elapsed) != fields.get(dest+"_MS")
        ):
            reasons.append("HTTPS_DURATION_MISMATCH:" + name)
        dns = d.get("dns")
        status = dns.get("status") if isinstance(dns, dict) else None
        if status == "OK":
            answers = dns.get("answers")
            if answers == []:
                reasons.append("DNS_ANSWER_EMPTY:" + name)
            else:
                for index, issue in ip_list_issues(answers, public=True):
                    reasons.append("DNS_ANSWER_" + issue + ":" + name)
                    invalid_addresses.append({"field": name + ".dns.answers", "index": index, "cause": issue})
        elif status == "EMPTY_ANSWER":
            reasons.append("DNS_ANSWER_EMPTY:" + name)
        elif status in ("TIMEOUT", "INTERRUPTED", "ERROR", "NO_DEFAULT_NETWORK"):
            reasons.append("DNS_LOOKUP_" + status + ":" + name)
        else:
            reasons.append("DNS_DIAGNOSTICS_MISSING_OR_INVALID:" + name)
        if fields.get(dest) == f"HTTP_{code}_OK":
            tls = d.get("tls")
            if type(d.get("http_code")) is not int or d.get("http_code") != code:
                reasons.append("HTTP_CODE_MISMATCH:" + name)
            if not isinstance(tls, dict) or not all(
                isinstance(tls.get(k), str) and bool(tls[k].strip())
                for k in ("subject", "issuer", "cipher_suite")
            ) or type(tls.get("sha256")) is not str or not re.fullmatch(r"[0-9a-f]{64}", tls["sha256"]):
                reasons.append("TLS_CERTIFICATE_DETAILS_INVALID:" + name)
            elif tls.get("version") is not None and not re.fullmatch(
                r"TLSv[0-9]+(?:[.][0-9]+)?", str(tls["version"])
            ):
                reasons.append("TLS_VERSION_INVALID:" + name)
    exits = re.findall(r"^INSTRUMENTATION_COMMAND_EXIT=([0-9]+)$", report, re.MULTILINE)
    raw_exits = [line for line in report.splitlines() if line.startswith("INSTRUMENTATION_COMMAND_EXIT=")]
    if len(raw_exits) != len(exits):
        reasons.append("INSTRUMENTATION_COMMAND_EXIT_INVALID")
    for code in exits:
        reasons.append("INSTRUMENTATION_TIMEOUT" if code == "124" else "ADB_INSTRUMENTATION_EXIT:" + code)

    instrumentation_codes = re.findall(
        r"^INSTRUMENTATION_CODE:\s*(-?\d+)\s*$", report, re.MULTILINE
    )
    if instrumentation_codes != ["-1"]:
        reasons.append("INSTRUMENTATION_EXIT_INVALID")
    if "INSTRUMENTATION_FAILED" in report:
        reasons.append("INSTRUMENTATION_FAILED")
    if "INSTRUMENTATION_ABORTED" in report:
        reasons.append("INSTRUMENTATION_ABORTED")

    priority = (
        "PRECHECK:", "INSTRUMENTATION_TIMEOUT", "ADB_INSTRUMENTATION_EXIT:",
        "INSTRUMENTATION_FAILED", "INSTRUMENTATION_ABORTED", "APP_INTERNAL_ERROR:",
        "DIRECT_SYSTEM_PROXY_", "NO_DEFAULT_NETWORK", "DEFAULT_NETWORK_LOST_DURING_TEST",
        "DEFAULT_NETWORK_CHANGED_DURING_TEST", "DEFAULT_NETWORK_VALIDATION_LOST_DURING_TEST",
        "GOOGLE_HTTPS:", "EXAMPLE_HTTPS:", "DEFAULT_NETWORK_NOT_VALIDATED",
        "LINK_PROPERTIES_", "DNS_SERVERS_", "DNS_SERVER_", "DNS_LOOKUP_", "DNS_ANSWER_",
        "DIRECT_MODE_", "CALLBACK_",
        "TLS_CERTIFICATE_DETAILS_INVALID:",
    )
    primary = next((r for prefix in priority for r in reasons if r.startswith(prefix)
                    and not r.endswith(":NO_RESULT")), reasons[0] if reasons else None)
    gate = "PASS" if not reasons else "FAIL"
    summary = {
        "gate": gate,
        "classification": "DIRECT_PASS" if gate == "PASS" else "DIRECT_FAIL",
        "reason": primary,
        "reasons": reasons,
        "fields": fields,
        "diagnostics": diagnostics,
        "invalid_addresses": invalid_addresses,
        "callback_observation": {
            "status": ("NO_CHANGE_OBSERVED" if gate == "PASS" else "NOT_CONFIRMED"),
            "scope": ("Callbacks recorded through the queue fence and default Network identity "
                      "snapshots at the start and end of the observation"),
            "limitation": "Does not rule out events not delivered to the probe",
        },
        "failure_stage": (None if gate == "PASS" else
                          "preflight" if preflight else
                          "instrumentation" if exits or instrumentation_codes != ["-1"] and not fields else
                          "android_network_probe"),
        "instrumentation_codes": instrumentation_codes,
        "result_file": source.name,
    }
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("GATE_" + gate + ("" if not reasons else " reasons=" + ";".join(reasons)))
    return 0 if gate == "PASS" else 1

if __name__ == "__main__":
    sys.exit(main())
