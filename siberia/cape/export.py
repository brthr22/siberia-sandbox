"""Threat-intel exports: STIX 2.1 bundle and MISP event JSON."""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

NAMESPACE = uuid.UUID("6f1b8f0e-5b8e-4c55-9a51-5153a1b0c0de")  # stable ids per value
TLP_AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
PRODUCER = "SIBERIA SANDBOX"


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _sid(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind}:{value}')}"


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _patterns(report: dict[str, Any]) -> list[tuple[str, str, str]]:
    sha = report["task"]["sha256"]
    out = [("file", sha, f"[file:hashes.'SHA-256' = '{sha}']")]
    iocs = report.get("iocs", {})
    out += [("ipv4", v, f"[ipv4-addr:value = '{_escape(v)}']") for v in iocs.get("ipv4", [])[:200]]
    out += [("domain", v, f"[domain-name:value = '{_escape(v)}']") for v in iocs.get("domain", [])[:200]]
    out += [("url", v, f"[url:value = '{_escape(v)}']") for v in iocs.get("url", [])[:200]]
    for item in report.get("dynamic", {}).get("dropped", []) or []:
        if item.get("sha256"):
            out.append(("file", item["sha256"], f"[file:hashes.'SHA-256' = '{item['sha256']}']"))
    return out


def stix_bundle(report: dict[str, Any]) -> dict[str, Any]:
    now, task = _now(), report["task"]
    malware_id = _sid("malware", task["sha256"])
    objects: list[dict[str, Any]] = [{
        "type": "malware", "spec_version": "2.1", "id": malware_id, "created": now, "modified": now,
        "name": (report.get("families") or [task["filename"]])[0], "is_family": False,
        "malware_types": ["unknown"] if report["verdict"] != "malicious" else ["trojan"],
        "description": f"{PRODUCER} task {task['id']}: verdict {report['verdict']}, score {report['score']}",
        "labels": report.get("families", []), "object_marking_refs": [TLP_AMBER],
    }]
    for kind, value, pattern in _patterns(report):
        ind_id = _sid("indicator", f"{kind}:{value}")
        objects.append({"type": "indicator", "spec_version": "2.1", "id": ind_id, "created": now,
                        "modified": now, "name": f"{kind}: {value}"[:200], "pattern": pattern,
                        "pattern_type": "stix", "valid_from": now, "indicator_types": ["malicious-activity"],
                        "object_marking_refs": [TLP_AMBER]})
        objects.append({"type": "relationship", "spec_version": "2.1", "id": _sid("relationship", ind_id),
                        "created": now, "modified": now, "relationship_type": "indicates",
                        "source_ref": ind_id, "target_ref": malware_id})
    for tech in report.get("mitre", []):
        ap_id = _sid("attack-pattern", tech)
        objects.append({"type": "attack-pattern", "spec_version": "2.1", "id": ap_id, "created": now,
                        "modified": now, "name": tech, "external_references": [
                            {"source_name": "mitre-attack", "external_id": tech}]})
        objects.append({"type": "relationship", "spec_version": "2.1", "id": _sid("relationship", f"{malware_id}:{tech}"),
                        "created": now, "modified": now, "relationship_type": "uses",
                        "source_ref": malware_id, "target_ref": ap_id})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


MISP_TYPES = {"ipv4": ("ip-dst", "Network activity"), "domain": ("domain", "Network activity"),
              "url": ("url", "Network activity"), "email": ("email-src", "Payload delivery"),
              "btc_wallet": ("btc", "Financial fraud"), "xmr_wallet": ("xmr", "Financial fraud")}


def misp_event(report: dict[str, Any]) -> dict[str, Any]:
    task, hashes = report["task"], report["static"]["info"]["hashes"]
    attrs = [{"type": t, "category": "Payload delivery", "value": hashes[k], "to_ids": True}
             for t, k in (("md5", "md5"), ("sha1", "sha1"), ("sha256", "sha256"))]
    attrs.append({"type": "filename", "category": "Payload delivery", "value": task["filename"], "to_ids": False})
    for kind, values in report.get("iocs", {}).items():
        mtype = MISP_TYPES.get(kind)
        if mtype:
            attrs += [{"type": mtype[0], "category": mtype[1], "value": v, "to_ids": True} for v in values[:200]]
    tags = [{"name": "tlp:amber"}, {"name": f"siberia:verdict=\"{report['verdict']}\""}]
    tags += [{"name": f"misp-galaxy:mitre-attack-pattern=\"{t}\""} for t in report.get("mitre", [])]
    tags += [{"name": f"malware:family=\"{f}\""} for f in report.get("families", [])]
    return {"Event": {
        "info": f"{PRODUCER}: {task['filename']} ({report['verdict']}, {report['score']}/10)",
        "date": dt.date.today().isoformat(), "threat_level_id": "1" if report["verdict"] == "malicious" else "2",
        "analysis": "2", "distribution": "0", "Attribute": attrs, "Tag": tags}}
