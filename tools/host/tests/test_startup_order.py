"""Checks for host/: the startup-order unit the Host runs and the release pin Renovate bumps."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
PIN = REPO / "host" / "startup-order.pin"
UNIT = REPO / "host" / "startup-order.service"
SCRIPT = "/usr/local/bin/startup-order.sh"
(HOST,) = yaml.safe_load((REPO / "hosts.yaml").read_text())["hosts"].values()
STACK_ROOT = REPO / HOST["stack_root"]


def js_regex(pattern):
    """Renovate's named groups (?<name>...) in Python's syntax."""
    return re.compile(re.sub(r"\(\?<(\w+)>", r"(?P<\1>", pattern))


def pin_manager():
    managers = json.loads((REPO / "renovate.json").read_text())["customManagers"]
    path = PIN.relative_to(REPO).as_posix()
    found = [m for m in managers if any(js_regex(p.strip("/")).search(path) for p in m["managerFilePatterns"])]
    assert len(found) == 1, f"one Renovate custom manager must own {path}"
    return found[0]


def test_renovate_reads_the_pinned_tag_and_its_sha256():
    manager = pin_manager()
    match = js_regex(manager["matchStrings"][0]).search(PIN.read_text())
    assert match, "Renovate's matchStrings must match host/startup-order.pin"
    assert js_regex(manager["versioningTemplate"].removeprefix("regex:")).match(match["currentValue"])
    assert re.fullmatch(r"[0-9a-f]{64}", match["currentDigest"])


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="needs systemd-analyze (Linux)")
def test_the_unit_passes_systemd_analyze_verify(tmp_path):
    # verify also checks that ExecStart/ExecStop exist, so point them at a stand-in for the installed script.
    stub = tmp_path / "startup-order.sh"
    stub.write_text("#!/bin/sh\n")
    stub.chmod(0o755)
    unit = tmp_path / UNIT.name
    unit.write_text(UNIT.read_text().replace(SCRIPT, str(stub)))
    result = subprocess.run(["systemd-analyze", "verify", str(unit)], capture_output=True, text=True)
    # verify also loads the units this one pulls in and prints their warnings; only this unit's own count.
    own = [line for line in result.stderr.splitlines() if UNIT.name in line]
    assert result.returncode == 0 and not own, result.stderr


def declared_services():
    """(stack, service, container_name, definition) for every Service of every Stack with a compose.yaml."""
    for compose in sorted(STACK_ROOT.glob("*/compose.yaml")):
        for f in [compose, *sorted(compose.parent.glob("*/service.yaml"))]:
            for name, svc in ((yaml.safe_load(f.read_text()) or {}).get("services") or {}).items():
                yield compose.parent.name, name, svc.get("container_name", name), svc


def level(svc):
    return int(svc["labels"]["startup-order"])


def test_a_shared_network_namespace_starts_a_level_below_who_joins_it():
    # startup-order starts a level with one `docker start`, and Docker refuses to start a container whose namespace
    # owner is stopped, so the owner must already be up from a lower level (ADR 0003).
    services = list(declared_services())
    by_service = {(stack, name): svc for stack, name, _, svc in services}
    by_container = {container: svc for _, _, container, svc in services}
    for stack, name, _, svc in services:
        kind, _, target = (svc.get("network_mode") or "").partition(":")
        owner = by_service.get((stack, target)) if kind == "service" else by_container.get(target)
        if kind in ("service", "container"):
            assert owner is not None, f"{stack}/{name}: network_mode {kind}:{target} is not declared"
            assert level(owner) < level(svc), f"{stack}/{name} (level {level(svc)}) joins {target} at level {level(owner)}"
