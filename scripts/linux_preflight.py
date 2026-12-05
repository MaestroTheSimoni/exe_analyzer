#!/usr/bin/env python3
"""
MARS — Linux host preflight check.

Verifies everything the dynamic (VMware) analysis needs on an Ubuntu host,
without touching any sample. Run it from the repository root:

    .venv/bin/python scripts/linux_preflight.py            # host-side checks
    .venv/bin/python scripts/linux_preflight.py --guest    # + checks inside the
                                                           #   running guest VM

Exit code 0 = everything required is OK, 1 = at least one FAIL.
"""
import argparse
import os
import re
import shutil
import socket
import subprocess
import sys

import yaml

OK, WARN, FAIL = "\033[32mOK  \033[0m", "\033[33mWARN\033[0m", "\033[31mFAIL\033[0m"
failures = 0


def report(status, msg, hint=None):
    global failures
    if status == FAIL:
        failures += 1
    print(f"[{status}] {msg}")
    if hint and status != OK:
        print(f"        → {hint}")


def run(cmd, timeout=30):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:  # noqa: BLE001
        return -1, str(e)


def parse_vmx(path):
    entries = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = re.match(r'^\s*([^#=\s]+)\s*=\s*"(.*)"\s*$', line)
            if m:
                entries[m.group(1).lower()] = m.group(2)
    return entries


def main():
    ap = argparse.ArgumentParser(description="MARS Linux preflight check")
    ap.add_argument("--config", default="config/config.yaml")
    ap.add_argument("--guest", action="store_true",
                    help="also check the guest VM (it must be powered on)")
    args = ap.parse_args()

    with open(args.config) as f:
        cfg = yaml.safe_load(f)
    sb = cfg.get("sandbox", {})
    vmrun, vmx = sb.get("vmrun_path", ""), sb.get("vmx_path", "")
    pipe, iface = sb.get("serial_pipe", ""), sb.get("network_interface", "")
    user, pw = sb.get("guest_user", ""), sb.get("guest_pass", "")

    print("== Host ==")
    report(OK if sys.platform.startswith("linux") else WARN, f"platform: {sys.platform}")
    missing = []
    for mod in ("fastapi", "uvicorn", "pefile", "yara", "scapy", "reportlab",
                "sqlalchemy", "pubsub", "watchdog", "psutil", "networkx", "matplotlib"):
        try:
            __import__(mod)
        except Exception:  # noqa: BLE001
            missing.append(mod)
    report(FAIL if missing else OK, f"python modules ({sys.version.split()[0]})"
           + (f" missing: {', '.join(missing)}" if missing else ""),
           "uv pip install --python .venv/bin/python -r requirements (without pywin32/wmi/pyserial)")

    wine = shutil.which("wine") or shutil.which("wine64")
    report(WARN if wine else OK, "Wine not installed (Windows samples cannot run on the host by accident)"
           if not wine else f"Wine found at {wine}: a double-click on a sample could execute it on the host",
           "sudo apt remove wine* (or never open samples outside MARS)")

    report(OK if not sb.get("allow_simulation", False) else WARN,
           f"allow_simulation = {sb.get('allow_simulation', False)}",
           "set allow_simulation: false so fake telemetry is never scored")

    print("\n== VMware ==")
    vmrun_ok = bool(vmrun) and os.access(vmrun, os.X_OK)
    report(OK if vmrun_ok else FAIL, f"vmrun: {vmrun}",
           "install VMware Workstation Pro for Linux, then check `which vmrun`")
    if vmrun_ok:
        rc, out = run([vmrun, "-T", "ws", "list"])
        report(OK if rc == 0 else FAIL, f"vmrun -T ws list → {out.splitlines()[0] if out else rc}",
               "run `sudo vmware-modconfig --console --install-all` and reboot")

    vmx_ok = bool(vmx) and os.path.isfile(vmx)
    report(OK if vmx_ok else FAIL, f"vmx: {vmx}", "set sandbox.vmx_path in config/config.yaml")

    if vmx_ok:
        v = parse_vmx(vmx)
        serial = {k: v.get(f"serial0.{k}", "") for k in ("present", "filetype", "filename", "pipe.endpoint")}
        good = (serial["present"].upper() == "TRUE" and serial["filetype"] == "pipe"
                and serial["filename"] == pipe and serial["pipe.endpoint"] in ("server", ""))
        report(OK if good else FAIL, f"serial0 in vmx: {serial}",
               f'VM powered off, add to the .vmx: serial0.present = "TRUE", serial0.fileType = "pipe", '
               f'serial0.fileName = "{pipe}", serial0.pipe.endPoint = "server"')

        conn = v.get("ethernet0.connectiontype", "")
        vnet = v.get("ethernet0.vnet", "")
        isolated = conn == "hostonly" or (conn == "custom" and vnet.endswith(iface))
        report(OK if isolated else FAIL,
               f"guest network: connectionType={conn or '-'} vnet={vnet or '-'}",
               "set the VM network adapter to Host-only (vmnet1); NAT/Bridged lets malware reach your LAN/Internet")

        if vmrun_ok:
            rc, out = run([vmrun, "-T", "ws", "listSnapshots", vmx])
            snaps = out.splitlines()[1:] if rc == 0 else []
            snap = sb.get("snapshot_name", "Clean_State")
            report(OK if snap in snaps else FAIL, f"snapshot '{snap}' (found: {snaps or out})",
                   "power on the clean, prepared VM and take a snapshot with that exact name")

    print("\n== Network capture ==")
    report(OK if os.path.isdir(f"/sys/class/net/{iface}") else FAIL, f"interface {iface} exists",
           "start VMware (vmware-networks --start) and enable host-only vmnet1 in Virtual Network Editor")
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.close()
        report(OK, "raw packet capture allowed for this interpreter")
    except PermissionError:
        real = os.path.realpath(sys.executable)
        report(FAIL, "raw packet capture NOT allowed (Scapy sniffer will not start)",
               f"use a dedicated interpreter copy instead of granting it to {real}: "
               f"cp {real} .venv/bin/python-mars && "
               f"sudo setcap cap_net_raw,cap_net_admin+eip .venv/bin/python-mars ; "
               f"then run MARS (and this check) with .venv/bin/python-mars")
    except Exception as e:  # noqa: BLE001
        report(WARN, f"raw socket test inconclusive: {e}")

    print("\n== Serial telemetry ==")
    if os.path.exists(pipe):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect(pipe)
            s.close()
            report(OK, f"serial socket {pipe} accepts connections (VM running)")
        except Exception as e:  # noqa: BLE001
            report(WARN, f"serial socket {pipe} exists but connect failed: {e}")
    else:
        report(WARN, f"serial socket {pipe} not present (normal while the VM is off)")

    if args.guest and vmrun_ok and vmx_ok:
        print("\n== Guest VM (must be running) ==")
        auth = [vmrun, "-T", "ws", "-gu", user, "-gp", pw]
        rc, out = run([vmrun, "-T", "ws", "checkToolsState", vmx])
        report(OK if "running" in out else FAIL, f"VMware Tools: {out}",
               "power on the VM and install VMware Tools in the guest")
        gpy = sb.get("guest_python", "C:\\Python39\\python.exe")
        for label, path in (("guest python", gpy),
                            ("Procmon", "C:\\Tools\\procmon.exe"),
                            ("FakeNet", sb.get("fakenet_path", ""))):
            rc, out = run(auth + ["fileExistsInGuest", vmx, path])
            report(OK if rc == 0 and "not exist" not in out.lower() else FAIL, f"{label}: {path}",
                   "copy it into the guest, then retake the snapshot")
        rc, out = run(auth + ["runProgramInGuest", vmx, gpy, "-c",
                              "import serial, psutil, watchdog, win32api, wmi"], timeout=90)
        report(OK if rc == 0 else FAIL, "guest agent dependencies (pyserial psutil watchdog pywin32 wmi)",
               f"{gpy} -m pip install pyserial psutil watchdog pywin32 wmi  (inside the guest, before snapshot)")

    print("\nResult:", "ALL REQUIRED CHECKS PASSED" if failures == 0 else f"{failures} check(s) FAILED")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
