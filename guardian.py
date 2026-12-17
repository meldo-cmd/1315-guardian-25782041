"""
guardian.py - Part 1 WATCH (Week 14) + Part 2 HEAL (Week 15)
Memeriksa 7 perangkat secara paralel setiap poll_interval detik,
membandingkan dengan desired_state.yaml, dan mencatat ke CSV.
"""
import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"
ANSIBLE_TIMEOUT = 300
MAX_WORKERS = None
CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",
               "expected", "actual", "status", "action"]


def load_policy(path=POLICY_FILE):
    with open(path) as f:
        policy = yaml.safe_load(f)
    policy["npm_xyz"] = str(policy["npm_xyz"])
    return policy


def load_inventory(path=INVENTORY_FILE):
    """Baca inventory.yaml (format Ansible) -> list device."""
    with open(path) as f:
        data = yaml.safe_load(f)
    found = {}

    def walk(node, group, inherited):
        node = node or {}
        merged = {**inherited, **(node.get("vars") or {})}
        for name, hv in (node.get("hosts") or {}).items():
            d = found.setdefault(name, {"vars": {}, "groups": []})
            d["vars"].update({**merged, **(hv or {})})
            d["groups"].append(group)
        for cname, child in (node.get("children") or {}).items():
            walk(child, cname, merged)

    if "all" in data:
        walk(data["all"], "all", {})
    else:
        for gname, gnode in data.items():
            walk(gnode, gname, {})

    devices = []
    for name, d in found.items():
        v = d["vars"]
        is_router = any("router" in g.lower() for g in d["groups"])
        is_router = is_router or name.upper() == "R1"
        nm = {
            "device_type": "cisco_ios",
            "host": v.get("ansible_host", name),
            "username": v.get("ansible_user"),
            "password": v.get("ansible_password"),
            "port": int(v.get("ansible_port", 22)),
        }
        devices.append({"name": name,
                        "role": "router" if is_router else "switch",
                        "netmiko": nm})
    return devices


def _result(code, item, expected, actual, ok):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": "COMPLIANT" if ok else "DRIFT"}


def check_hostname(conn, name, xyz):
    expected = f"{name}-{xyz}"
    actual = conn.find_prompt().rstrip("#> ").strip()
    ok = actual == expected
    shown = actual if ok else f"renamed to {actual}"
    return _result("GS-01", "hostname", expected, shown, ok)


def check_syslog(conn, syslog_ip):
    expected = f"logging host {syslog_ip}"
    out = conn.send_command("show running-config | include ^logging host")
    lines = [l.strip() for l in out.splitlines()
             if l.strip().startswith("logging host")]
    if expected in lines:
        return _result("GS-02", "syslog", expected, "present", True)
    actual = "missing" if not lines else "wrong host: " + ", ".join(lines)
    return _result("GS-02", "syslog", expected, actual, False)


def check_loopback(conn, lo):
    name = lo["name"]
    expected = "up + ip + description"
    out = conn.send_command(f"show running-config interface {name}")
    lines = [l.strip() for l in out.splitlines()]
    has_if = any(l.lower().startswith("interface") for l in lines)
    if "%" in out or not has_if:
        return _result("GS-03", name, expected, "missing", False)
    problems = []
    if "shutdown" in lines:
        problems.append("shutdown")
    want_ip = f"ip address {lo['ip']} {lo['mask']}"
    if want_ip not in lines:
        cur = [l for l in lines if l.startswith("ip address")]
        problems.append("ip is " + (cur[0][11:] if cur else "missing"))
    want_desc = f"description {lo['description']}"
    if want_desc not in lines:
        cur = [l for l in lines if l.startswith("description")]
        problems.append("description is " + (cur[0][12:] if cur else "missing"))
    if problems:
        return _result("GS-03", name, expected, "; ".join(problems), False)
    return _result("GS-03", name, expected, "OK", True)


def check_vlan(conn, vlan):
    vid, vname = str(vlan["id"]), vlan["name"]
    item = f"VLAN {vid}"
    out = conn.send_command("show vlan brief")
    vlans = {}
    for line in out.splitlines():
        m = re.match(r"^(\d+)\s+(\S+)\s+", line)
        if m:
            vlans[m.group(1)] = m.group(2)
    if vid not in vlans:
        return _result("GS-04", item, vname, "missing", False)
    if vlans[vid] != vname:
        return _result("GS-04", item, vname, f"renamed to {vlans[vid]}", False)
    return _result("GS-04", item, vname, vname, True)


def poll_device(dev, policy):
    """Satu sesi SSH per perangkat. TIDAK PERNAH raise."""
    xyz = policy["npm_xyz"]
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            checks = [check_hostname(conn, dev["name"], xyz),
                      check_syslog(conn, policy["syslog_server"])]
            if dev["role"] == "router":
                lo = policy["router_policy"]["loopback"]
                checks.append(check_loopback(conn, lo))
            else:
                vl = policy["switch_policy"]["critical_vlan"]
                checks.append(check_vlan(conn, vl))
        return {"device": dev["name"], "checks": checks, "error": None}
    except Exception as e:
        msg = str(e).splitlines()[0] if str(e) else type(e).__name__
        return {"device": dev["name"], "checks": [], "error": msg}


def poll_all(devices, policy):
    with ThreadPoolExecutor(max_workers=MAX_WORKERS or len(devices)) as pool:
        return list(pool.map(lambda d: poll_device(d, policy), devices))


def init_csv(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        with open(path, "w", newline="") as f:
            csv.writer(f).writerow(CSV_COLUMNS)


def write_rows(path, cycle, results, actions=None):
    """Tulis satu baris CSV per check. actions: {(device, code): action}, default NONE."""
    actions = actions or {}
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        for r in results:
            if r["error"]:
                w.writerow([ts, cycle, r["device"], "-", "connectivity",
                            "reachable", r["error"], "UNREACHABLE", "NONE"])
                continue
            for c in r["checks"]:
                act = actions.get((r["device"], c["code"]), "NONE")
                w.writerow([ts, cycle, r["device"], c["code"], c["item"],
                            c["expected"], c["actual"], c["status"], act])


def print_results(results):
    for r in results:
        if r["error"]:
            print(f"  [UNREACHABLE] {r['device']}: {r['error']}")
            continue
        for c in r["checks"]:
            if c["status"] == "COMPLIANT":
                print(f"  [OK]    {r['device']} {c['code']} {c['item']}")
            else:
                print(f"  [DRIFT] {r['device']} {c['code']} {c['item']}: "
                      f"expected {c['expected']}, actual {c['actual']}")


def run_ansible(hosts, timeout=None):
    """Jalankan PLAYBOOK hanya untuk hosts (--limit) dengan timeout.
    Return exit status, baris PLAY RECAP, dan pesan error. TIDAK PERNAH raise."""
    timeout = timeout or ANSIBLE_TIMEOUT
    cmd = ["ansible-playbook", PLAYBOOK, "-i", INVENTORY_FILE,
           "--limit", ",".join(hosts)]
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_FORCE_COLOR": "0"}
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return {"rc": None, "ok": False, "recap": [],
                "error": f"ERROR! ansible-playbook timeout after {timeout}s"}
    except FileNotFoundError:
        return {"rc": None, "ok": False, "recap": [],
                "error": "ERROR! ansible-playbook not found in PATH"}

    lines = ((p.stdout or "") + "\n" + (p.stderr or "")).splitlines()
    recap = []
    for i, line in enumerate(lines):
        if line.startswith("PLAY RECAP"):
            recap = [l.strip() for l in lines[i + 1:] if l.strip()]
            break
    error = next((l.strip() for l in lines if "ERROR!" in l), "")
    if not error and p.returncode != 0:
        error = f"ansible-playbook exit status {p.returncode}"
    return {"rc": p.returncode, "ok": p.returncode == 0,
            "recap": recap, "error": error}


def fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def report_append(path, text):
    with open(path, "a", encoding="utf-8") as f:
        f.write(text)


def init_report(path, xyz):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        report_append(path, f"# Incident Report - {xyz}\n\n")


def next_incident_id(path):
    """Nomor incident berlanjut antar-run: nomor terbesar di report + 1."""
    if not os.path.exists(path):
        return 1
    with open(path, encoding="utf-8") as f:
        nums = [int(n) for n in re.findall(r"^## Incident #(\d+)", f.read(), re.M)]
    return max(nums, default=0) + 1


def drifted_items(results):
    """List (device, check) yang DRIFT. Perangkat UNREACHABLE tidak ikut (tidak boleh di-heal)."""
    return [(r["device"], c) for r in results if not r["error"]
            for c in r["checks"] if c["status"] == "DRIFT"]


def main():
    """Loop WATCH -> HEAL -> VERIFY: incident dibuka saat drift, ditutup di cycle bersih."""
    policy = load_policy()
    devices = load_inventory()
    xyz = policy["npm_xyz"]
    interval = policy["guardian"]["poll_interval"]
    max_attempts = int(policy["guardian"]["max_heal_attempts"])
    csv_path = f"monitoring_log_{xyz}.csv"
    report_path = f"incident_report_{xyz}.md"
    init_csv(csv_path)
    init_report(report_path, xyz)
    names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")

    incident = None
    prev_drift = set()
    cycle = 0
    try:
        while True:
            cycle += 1
            t_cycle = datetime.now()
            print(f"[{fmt(t_cycle)}] === cycle {cycle} ===")
            t0 = time.time()
            results = poll_all(devices, policy)
            print_results(results)
            print(f"  polled {len(devices)} devices in {time.time() - t0:.1f}s")

            drifts = drifted_items(results)

            drift_hosts = sorted({d for d, _ in drifts})
            unreachable = [r["device"] for r in results if r["error"]]
            heal_action = "NONE"

            if drifts:

                if incident is None:
                    incident = {"id": next_incident_id(report_path),
                                "detected": t_cycle, "attempts": 0,
                                "escalated": False}
                    rows = "".join(
                        f"| {d} | {c['code']} | {c['item']} | {c['actual']} |\n"
                        for d, c in drifts)
                    report_append(
                        report_path,
                        f"## Incident #{incident['id']} - detected {fmt(t_cycle)}\n"
                        "| Device | Code | Item | Actual |\n"
                        "|---|---|---|---|\n" + rows + "\n")

                if incident["attempts"] < max_attempts:

                    incident["attempts"] += 1
                    n = incident["attempts"]
                    limit = ",".join(drift_hosts)
                    print(f"  [AUTO-HEAL] attempt {n}/{max_attempts}: "
                          f"{PLAYBOOK} --limit {limit}")
                    res = run_ansible(drift_hosts)
                    if res["recap"]:
                        print("    PLAY RECAP ****")
                        for l in res["recap"]:
                            print(f"      {l}")
                    if not res["ok"] and res["error"]:
                        print(f"    {res['error']}")
                    heal_action = "TRIGGER_ANSIBLE"
                    rc = "timeout/not started" if res["rc"] is None else res["rc"]
                    text = (f"### Remediation attempt {n}\n"
                            f"{PLAYBOOK} --limit {limit} \u2192 exit {rc}\n")
                    if not res["ok"] and res["error"]:
                        text += f"{res['error']}\n"
                    if res["recap"]:
                        text += ("```\nPLAY RECAP\n"
                                 + "\n".join(res["recap"]) + "\n```\n")
                    report_append(report_path, text + "\n")
                else:

                    print("  [ESCALATE] auto-heal limit reached, "
                          "waiting for a human")
                    heal_action = "ESCALATE_HUMAN"
                    if not incident["escalated"]:
                        incident["escalated"] = True
                        report_append(
                            report_path,
                            f"### Escalation ({fmt(datetime.now())})\n"
                            f"Still drifting after {max_attempts} "
                            f"remediation attempts.\n\n")

            elif incident is not None and not unreachable:

                ttr = int(round((t_cycle - incident["detected"]).total_seconds()))
                print(f"  [RECOVERED] incident #{incident['id']} closed, "
                      f"time to recover {ttr}s")
                report_append(
                    report_path,
                    f"### Verified recovered ({t_cycle:%H:%M:%S})\n"
                    f"Time to recover: {ttr} s after "
                    f"{incident['attempts']} attempt(s).\n\n")
                incident = None


            actions = {(d, c["code"]): heal_action for d, c in drifts}
            for r in results:
                for c in r["checks"]:
                    key = (r["device"], c["code"])
                    if c["status"] == "COMPLIANT" and key in prev_drift:
                        actions[key] = "VERIFIED_RECOVERED"
            prev_drift = ({(d, c["code"]) for d, c in drifts}
                          | {k for k in prev_drift if k[0] in unreachable})

            write_rows(csv_path, cycle, results, actions)
            time.sleep(interval)
    except KeyboardInterrupt:
        if incident is not None:
            report_append(report_path,
                          f"### Guardian stopped ({fmt(datetime.now())})\n"
                          f"Incident #{incident['id']} still open.\n\n")
        print(f"\n[GUARDIAN-{xyz}] stopped after {cycle} cycle(s)")


if __name__ == "__main__":
    main()
