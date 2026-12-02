#!/usr/bin/env python3
"""Multi-tenant checks 8 and 9, run against the Docker image over stdio.

  A  control      both tenants good
  B  bad secret   respond00's secret overridden with a wrong value (check 8)
  C  env secret   respond00's client_secret removed from the file and supplied
                  only through VECTRA_TENANT_<NAME>_CLIENT_SECRET (check 9)

Run from the repo folder (needs tenants.yaml with two tenants):

    python3 scripts/multitenant_check.py respond03 respond00

The first name is the tenant that stays good, the second is the one that is
broken in B and moved to the environment in C. Secrets are never printed and
never placed on the docker command line.
"""
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time

IMAGE = os.environ.get("IMAGE", "vectra-ai-mcp-server:1.1.0-rc.1")
CALL_TIMEOUT = 90


class Server:
    def __init__(self, tenants_file, extra_env=None, env_names=()):
        env = dict(os.environ)
        env.update(extra_env or {})
        cmd = ["docker", "run", "-i", "--rm",
               "-e", "VECTRA_CONFIG_FILE=/app/tenants.yaml",
               "-v", f"{tenants_file}:/app/tenants.yaml:ro"]
        for n in env_names:
            cmd += ["-e", n]          # value comes from our environment
        cmd.append(IMAGE)
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, env=env, bufsize=1)
        self.out = queue.Queue()
        self.err = []
        threading.Thread(target=self._pump_out, daemon=True).start()
        threading.Thread(target=self._pump_err, daemon=True).start()
        self.next_id = 1

    def _pump_out(self):
        for line in self.p.stdout:
            self.out.put(line)

    def _pump_err(self):
        for line in self.p.stderr:
            self.err.append(line.rstrip())

    def _send(self, obj):
        self.p.stdin.write(json.dumps(obj) + "\n")
        self.p.stdin.flush()

    def request(self, method, params=None):
        rid = self.next_id
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        end = time.time() + CALL_TIMEOUT
        while time.time() < end:
            if self.p.poll() is not None and self.out.empty():
                return {"error": {"message": "server exited", "code": self.p.returncode}}
            try:
                line = self.out.get(timeout=1)
            except queue.Empty:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            if msg.get("id") == rid:
                return msg
        return {"error": {"message": "timeout"}}

    def start(self):
        r = self.request("initialize", {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "multitenant-check", "version": "1"}})
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return r

    def call(self, tool, args=None):
        r = self.request("tools/call", {"name": tool, "arguments": args or {}})
        if "error" in r:
            return False, str(r["error"].get("message", r["error"]))[:300]
        res = r.get("result", {})
        text = "".join(c.get("text", "") for c in res.get("content", []))
        return (not res.get("isError", False)), text

    def close(self):
        try:
            self.p.stdin.close()
        except Exception:
            pass
        try:
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


def short(text, n=160):
    return re.sub(r"\s+", " ", text)[:n]


def judge_hosts(tenant, srv):
    ok, text = srv.call(f"{tenant}_list_hosts", {"size": "small", "page_size": 1})
    good = ok and '"count"' in text and "error" not in text[:40].lower()
    return good, short(text)


def run_scenario(title, tenants_file, tenants, extra_env=None, env_names=()):
    print(f"\n=== {title} ===")
    srv = Server(tenants_file, extra_env, env_names)
    try:
        init = srv.start()
        if "error" in init:
            print("  server did NOT start:", init["error"])
            print("  stderr:", short(" | ".join(srv.err[-5:]), 400))
            return None
        print("  server started")
        ok, text = srv.call("list_tenants")
        print("  list_tenants:", "ok" if ok else "FAIL", "-", short(text, 200))
        results = {}
        for t in tenants:
            good, detail = judge_hosts(t, srv)
            results[t] = good
            print(f"  {t}_list_hosts: {'PASS' if good else 'FAIL'} - {detail}")
        return results
    finally:
        srv.close()


def read_secret_and_strip(path, tenant, out_path):
    """Copy tenants.yaml without tenant's client_secret line; return the secret."""
    lines = open(path).read().splitlines()
    in_block, secret, kept = False, None, []
    for ln in lines:
        m = re.match(r"\s*-\s*name:\s*[\"']?([\w-]+)", ln)
        if m:
            in_block = (m.group(1) == tenant)
        if in_block and re.match(r"\s*client_secret:", ln):
            secret = re.sub(r"^\s*client_secret:\s*", "", ln).strip().strip("\"'")
            continue
        kept.append(ln)
    if secret is None:
        sys.exit(f"no client_secret line found for tenant {tenant} in {path}")
    open(out_path, "w").write("\n".join(kept) + "\n")
    return secret


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: multitenant_check.py <good_tenant> <other_tenant>")
    good_t, other_t = sys.argv[1], sys.argv[2]
    tenants_file = os.path.abspath("tenants.yaml")
    if not os.path.exists(tenants_file):
        sys.exit("run from the repo folder; tenants.yaml not found")
    env_name = f"VECTRA_TENANT_{other_t.upper()}_CLIENT_SECRET"
    summary = []

    a = run_scenario("A  control: both tenants good", tenants_file, [good_t, other_t])
    summary.append(("A control, both work", bool(a) and all(a.values())))

    b = run_scenario(f"B  check 8: wrong secret for {other_t}", tenants_file, [good_t, other_t],
                     {env_name: "WRONG-SECRET-FOR-TEST"}, [env_name])
    summary.append(("B server starts with one bad tenant", b is not None))
    summary.append((f"B {good_t} still works", bool(b) and b.get(good_t, False)))
    summary.append((f"B {other_t} fails cleanly", bool(b) and not b.get(other_t, True)))

    with tempfile.TemporaryDirectory() as d:
        stripped = os.path.join(d, "tenants.yaml")
        secret = read_secret_and_strip(tenants_file, other_t, stripped)
        c = run_scenario(f"C  check 9: {other_t} secret from environment only", stripped,
                         [good_t, other_t], {env_name: secret}, [env_name])
    summary.append(("C server starts without the secret in the file", c is not None))
    summary.append((f"C {other_t} works via env secret", bool(c) and c.get(other_t, False)))
    summary.append((f"C {good_t} still works", bool(c) and c.get(good_t, False)))

    print("\n=== summary ===")
    for name, passed in summary:
        print(f"  {'PASS' if passed else 'FAIL'}  {name}")
    sys.exit(0 if all(p for _, p in summary) else 1)


if __name__ == "__main__":
    main()
