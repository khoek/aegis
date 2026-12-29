"""Reconcile narrow, runtime-only input exceptions for the Linux mesh."""
import json
import re
import shlex
import subprocess
import sys

OWNER = "aegis-mesh-v1:"


def run(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True, text=True, timeout=5)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def requirements(meshes):
    rules = {}
    for mesh in meshes:
        interface = mesh["interface"]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
            raise ValueError("invalid WireGuard interface")
        # VXLAN uses IPv4 inside WireGuard. Babel uses IPv6 link-local on each peer link.
        rules["vxlan:" + interface] = ("ip", interface, 4789)
        for overlay in mesh["overlays"]:
            if not re.fullmatch(r"agx[0-9a-f]{10}", overlay):
                raise ValueError("invalid Aegis overlay")
            rules["babel:" + overlay] = ("ip6", overlay, 6696)
        port = mesh.get("listen")
        if port is not None:
            if not isinstance(port, int) or not 0 < port <= 65535:
                raise ValueError("invalid WireGuard listen port")
            rules[f"listen:{port}"] = ("inet", None, port)
    return rules


def ufw(family, wanted):
    tool, prefix = ("iptables", "ufw") if family == "ip" else ("ip6tables", "ufw6")
    chain = prefix + "-user-input"
    command = [tool, "-w", "2"]
    lines = run(*command, "-S").splitlines()
    if f"-N {chain}" not in lines:
        return False
    active = any(line.startswith(f"-A INPUT -j {prefix}-") for line in lines)
    desired = {}
    if active:
        for tag, (af, device, port) in wanted.items():
            if af not in (family, "inet"):
                continue
            args = ["-i", device] if device else []
            if af == "ip6":
                args += ["-s", "fe80::/10"]
            desired[OWNER + tag] = args + ["-p", "udp", "--dport", str(port)]
    for line in lines:
        if not line.startswith(f"-A {chain} ") or OWNER not in line:
            continue
        tokens = shlex.split(line)
        if "--comment" not in tokens:
            continue
        tag = tokens[tokens.index("--comment") + 1]
        if tag.startswith(OWNER) and desired.pop(tag, None) is None:
            run(*command, "-D", *tokens[1:])
    for tag, args in desired.items():
        run(*command, "-A", chain, *args, "-m", "comment", "--comment", tag, "-j", "ACCEPT")
    return active


def nft_changes(objects, wanted, ufw_families):
    commands = []
    chains = {}
    for item in objects:
        chain = item.get("chain")
        if not chain or chain.get("hook") != "input" or chain.get("type") != "filter":
            continue
        family, table, name = chain["family"], chain["table"], chain["name"]
        if family not in ("ip", "ip6", "inet"):
            continue
        if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", part) for part in (table, name)):
            continue
        key = (family, table, name)
        managed = family in ufw_families and (table, name) == ("filter", "INPUT")
        active = not managed and (chain.get("policy") == "drop" or (table, name) == ("firewalld", "filter_INPUT"))
        desired = {OWNER + k: v for k, v in wanted.items()
                   if active and (family == "inet" or v[0] in (family, "inet"))}
        chains[key] = (desired, [])
    for item in objects:
        rule = item.get("rule")
        if not rule:
            continue
        key = (rule["family"], rule["table"], rule["chain"])
        if key not in chains:
            continue
        desired, barriers = chains[key]
        tag = rule.get("comment", "")
        if tag.startswith(OWNER):
            if desired.pop(tag, None) is None:
                commands.append(f"delete rule {' '.join(key)} handle {int(rule['handle'])}")
        elif all(set(expr) <= {"counter", "reject", "drop", "log"} for expr in rule["expr"]) and any(
            "drop" in expr or "reject" in expr for expr in rule["expr"]
        ):
            barriers.append(int(rule["handle"]))
    for key, (desired, barriers) in chains.items():
        # Preserve explicit policy, inserting only before an unconditional terminal denial.
        target = " ".join(key)
        action = f"insert rule {target} position {barriers[0]}" if barriers else f"add rule {target}"
        for tag, (family, device, port) in desired.items():
            match = f'iifname "{device}" ' if device else ""
            if family == "ip6":
                match += "ip6 saddr fe80::/10 "
            elif family == "ip" and key[0] == "inet":
                match += "meta nfproto ipv4 "
            commands.append(f'{action} {match}udp dport {port} accept comment "{tag}"')
    return commands


def reconcile(meshes):
    wanted = requirements(meshes)
    families = {family for family in ("ip", "ip6") if ufw(family, wanted)}
    ruleset = json.loads(run("nft", "-j", "-a", "list", "ruleset"))["nftables"]
    changes = nft_changes(ruleset, wanted, families)
    if changes:
        run("nft", "-f", "-", data="\n".join(changes) + "\n")


if __name__ == "__main__":
    reconcile(json.loads(sys.argv[1]))
