# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The firewall playbook: what it proposes, what it opens and closes, and that the earlier firewall comes back completely."""
import ipaddress
import json
import re
from pathlib import Path

import pytest

from firewall_tools import FIREWALL_CMD, UFW
from gate_lab import SHELLS
from novashield.remediation import playbooks as pbs
from novashield.scanner import checks
from novashield.scanner.parse import parse_firewall
from playbook_lab import Lab

NS = "198.51.100.250"
NS6 = "2001:db8:5::9"
SS = """Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("named",pid=1,fd=1))
udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:(("dhclient",pid=1,fd=1))
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=1,fd=1))
tcp LISTEN 0 9 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=1))
tcp LISTEN 0 9 [::]:443 [::]:* users:(("nginx",pid=1,fd=1))
tcp LISTEN 0 9 0.0.0.0:445 0.0.0.0:* users:(("smbd",pid=1,fd=1))
tcp LISTEN 0 9 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=1,fd=1))
tcp LISTEN 0 9 0.0.0.0:6379 0.0.0.0:* users:(("docker-proxy",pid=1,fd=1))
"""
DENIES = {"facts": {"firewall": {"active": True, "default_deny": True}}}
CHAIN = """table %s {
	chain %s {
		type filter hook input priority filter; policy %s;
		%s
	}
}
"""


def server(tmp_path, shell="sh", tool="ufw", incoming="DROP", outgoing="ACCEPT"):
    lab = Lab(tmp_path, shell)
    lab.tool("ss", f"cat <<'E'\n{SS}E")
    lab.tool("ip", 'case "$*" in *"route show default"*) echo "default via 203.0.113.1 dev eth0" ;; esac')
    if tool == "ufw":
        lab.tool("ufw", UFW)
        lab.file("etc/default/ufw", f'IPV6=yes\nDEFAULT_INPUT_POLICY="{incoming}"\nDEFAULT_OUTPUT_POLICY="{outgoing}"\nDEFAULT_FORWARD_POLICY="DROP"\n')
        lab.file("etc/ufw/user.rules", "")
        lab.file("etc/ufw/user6.rules", "")
        lab.file("etc/ufw/sysctl.conf", "net/ipv4/conf/all/accept_redirects=0\n")
        lab.file("proc/sys/net/ipv6/conf/all/forwarding", "0\n")
    else:
        lab.tool("firewall-cmd", FIREWALL_CMD)
        lab.tool("systemctl", f'echo "$*" >> {tmp_path}/systemctl\ncase "$*" in "enable --now firewalld") cp {tmp_path}/etc/firewalld/state.json {tmp_path}/run/firewalld.json ;; '
                              f'"disable --now firewalld") rm {tmp_path}/run/firewalld.json ;; *) exit 1 ;; esac')
        lab.file("etc/firewalld/state.json", json.dumps({"default": "public", "zones": {"public": {"services": ["ssh"]}}}))
    return lab


def ufw(lab, *cmds):
    for c in cmds:
        r = lab.sh(f"PATH={lab.bin}; ufw {c}")
        assert r.returncode == 0, r.stdout


def in_force(lab):
    text = lab.file("run/ufw.json")
    return json.loads(text) if text else None


def rules(lab, port="22"):
    """(action, source) of the rules in force that let somebody in on this port."""
    return {(r[0], r[5]) for r in in_force(lab)["rules"] if port in (r[2], *r[2].split(",")) and r[0] in ("allow", "limit")}


def decides(lab, address, port=22):
    """What ufw does with a connection from this address: the first rule that fits, then the general policy."""
    a = ipaddress.ip_address(address)
    for action, proto, ports, _, _, src, *rest in in_force(lab)["rules"]:
        spans = [[int(x) for x in p.split(":")] for p in ports.split(",")] if ports != "any" else [[port]]
        if proto != "udp" and "out" not in rest and a in ipaddress.ip_network(src, strict=False) and any(s[0] <= port <= s[-1] for s in spans):
            return action
    return in_force(lab)["policy"]["INPUT"]


def fwd(lab, where="run/firewalld.json", zone="public"):
    return json.loads(lab.file(where))["zones"][zone]


# --------------------------------------------------------------------------------------------- proposals


def listening(*ports, process="x"):
    return [{"proto": p.split("/")[1], "port": int(p.split("/")[0]), "exposed": True, "process": process} for p in ports]


@pytest.mark.parametrize("ports,tcp,udp,named", [
    (("53/tcp", "53/udp", "443/tcp"), "53,443", "53", []),
    (("2456/udp", "19132/udp", "64738/udp", "25565/tcp"), "25565", "2456,19132,64738", []),
    (("51821/udp",), "", "", ["51821/udp"]),
    (("139/tcp", "445/tcp", "137/udp", "5353/udp", "45678/udp"), "", "", ["139/tcp", "445/tcp", "137/udp", "5353/udp", "45678/udp"]),
    (("68/udp", "22/tcp"), "", "", []),
])
def test_proposed_ports_and_what_stays_out(ports, tcp, udp, named):
    info = {"ssh_ports": [22], "facts": {"listening": listening(*ports)}}
    assert pbs._defaults_firewall(info) == {"allow_tcp": tcp, "allow_udp": udp}
    text = " ".join(pbs.get("firewall_policy").meta(info)["notes"])
    assert re.findall(r"\d+/(?:tcp|udp)", text) == named


def test_a_kernel_service_on_a_high_port_and_docker():
    info = {"ssh_ports": [22], "facts": {"listening": listening("51821/udp", process="") + listening("6379/tcp", "8080/tcp", process="docker-proxy")}}
    assert pbs._defaults_firewall(info) == {"allow_tcp": "8080", "allow_udp": "51821"}
    notes = pbs.get("firewall_policy").meta(info)["notes"]
    assert len(notes) == 1 and "stay reachable: 6379/tcp (docker-proxy)" in notes[0]
    info["facts"]["listening"] += listening("111/udp")  # the kernel's part of NFS uses such ports as well
    assert pbs._defaults_firewall(info)["allow_udp"] == ""


def test_containers_are_other_machines_for_ufw():
    """What only containers use (a database at the address of the Docker bridge) is closed for them as well."""
    facts = {"listening": listening("5432/tcp"), "containers": {"runtimes": {"docker": "27.1"}}}
    notes = lambda **kw: " ".join(pbs.get("firewall_policy").meta({"ssh_ports": [22], "facts": {**facts, **kw}})["notes"])  # noqa: E731
    assert "will be closed for other machines and for containers on this server (unless" in notes()
    for other in ({"containers": {"runtimes": {}}}, {"updates": {"pm": "dnf"}}, {"firewall": {"details": {"firewalld": "running"}}}):
        assert "will be closed for other machines (unless" in notes(**other)


def test_a_firewall_that_denies_already_gets_no_proposals():
    info = {"ssh_ports": [22], "ns_ip": NS, "facts": {**DENIES["facts"], "listening": listening("8006/tcp", "9443/tcp", "53/udp")}}
    assert pbs._defaults_firewall(info) == {"allow_tcp": "", "allow_udp": ""}
    pb = pbs.get("firewall_policy")
    assert "stays closed" in pb.meta(info)["notes"][0]
    assert any("only be reachable" in n and NS in n for n in pb.notes_for(info, {"ssh_sources": "10.8.0.0/24"}))
    script = pbs.render(pb, info, {}, "t1")
    assert "ALLOW=''\n" in script
    for details, own in (({"nft_rules": 9}, True), ({"ufw": "inactive", "iptables_input_rules": 4}, True), ({"ufw": "active", "nft_rules": 40}, False), ({"firewalld": "running"}, False)):
        info["facts"]["firewall"]["details"] = details
        assert ("changes nothing here" in pb.meta(info)["notes"][0]) is own


NUMBERED = """Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 8080/tcp                   DENY IN     Anywhere
[ 2] 8443                       REJECT IN   Anywhere                   (log) # not yet
[ 3] 9000/tcp                   DENY IN     192.0.2.0/24
[ 4] 9001/tcp on eth1           DENY IN     Anywhere
[ 5] 9002/tcp                   ALLOW IN    Anywhere
[ 6] 9000:9002,9443/tcp         DENY IN     Anywhere
[ 7] 53/udp                     DENY IN     Anywhere
[ 8] 443/tcp                    DENY OUT    Anywhere                   (out)
[ 9] :,/tcp                     DENY IN     Anywhere
[12] 5000/tcp (v6)              DENY IN     Anywhere (v6)
"""


def test_a_port_that_a_rule_closes_is_not_proposed():
    ports = ("443/tcp", "5000/tcp", "9002/tcp", "8080/tcp", "8443/tcp", "9000/tcp", "9001/tcp", "9443/tcp", "53/udp", "53/tcp")
    info = {"ssh_ports": [22], "facts": {"firewall": {"active": True, "default_deny": False}, "firewall_raw": NUMBERED, "listening": listening(*ports)}}
    assert pbs._defaults_firewall(info) == {"allow_tcp": "53,443,5000,9002", "allow_udp": ""}
    note, = pbs.get("firewall_policy").meta(info)["notes"]
    assert "closes these services already" in note and re.findall(r"\d+/(?:tcp|udp)", note) == ["8080/tcp", "8443/tcp", "9000/tcp", "9001/tcp", "9443/tcp", "53/udp"]


def test_checks_offer_the_playbook_only_where_it_helps():
    def run(firewall, external=None):
        ctx = checks.Context(kind="linux", facts={"sshd": {}, "firewall": firewall}, settings={}, threat_stats={}, vulns=[], osv_status="ok",
                             external=external, shield_enabled=False, previous=None)
        return {r.check_id: r for r in checks.run_checks(ctx)}
    denies = parse_firewall(["#ufw", "Status: active", "Default: deny (incoming), allow (outgoing)"])
    assert run(denies, {"open_ports": [6379]})["EXP-001"].playbook is None
    assert run({}, {"open_ports": [6379]})["EXP-001"].playbook == "firewall_policy"
    allows = parse_firewall(["#ufw", "Status: active", "Default: allow (incoming), allow (outgoing)"])
    assert run(allows)["NET-002"].playbook == "firewall_policy"
    own = parse_firewall(["#iptables", "-P INPUT ACCEPT", "-A INPUT -p tcp --dport 25 -j DROP"])
    assert run(own)["NET-002"].status == "fail" and run(own)["NET-002"].playbook is None  # the playbook leaves such rules alone
    for last in ("-A INPUT -j DROP", "-A INPUT -j REJECT --reject-with icmp-host-prohibited"):
        fw = parse_firewall(["#iptables", "-P INPUT ACCEPT", "-A INPUT -p tcp --dport 22 -j ACCEPT", last])
        assert fw["default_deny"] and run(fw)["NET-002"].status == "pass"
    assert not parse_firewall(["#iptables", "-P INPUT ACCEPT", "-A INPUT -j DROP", "-A INPUT -p tcp --dport 22 -j ACCEPT"])["default_deny"]


@pytest.mark.parametrize("four,six,denies", [
    (["-P INPUT ACCEPT"], ["-P INPUT ACCEPT", "-A INPUT -i lo -j ACCEPT", "-A INPUT -j DROP"], False),
    (["-P INPUT ACCEPT"], ["-P INPUT DROP"], False),
    (["-P INPUT ACCEPT", "-A INPUT -p tcp --dport 22 -j ACCEPT", "-A INPUT -j DROP"], ["-P INPUT ACCEPT"] + ["-A INPUT -p tcp --dport 25 -j ACCEPT"] * 9, True),
    (["-P INPUT DROP"], [], True),
])
def test_the_rules_for_ipv4_and_ipv6_are_two_lists(four, six, denies):
    fw = parse_firewall(["#iptables", *four, "#iptables_total=9", "#ip6tables", *six])
    assert fw["active"] and fw["default_deny"] is denies


def collected(lab):
    """The firewall section as the collector writes it with the tools of this folder."""
    section = (Path(pbs.__file__).parents[1] / "scanner/collect.sh").read_text().partition("\nsec firewall\n")[2].partition("\nsec firewall_raw\n")[0]
    return lab.sh(f'PATH={lab.bin}; has() {{ command -v "$1" >/dev/null; }}; lim() {{ shift; "$@"; }}\n{section}').stdout.splitlines()


def test_the_last_rule_of_a_long_list_is_reported(tmp_path):
    lab = Lab(tmp_path)
    for n in (3, 60, 61, 200):
        lab.tool("iptables", f'n=1; while [ $n -lt {n} ]; do echo "-A INPUT -p tcp --dport $n -j ACCEPT"; n=$((n + 1)); done; echo "-A INPUT -j DROP"')
        out = collected(lab)
        assert len(out) == min(n, 60) + 2 and out[-2] == "-A INPUT -j DROP" and parse_firewall(out)["default_deny"], out


@pytest.mark.parametrize("family,denies", [("ip", True), ("inet", True), ("ip6", False)])
def test_the_family_of_an_nftables_chain_is_reported(tmp_path, family, denies):
    lab = Lab(tmp_path)
    lab.tool("nft", "cat <<'E'\n" + CHAIN % (f"{family} filter", "INPUT", "drop", "") + CHAIN % ("ip other", "INPUT", "accept", "") + "E")
    assert parse_firewall(collected(lab))["default_deny"] is denies


GLOBAL6 = "20010db8000000000000000000000001 02 40 00 80     eth0\n"
LOCAL6 = "fe800000000000000000000000000001 02 40 20 80     eth0\nfd000000000000000000000000000001 02 40 00 80     eth0\n00000000000000000000000000000001 01 80 10 80       lo\n"
OPEN = "-P INPUT ACCEPT"


@pytest.mark.parametrize("addresses,tools,is_open", [
    (GLOBAL6 + LOCAL6, {"iptables": "-P INPUT DROP", "ip6tables": OPEN}, True), (LOCAL6, {"iptables": "-P INPUT DROP", "ip6tables": OPEN}, False),
    ("", {"iptables": "-P INPUT DROP", "ip6tables": OPEN}, False), (GLOBAL6, {"iptables": "-P INPUT DROP", "ip6tables": "-P INPUT DROP"}, False),
    (GLOBAL6, {"iptables": "-P INPUT DROP", "ip6tables": OPEN + "\n-A INPUT -p tcp --dport 22 -j ACCEPT" * 80 + "\n-A INPUT -j DROP"}, False),
    (GLOBAL6, {"iptables": OPEN + "\n-A INPUT -j DROP", "ip6tables": OPEN + "\n-A INPUT -p tcp --dport 25 -j DROP"}, True),
    (GLOBAL6, {"nft": CHAIN % ("ip filter", "INPUT", "drop", "") + CHAIN % ("inet novashield", "input", "accept", "")}, True),
    (GLOBAL6, {"nft": CHAIN % ("ip filter", "INPUT", "drop", "") + CHAIN % ("inet x", "input", "accept", "")}, False),  # nobody knows how it ends
    (GLOBAL6, {"nft": CHAIN % ("ip fw", "input", "drop", "") + CHAIN % ("ip6 fw", "input", "accept", ""), "iptables": OPEN, "ip6tables": OPEN}, False),
    (GLOBAL6, {"nft": CHAIN % ("ip filter", "INPUT", "drop", "") + CHAIN % ("ip6 filter", "INPUT", "accept", ""), "iptables": "-P INPUT DROP", "ip6tables": OPEN}, True),
    (GLOBAL6, {"nft": CHAIN % ("ip filter", "INPUT", "drop", "") + CHAIN % ("ip6 filter", "INPUT", "accept", ""), "iptables": "-P INPUT DROP", "ip6tables": ""}, False),
    (GLOBAL6, {"nft": CHAIN % ("ip filter", "INPUT", "drop", "") + CHAIN % ("inet f2b-table", "f2b-chain", "accept", ""), "iptables": "-P INPUT DROP", "ip6tables": OPEN}, True),
    (GLOBAL6, {"nft": CHAIN % ("inet filter", "INPUT", "drop", ""), "iptables": OPEN, "ip6tables": OPEN}, False),
    (GLOBAL6, {"ufw": "Status: active\nDefault: deny (incoming), allow (outgoing)", "iptables": "-P INPUT DROP", "ip6tables": OPEN}, False),
    (GLOBAL6, {"iptables": OPEN, "ip6tables": OPEN}, False),
])
def test_ipv6_without_rules_of_its_own(tmp_path, addresses, tools, is_open):
    lab = Lab(tmp_path)
    lab.file("proc/net/if_inet6", addresses)
    for tool, text in tools.items():
        lab.tool(tool, f"cat <<'E'\n{text}\nE")
    fw = parse_firewall(collected(lab))
    assert fw.get("ipv6_open", False) is is_open and pbs._denies({"facts": {"firewall": fw}}) is (tools.get("iptables") != OPEN or "policy drop" in tools.get("nft", ""))
    listening = [{"addr": a, "port": p, "proto": "tcp", "process": "", "exposed": True} for a, p in (("*", 6379), ("0.0.0.0", 3306), ("::", 27017))]
    ctx = checks.Context(kind="linux", facts={"firewall": fw, "listening": listening})
    default, exposed = checks.firewall(ctx)[-1], next(r for r in checks.exposed_services(ctx) if r.check_id == "NET-003")
    if is_open:
        assert default.status == "fail" and "IPv4 only" in default.detail and default.playbook is None
        assert (exposed.status, exposed.severity, exposed.items) == ("fail", "high", ["Redis tcp/6379", "MongoDB tcp/27017"]) and exposed.playbook is None
        listening[:] = listening[1:2]
        assert next(r for r in checks.exposed_services(ctx) if r.check_id == "NET-003").severity == "low"  # it listens on an IPv4 address only
    elif fw["default_deny"]:
        assert default.status == "pass" and (exposed.status, exposed.severity) == ("warn", "low")


def test_a_report_without_the_addresses_of_the_server():
    """Collectors before 0.6.4: IPv4 decides, as before."""
    fw = parse_firewall(["#iptables", "-P INPUT DROP", "#ip6tables", OPEN])
    assert fw["default_deny"] and "ipv6_open" not in fw


# --------------------------------------------------------------------------------------------- ufw


@pytest.mark.parametrize("shell", SHELLS)
def test_ufw_undo_brings_back_everything(tmp_path, shell):
    lab = server(tmp_path, shell, incoming="ACCEPT")
    ufw(lab, "deny 3306/tcp", "enable")
    before = in_force(lab), lab.file("etc/default/ufw"), lab.file("etc/ufw/user.rules")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443", "ssh_sources": "10.8.0.0/24"})
    assert r.returncode == 0, r.stdout
    assert in_force(lab)["policy"]["INPUT"] == "DROP" and rules(lab) == {("allow", NS), ("allow", "10.8.0.0/24")} and rules(lab, "443")
    assert "closed for other machines by this firewall: 53/udp (named), 445/tcp (smbd)\n" in r.stdout and "still reachable: 6379/tcp (docker-proxy)" in r.stdout
    assert "earlier state is back" in lab.fire()
    assert (in_force(lab), lab.file("etc/default/ufw"), lab.file("etc/ufw/user.rules")) == before
    assert not list((tmp_path / "run").glob("novashield-rollback*"))


def test_ufw_that_was_off_goes_off_again(tmp_path):
    lab = server(tmp_path, outgoing="DROP")
    lab.tool("iptables", f'case "$*" in "-S") echo "-P INPUT ACCEPT"; echo "-P FORWARD ACCEPT"; echo "-P OUTPUT ACCEPT" ;; "-S FORWARD") echo "-P FORWARD ACCEPT" ;; '
                         f'"-P "*) echo "$*" >> {tmp_path}/policies ;; esac')
    lab.file("proc/sys/net/ipv4/ip_forward", "1\n")
    lab.file("proc/sys/net/ipv4/conf/all/accept_redirects", "1\n")
    stored = lab.file("etc/default/ufw")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"})
    assert r.returncode == 0, r.stdout
    policy = in_force(lab)["policy"]
    assert policy == {"INPUT": "DROP", "OUTPUT": "ACCEPT", "FORWARD": "ACCEPT"}  # what passes through or out today still does
    assert rules(lab) == {("allow", NS), ("limit", "0.0.0.0/0"), ("limit", "::/0")}
    lab.file("proc/sys/net/ipv4/conf/all/accept_redirects", "0\n")  # ufw sets this when it starts
    lab.fire()
    assert in_force(lab) is None and lab.file("etc/default/ufw") == stored and lab.file("proc/sys/net/ipv4/conf/all/accept_redirects") == "1\n"
    assert lab.file("policies").splitlines() == ["-P INPUT ACCEPT", "-P FORWARD ACCEPT", "-P OUTPUT ACCEPT"]


@pytest.mark.parametrize("again", [False, True])
def test_ufw_a_stricter_firewall_stays_as_strict(tmp_path, again):
    lab = server(tmp_path, outgoing="DROP")
    ufw(lab, "allow out to any port 53", "allow from 10.8.0.0/24 to any port 22 proto tcp", "enable")
    for token in ("t1", "t2")[:1 + again]:
        r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, token=token)
        assert r.returncode == 0, r.stdout
        lab.timer(token).unlink()  # confirmed
    now = in_force(lab)
    assert now["policy"] == {"INPUT": "DROP", "OUTPUT": "DROP", "FORWARD": "DROP"} and rules(lab) == {("allow", NS), ("allow", "10.8.0.0/24")}
    assert [r for r in now["rules"] if r[-1] == "out"] and "SSH stays restricted as it was" in r.stdout and not rules(lab, "443")


def test_ufw_restricting_ssh_replaces_every_broader_rule(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "allow OpenSSH", "allow 22", "limit in on eth0 to any port 22 proto tcp", "allow Web\\ Full", "allow from 192.0.2.0/24", "enable")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24"}, "t1", env={"NS_SSH_CLIENT": "203.0.113.77 0 0"})
    assert r.returncode == 0, r.stdout
    assert rules(lab) == {("allow", NS), ("allow", "203.0.113.77"), ("allow", "10.8.0.0/24")} and rules(lab, "80")
    assert "replaced" in r.stdout and "allow any/any from 192.0.2.0/24" in r.stdout  # a rule for everything stays, and is named
    lab.timer().unlink()
    r = lab.run("firewall_policy", {"ns_ip": "203.0.113.9", **DENIES}, {"ssh_sources": "192.0.2.7"}, "t2")  # other networks, NovaShield has another address
    assert r.returncode == 0 and rules(lab) == {("allow", "203.0.113.9"), ("allow", "192.0.2.7")}, r.stdout
    lab.timer("t2").unlink()
    r = lab.run("firewall_policy", {"ns_ip": "203.0.113.9", **DENIES}, {"ssh_sources": "anywhere"}, "t3")
    assert r.returncode == 0 and ("limit", "0.0.0.0/0") in rules(lab), r.stdout


MANAGEMENT = "comment 'NovaShield management'"


@pytest.mark.parametrize("version,setup,params", [
    ("0.36", (), {}), ("0.35", (), {}), ("0.36", ("allow 22/tcp",), {}), ("0.36", ("allow OpenSSH", "allow 80/tcp"), {}), ("0.36", ("deny 22",), {"ssh_sources": "anywhere"}),
    ("0.36", ("allow from 2001:db8:5::9 to any port 22 proto tcp " + MANAGEMENT, "limit 22/tcp"), {}),  # what earlier versions wrote
    ("0.36", ("deny from 2001:db8::/32", "limit 22/tcp", "allow from 2001:db8:5::9/64 to any port 22 proto tcp " + MANAGEMENT), {}),
    ("0.35", ("allow 80/tcp", "deny from 2001:db8::/32", "allow 22/tcp"), {}),
])
def test_ufw_novashield_comes_before_the_rate_limit(tmp_path, version, setup, params):
    lab = server(tmp_path)
    if version == "0.35":
        lab.file("ufw-0.35", "")
    ufw(lab, *setup, *(["enable"] if setup else []))
    stored = None
    for token, client in (("t1", NS6), ("t2", "2001:db8:5::77")):  # the address changes within its network
        r = lab.run("firewall_policy", {"ns_ip": NS6}, params, token, env={"NS_SSH_CLIENT": f"{client} 0 0"})
        assert r.returncode == 0, r.stdout
        lab.timer(token).unlink()
        assert decides(lab, NS6) == decides(lab, "2001:db8:5::77") == "allow" and decides(lab, "203.0.113.7") == "limit"
        assert decides(lab, "2001:db8:f::1") == ("deny" if "deny from 2001:db8::/32" in setup else "limit")
        assert len(re.findall(NS6[:-1], lab.file("etc/ufw/user6.rules"))) == 1 and stored in (None, lab.file("etc/ufw/user6.rules"))
        stored = lab.file("etc/ufw/user6.rules")


@pytest.mark.parametrize("version,block", [("0.36", "deny 22/tcp"), ("0.36", "reject 1:1024/tcp"), ("0.36", "deny from 198.51.100.0/24"), ("0.35", "deny 22/tcp")])
def test_ufw_the_networks_for_ssh_come_before_rules_that_block(tmp_path, version, block):
    lab = server(tmp_path)
    if version == "0.35":
        lab.file("ufw-0.35", "")
    ufw(lab, "allow from 198.51.100.77 to any port 22 proto tcp", block, "deny from 10.8.0.0/24 to any port 22 proto tcp", "allow 8080/tcp", "allow 22", "enable")
    for token in ("t1", "t2"):
        r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24, 198.51.100.77, 2001:db8:7::/48, 2001:db8:8::1"}, token)
        assert r.returncode == 0, r.stdout
        lab.timer(token).unlink()
        assert {decides(lab, a) for a in (NS, "198.51.100.77", "10.8.0.5", "2001:db8:7::5", "2001:db8:8::1")} == {"allow"}
        assert {decides(lab, a) for a in ("203.0.113.7", "198.51.100.78", "2001:db8:f::1")} <= {"deny", "reject", "DROP"} and decides(lab, "203.0.113.7", 8080) == "allow"
        assert ("allow", "0.0.0.0/0") not in rules(lab) and ("allow", "::/0") not in rules(lab)
    shown = r.stdout[r.stdout.index("the first one that fits counts"):]
    assert shown.index(f"from {NS}\n") < shown.index("from 198.51.100.77\n") < shown.index("deny" if "deny" in block else "reject")


def test_ufw_what_is_closed_today_stays_closed(tmp_path):
    lab = server(tmp_path, incoming="ACCEPT")  # the general policy lets everything in, a rule closes SSH
    ufw(lab, "allow from 10.8.0.0/24 to any port 22 proto tcp", "deny 22/tcp", "enable")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"})
    assert r.returncode == 0 and "SSH stays restricted as it was" in r.stdout, r.stdout
    assert [decides(lab, a) for a in (NS, "10.8.0.5", "203.0.113.7")] == ["allow", "allow", "deny"]


def before_and_after(lab, params=None, addresses=("203.0.113.7", "10.8.0.5", "2001:db8:f::1"), **info):
    """What happens to SSH from these addresses at other interfaces than eth0: today, and after two runs of the playbook."""
    def at(interface, dst, a):
        """The first ufw rule that fits a connection that comes in there to this address of the server, or the general policy."""
        for action, _, ports, to, _, src, *rest in in_force(lab)["rules"]:
            if (ports in ("any", "22") and ipaddress.ip_address(a) in ipaddress.ip_network(src, strict=False) and rest[0] in ("in", f"in_{interface}")
                    and ipaddress.ip_address(dst) in ipaddress.ip_network(to, strict=False)):
                return "in" if action in ("allow", "limit") else "out"
        return "in" if in_force(lab)["policy"]["INPUT"] == "ACCEPT" else "out"

    def look():
        return {(i, d, a): at(i, d, a) for i in ("eth0", "eth1") for a in addresses for d in (("2001:db8:a::1", "2001:db8:b::1") if ":" in a else ("10.9.0.1", "203.0.113.1"))}
    before, facts = look(), DENIES["facts"] if in_force(lab)["policy"]["INPUT"] == "DROP" else {}
    for token in ("t1", "t2"):
        r = lab.run("firewall_policy", {"ns_ip": NS, "facts": facts, **info}, params, token)
        assert r.returncode == 0, r.stdout
        lab.timer(token).unlink()
        assert at("eth0", "203.0.113.1", NS) == "in"
    return before, look(), r.stdout


@pytest.mark.parametrize("incoming,setup,stays", [
    ("ACCEPT", ("deny in on eth0 to any port 22 proto tcp",), False), ("ACCEPT", ("deny from ::/0 to any port 22 proto tcp",), False),
    ("ACCEPT", ("reject from any to 203.0.113.1 port 22 proto tcp",), False), ("ACCEPT", ("deny 22",), True), ("ACCEPT", (), False),
    ("DROP", ("allow from any to 10.9.0.1 port 22 proto tcp",), True), ("DROP", ("allow from any to 10.9.0.1 port 22 proto tcp", "deny 22"), True),
    ("DROP", ("allow from any to 2001:db8:a::1 port 22 proto tcp",), True), ("DROP", ("allow in on eth0 to any port 22 proto tcp",), True),
    ("DROP", ("allow in on eth1 to any port 22", "deny 22/tcp"), True), ("DROP", ("allow from 0.0.0.0/0 to any port 22 proto tcp",), False),
    ("DROP", ("allow 22/tcp", "deny 22"), False), ("DROP", (), True),
])
def test_ufw_ssh_stays_open_and_closed_where_it_is_today(tmp_path, incoming, setup, stays):
    lab = server(tmp_path, incoming=incoming)
    ufw(lab, *setup, "enable")
    before, after, out = before_and_after(lab)
    assert after == before and ("SSH stays restricted as it was: port 22\n" in out) is stays, out
    blocks = {tuple(r) for r in in_force(lab)["rules"] if r[0] in ("deny", "reject")}
    assert len(blocks) == sum((2 - (":" in c or "." in c)) for c in setup if c.startswith(("deny", "reject")))  # none of them became another one
    assert " to 10.9.0.1 from anywhere\n" in out or not any("10.9.0.1" in c for c in setup)


@pytest.mark.parametrize("setup,refused", [((), False), (("deny in on eth0 to any port 22 proto tcp",), True), (("deny from any to 203.0.113.1 port 22 proto tcp",), True),
                                           (("allow 22/tcp",), False), (("deny from 192.0.2.66",), False)])
def test_ufw_reset_does_not_open_ssh(tmp_path, setup, refused):
    lab = server(tmp_path, incoming="ACCEPT")
    ufw(lab, *setup, "enable")
    before = in_force(lab)
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"reset_existing": True})
    assert (r.returncode == 1 and "or 'anywhere'" in r.stdout and in_force(lab) == before) if refused else (r.returncode == 0 and decides(lab, "203.0.113.7") == "limit"), r.stdout


def test_ufw_anywhere_means_every_interface(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "deny in on eth0 to any port 22 proto tcp", "enable")
    before = in_force(lab)
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "anywhere"})
    assert r.returncode == 1 and "deny 22/tcp from anywhere on eth0" in r.stdout and in_force(lab) == before, r.stdout


def test_ufw_anywhere_behind_a_rule_for_one_interface(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "allow in on eth0 to any port 22 proto tcp", "deny 20:30/tcp", "enable")
    before = in_force(lab)
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "anywhere"})
    assert r.returncode == 1 and "deny 20:30/tcp from anywhere" in r.stdout and in_force(lab) == before, r.stdout


@pytest.mark.parametrize("setup,named", [(("allow in on vpn0", "deny in on eth0"), "deny any/any from anywhere on eth0"), (("deny in on eth0 to any port 22 proto tcp",), "on eth0"),
                                         (("deny from any to 203.0.113.1 port 22 proto tcp",), "to 203.0.113.1 from anywhere"),
                                         (("allow in on eth0 to any port 22 proto tcp", "deny 20:30/tcp"), "deny 20:30/tcp from anywhere"),
                                         (("allow in on eth0 to any port 22 proto tcp", "deny in on wg0 to any port 22 proto tcp"), "deny 22/tcp from anywhere on wg0"),
                                         (("deny in on wg0 to any port 22 proto tcp", "allow in on eth0 to any port 22 proto tcp"), "deny 22/tcp from anywhere on wg0")])
def test_ufw_old_rules_of_a_firewall_that_was_off_do_not_close_ssh(tmp_path, setup, named):
    """Without a firewall everybody can use SSH, at every address and interface: what somebody once tried out must not change that."""
    lab = server(tmp_path)
    ufw(lab, *setup)
    stored = lab.file("etc/ufw/user.rules")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"})
    assert r.returncode == 1 and named in r.stdout and "remove it first" in r.stdout and in_force(lab) is None and lab.file("etc/ufw/user.rules") == stored, r.stdout
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443", "reset_existing": True}, "t2")
    assert r.returncode == 0 and decides(lab, "203.0.113.7") == "limit" and decides(lab, "203.0.113.7", 443) == "allow", r.stdout


def test_ufw_old_rules_that_change_nothing_are_in_nobodys_way(tmp_path):
    """Everything on eth0 is closed but SSH and the website: rules that are behind those for these two."""
    lab = server(tmp_path)
    ufw(lab, "deny from 192.0.2.66", "allow in on eth0 to any port 22 proto tcp", "allow in on eth0 to any port 443 proto tcp", "deny in on eth0")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"})
    assert r.returncode == 0 and "SSH stays restricted" not in r.stdout and "stay closed" not in r.stdout, r.stdout


@pytest.mark.parametrize("rule,named", [
    (("deny in on eth0 to any port 443 proto tcp",), "deny 443/tcp from anywhere on eth0"), (("reject 400:500/tcp",), "reject 400:500/tcp from anywhere"),
    (("allow in on eth0 to any port 443 proto tcp", "deny 443"), "deny 443/any from anywhere"), (("deny in on wg0 to any port 443 proto tcp",), "deny 443/tcp from anywhere on wg0"),
])
def test_ufw_old_rules_of_a_firewall_that_was_off_do_not_close_a_website(tmp_path, rule, named):
    lab = server(tmp_path)
    ufw(lab, "allow 22/tcp", *rule)
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "80,443"})
    assert r.returncode == 1 and named in r.stdout and "leave these ports out: 443/tcp, 443/tcp (IPv6)" in r.stdout and in_force(lab) is None, r.stdout
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "80"}, "t2")
    assert r.returncode == 0 and decides(lab, "203.0.113.7") == "limit" and decides(lab, "203.0.113.7", 80) == "allow", r.stdout


def test_a_port_nothing_listens_on_decides_nothing(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "allow 22/tcp", "allow 8080/tcp", "enable")
    info = {"ns_ip": NS, "ssh_ports": [22, 2200], **DENIES}  # NovaShield connects to 2200, a port forwarding leads to 22
    r = lab.run("firewall_policy", info)
    assert r.returncode == 0 and "restricted" not in r.stdout and decides(lab, "203.0.113.7") == "limit" and decides(lab, "203.0.113.7", 2200) == "DROP", r.stdout
    lab.timer().unlink()
    r = lab.run("firewall_policy", info, {"reset_existing": True}, "t2")
    assert r.returncode == 0 and decides(lab, "203.0.113.7") == "limit" and not rules(lab, "8080"), r.stdout
    lab.timer("t2").unlink()
    lab.tool("ss", "exit 1")  # what listens is unknown: every port counts
    r = lab.run("firewall_policy", info, {"reset_existing": True}, "t3")
    assert r.returncode == 1 and "SSH (port 2200) is restricted" in r.stdout


def test_ufw_only_a_port_that_was_typed_in_replaces_a_rule_that_closes_it(tmp_path):
    lab = server(tmp_path, incoming="ACCEPT")
    ufw(lab, "deny 8080/tcp", "deny 53/udp", "deny from ::/0 to any port 81 proto tcp", "deny 8443", "allow 9000/tcp", "deny 9000/tcp", "allow 9001/tcp", "enable")
    info = {"ns_ip": NS, "facts": {"listening": listening("80/tcp", "81/tcp", "8080/tcp", "8443/tcp", "9001/tcp", "53/udp")}}
    r = lab.run("firewall_policy", info)  # proposed: the scan has not seen the rules
    assert r.returncode == 0 and "they stay closed: 81/tcp (IPv6), 8080/tcp, 8080/tcp (IPv6), 8443/tcp, 8443/tcp (IPv6), 53/udp, 53/udp (IPv6)\n" in r.stdout, r.stdout
    assert [decides(lab, a, p) for a in ("203.0.113.7", "2001:db8:f::1") for p in (80, 81, 8080, 8443, 9001)] == ["allow", "allow", "deny", "deny", "allow", "allow", "deny", "deny", "deny", "allow"]
    assert [x[0] for x in in_force(lab)["rules"] if x[2] == "53"] == ["deny", "deny"]
    lab.timer().unlink()
    info["facts"]["firewall_raw"] = NUMBERED
    r = lab.run("firewall_policy", info, {"allow_tcp": "80,8080"}, "t2")
    assert r.returncode == 0 and decides(lab, "203.0.113.7", 8080) == decides(lab, "2001:db8:f::1", 8080) == "allow" and "stay closed" not in r.stdout, r.stdout


def test_ufw_two_ssh_ports_are_two_decisions(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "allow from 10.8.0.0/24 to any port 22 proto tcp", "allow 2222/tcp", "enable")
    r = lab.run("firewall_policy", {"ns_ip": NS, "ssh_ports": [22, 2222], **DENIES})
    assert r.returncode == 0, r.stdout
    assert [decides(lab, "203.0.113.7", p) for p in (22, 2222)] == ["DROP", "limit"] and [decides(lab, NS, p) for p in (22, 2222)] == ["allow", "allow"]


def test_ufw_the_rate_limit_takes_the_place_of_the_rule_that_was_there(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "deny from 192.0.2.66", "allow OpenSSH", "allow 22", "enable")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES})
    assert r.returncode == 0 and [decides(lab, a) for a in ("192.0.2.66", "203.0.113.7", "2001:db8:f::1")] == ["deny", "limit", "limit"], r.stdout


def test_ufw_a_rule_that_still_blocks_ends_with_the_earlier_state(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "deny 1:1024/tcp", "enable")
    before = in_force(lab)
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "anywhere"})
    assert r.returncode == 1 and "deny 1:1024/tcp from anywhere" in r.stdout and in_force(lab) == before and not lab.timer().exists(), r.stdout


def test_ufw_without_ipv6(tmp_path):
    lab = server(tmp_path)
    lab.file("etc/default/ufw", lab.file("etc/default/ufw").replace("IPV6=yes", "IPV6=no"))
    ufw(lab, "allow 22/tcp", "enable")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, env={"NS_SSH_CLIENT": f"{NS6} 0 0"})
    assert r.returncode == 0 and rules(lab) == {("allow", NS), ("limit", "0.0.0.0/0")}, r.stdout


@pytest.mark.parametrize("setup,params,text", [
    (("allow 20:25/tcp",), {"ssh_sources": "10.8.0.0/24"}, "allow 20:25/tcp from anywhere"),
    (("allow from 10.8.0.0/24 to any port 22 proto tcp",), {"reset_existing": True}, "or 'anywhere'"),
])
def test_ufw_refuses_before_a_change(tmp_path, setup, params, text):
    lab = server(tmp_path)
    ufw(lab, *setup, "enable")
    before = lab.file("etc/ufw/user.rules"), in_force(lab)
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, params)
    assert r.returncode == 1 and text in r.stdout and "Nothing was changed" in r.stdout
    assert (lab.file("etc/ufw/user.rules"), in_force(lab)) == before and not lab.timer().exists()


def test_ufw_reset_keeps_rules_for_outgoing_connections(tmp_path):
    lab = server(tmp_path, outgoing="DROP")
    ufw(lab, "allow out to any port 53", "allow 8080/tcp", "allow OpenSSH", "enable")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24", "reset_existing": True, "allow_tcp": "80"})
    assert r.returncode == 0, r.stdout
    left = {(r[0], r[2], r[5], r[-1] if r[-1] == "out" else "in") for r in in_force(lab)["rules"] if ":" not in r[5]}
    assert left == {("allow", "53", "0.0.0.0/0", "out"), ("allow", "80", "0.0.0.0/0", "in"), ("allow", "22", NS, "in"), ("allow", "22", "10.8.0.0/24", "in")}


def test_a_rule_that_cannot_be_set_ends_with_the_earlier_state(tmp_path):
    lab = server(tmp_path)
    ufw(lab, "allow OpenSSH", "enable")
    before = in_force(lab)
    lab.tool("ufw", UFW.replace("import json, os, re, sys\n", "import json, os, re, sys\nif '10.8.0.0/24' in sys.argv: sys.exit('ERROR: no')\n", 1))
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24"})
    assert r.returncode == 1 and "putting the earlier state back" in r.stdout and in_force(lab) == before and not lab.timer().exists()


@pytest.mark.parametrize("own", ["-P INPUT DROP", "-A INPUT -j DROP", "-A INPUT -j REJECT --reject-with icmp-port-unreachable", "-A INPUT -i eth0 -j RULES", "-A INPUT -g MINE",
                                 "-A INPUT -i eth0 -j DROP", "-A INPUT ! -i vpn0 -j REJECT --reject-with icmp-port-unreachable", "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP",
                                 "-A INPUT -i eth0 -m conntrack --ctstate INVALID,NEW -j DROP", "-A INPUT -p udp -j DROP",
                                 "-A INPUT ! -s 198.51.100.0/24 -j DROP", "-A INPUT -p tcp -m multiport ! --dports 22,443 -j DROP", "-A INPUT -p tcp -m tcp ! --dport 22 -j REJECT",
                                 "-A INPUT ! -p icmp -j DROP", "-A INPUT -m set ! --match-set office src -j DROP", "-A INPUT -m addrtype ! --dst-type LOCAL -j DROP"])
def test_own_iptables_rules_are_left_alone(tmp_path, own):
    lab = server(tmp_path)
    lab.tool("iptables", f'[ "$*" != "-S INPUT" ] || echo "{own}"')
    r = lab.run("firewall_policy", {"ns_ip": NS})
    assert r.returncode == 10 and own in r.stdout and in_force(lab) is None and not lab.timer().exists()


@pytest.mark.parametrize("line", ["-A INPUT -p udp --dport 51820 -j ACCEPT", "-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd", "-A INPUT -s 192.0.2.9 -j DROP", "-A INPUT -j DOCKER-USER",
                                  "-A INPUT -i eth0 -p tcp -m tcp --dport 25 -j DROP", "-A INPUT -p icmp -m icmp --icmp-type 8 -j DROP", "-A INPUT -m set --match-set bad src -j DROP",
                                  "-A INPUT -m conntrack --ctstate INVALID -j DROP", "-A INPUT -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m conntrack --ctstate NEW -j DROP",
                                  "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP", "-A INPUT ! -s 198.51.100.0/24 -p tcp -m tcp --dport 3306 -j DROP",
                                  "-A INPUT -s 192.0.2.9/32 -p tcp -m tcp ! --dport 22 -j DROP", "-A INPUT -m addrtype --dst-type BROADCAST -j DROP"])
def test_single_rules_and_those_of_tools_are_no_own_firewall(tmp_path, line):
    lab = server(tmp_path)
    lab.tool("iptables", f'[ "$*" != "-S INPUT" ] || {{ echo "-P INPUT ACCEPT"; echo "{line}"; }}')
    assert lab.run("firewall_policy", {"ns_ip": NS}).returncode == 0 and in_force(lab)


@pytest.mark.parametrize("table,chain,policy,rule,own", [
    ("ip filter", "input", "drop", "tcp dport { 22, 8080 } accept", True), ("ip filter", "in4", "accept", "drop", True), ("ip6 filter", "input", "drop", "", True),
    ("ip filter", "INPUT", "accept", "tcp dport 25 counter packets 0 bytes 0 accept", False),  # what iptables itself lists
    ("ip filter", "INPUT", "drop", "", True), ("ip6 filter", "INPUT", "accept", "tcp dport { 22, 25 } drop", True),  # ip6tables cannot read this one
    ("inet filter", "input", "accept", "", False), ("inet f2b-table", "f2b-chain", "accept", "tcp dport 22 drop", False),
    ("inet filter", "input", "accept", 'tcp dport 22 accept comment "a b"', False), ("inet filter", "input", "accept", 'tcp dport 25 drop comment "do not accept"', True),
    ("inet netavark", "INPUT", "accept", "ip saddr 10.88.0.0/16 meta l4proto { tcp, udp } th dport 53 accept", False),
])
def test_own_nftables_rules_are_left_alone(tmp_path, table, chain, policy, rule, own):
    lab = server(tmp_path)
    lab.tool("iptables", 'echo "-P INPUT ACCEPT"')
    lab.tool("ip6tables", "exit 1")
    lab.tool("nft", "cat <<'E'\n" + CHAIN % (table, chain, policy, rule) + "E")
    r = lab.run("firewall_policy", {"ns_ip": NS})
    if own:
        assert r.returncode == 10 and f"table {table}, chain {chain}" in r.stdout and in_force(lab) is None and not lab.timer().exists(), r.stdout
    else:
        assert r.returncode == 0 and in_force(lab), r.stdout


@pytest.mark.parametrize("on", [False, True])
@pytest.mark.parametrize("line,kind", [
    ("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT", "all"), ("-A INPUT -i eth0 -p tcp -m multiport --dports 80,20:30 -j ACCEPT", "all"), ("-A INPUT -i eth+ -j ACCEPT", "all"), ("-A INPUT -j ACCEPT", "all"),
    ("-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT", "some"), ("-A INPUT -i wg0 -j ACCEPT", "some"),
    ("-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT", ""), ("-A INPUT -p udp -j ACCEPT", ""), ("-A INPUT -i lo -j ACCEPT", ""), ("-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", ""),
    ("-A INPUT -j ufw-before-input\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT", ""),
])
def test_ssh_that_rules_before_ufw_let_in(tmp_path, line, kind, on):
    """ufw cannot restrict what iptables has accepted before. Where that counts, the run says so instead of naming only its own rules."""
    lab = server(tmp_path)
    if on:
        ufw(lab, "allow OpenSSH", "enable")
    before = in_force(lab)
    lab.tool("ip", 'echo "default via 192.0.2.1 dev eth0"')
    lab.tool("iptables", "cat <<'E'\n-P INPUT ACCEPT\n" + line + "\nE")
    info = {"ns_ip": NS, **(DENIES if on else {})}
    r = lab.run("firewall_policy", info, {"ssh_sources": "10.8.0.0/24"})
    if kind == "all":
        assert r.returncode == 1 and "Nothing was changed" in r.stdout and line in r.stdout and in_force(lab) == before and not lab.timer().exists(), r.stdout
        assert lab.run("firewall_policy", info, token="t2").returncode == 0  # not restricted: nothing is in the way
    else:
        assert r.returncode == 0 and ("come before those of ufw" in r.stdout and line in r.stdout) == (kind == "some"), r.stdout


@pytest.mark.parametrize("rule,ends", [("deny from any port 68", 0), ("deny proto udp from any port 53", 0), ("deny proto tcp from any port 1024:65535 to any port 22", 1),
                                       ("deny in on wg0 to any port 443", 1)])
def test_a_rule_from_before_for_one_source_port_closes_nothing(tmp_path, rule, ends):
    """People come from ports nobody can name in advance."""
    lab = server(tmp_path)
    ufw(lab, rule)
    r = lab.run("firewall_policy", {"ns_ip": NS, "facts": {"listening": listening("443/tcp", "53/udp")}})
    assert r.returncode == ends and bool(in_force(lab)) is not bool(ends) and ("rules from before would close" in r.stdout or "a rule from before would block SSH" in r.stdout) is bool(ends), r.stdout


@pytest.mark.parametrize("enabled,enable,said", [(1, 0, "it is on again"), (1, 1, "NOTE: ufw.service is switched off"), (0, 0, "")])
def test_the_service_that_loads_ufw_at_the_start(tmp_path, enabled, enable, said):
    lab = server(tmp_path)
    (tmp_path / "run/systemd/system").mkdir(parents=True)
    lab.tool("systemctl", f'echo "$*" >> {tmp_path}/systemctl\ncase $1 in is-enabled) exit {enabled} ;; enable) exit {enable} ;; esac')
    r = lab.run("firewall_policy", {"ns_ip": NS})
    assert r.returncode == 0 and in_force(lab), r.stdout
    assert ("enable ufw" in lab.file("systemctl").splitlines()) is bool(said) and said in r.stdout and ("start" in r.stdout or "reboot" in r.stdout) is bool(said)


def test_the_run_names_containers_as_well(tmp_path):
    lab = server(tmp_path)
    lab.tool("docker")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"})
    assert "closed for other machines and for containers on this server by this firewall: 53/udp (named), 445/tcp (smbd)\n" in r.stdout


def test_a_firewall_only_the_scan_knows_is_left_alone(tmp_path):
    lab = server(tmp_path)
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES})
    assert r.returncode == 10 and "nothing was changed" in r.stdout and in_force(lab) is None and not lab.timer().exists(), r.stdout


def test_a_package_that_would_have_to_go_stays(tmp_path):
    lab = Lab(tmp_path)
    lab.tool("apt-get", f'echo "$*" >> {tmp_path}/apt\ncase "$*" in *--no-remove*) echo "E: Packages need to be removed but remove is disabled."; exit 100 ;; install*) echo installed >> {tmp_path}/apt ;; esac')
    r = lab.run("firewall_policy", {"ns_ip": NS})
    assert r.returncode == 10 and "nothing was changed" in r.stdout and "installed" not in lab.file("apt")


def sources(lab, tool) -> set:
    """Where the rules for single networks let SSH in from."""
    if tool == "ufw":
        return {s for _, s in rules(lab)} - {"0.0.0.0/0", "::/0"}
    return {re.search('address="(.*?)"', x)[1] for x in fwd(lab)["rich rules"]}


@pytest.mark.parametrize("tool", ["ufw", "firewalld"])
def test_the_rule_for_an_address_novashield_had_before_goes(tmp_path, tool):
    """Somebody else has that address by now. A rule somebody else made for it stays, and so does one for a network that was entered."""
    lab, own = server(tmp_path, tool=tool), "192.0.2.200"
    if tool == "firewalld":  # the rule 0.6.2 made has nothing that says whose it is: NovaShield remembers the address
        old = 'rule family="ipv4" source address="198.51.100.9" port port="22" protocol="tcp" accept'
        lab.sh(f"PATH={lab.bin}; systemctl enable --now firewalld; for p in '' --permanent; do firewall-cmd $p --add-rich-rule='{old}'; "
               f"firewall-cmd $p --add-rich-rule='rule family=\"ipv4\" source address=\"{own}\" service name=\"ssh\" accept'; done")
    else:
        ufw(lab, "allow 22/tcp", "allow proto tcp from 198.51.100.9 to any port 22 comment 'NovaShield management'", f"allow proto tcp from {own} to any port 22", "enable")
    info = lambda ip, before: {"ns_ip": ip, "ns_before": before, **DENIES}  # noqa: E731
    r = lab.run("firewall_policy", info(NS, "198.51.100.9"), token="t1")
    assert r.returncode == 0 and sources(lab, tool) == {NS, own}, r.stdout
    lab.timer("t1").unlink()
    r = lab.run("firewall_policy", info("2001:db8:5::/64", own), token="t2")  # (it was seen at another address in between)
    assert r.returncode == 0 and sources(lab, tool) == {"2001:db8:5::/64", own}, r.stdout
    lab.timer("t2").unlink()
    r = lab.run("firewall_policy", info(NS, NS6), {"ssh_sources": "2001:db8:5::/64"}, token="t3")
    assert r.returncode == 0 and sources(lab, tool) == {NS, "2001:db8:5::/64"}, r.stdout


def move(lab, client="203.0.113.77"):
    return lab.sh(pbs.follow_address(), {"NS_SSH_CLIENT": f"{client} 50000 22"})


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("version", ["0.35", "0.36"])
def test_the_rule_for_novashield_moves_with_its_address(tmp_path, shell, version):
    lab = server(tmp_path, shell)
    if version == "0.35":
        lab.file("ufw-0.35", "")
    ufw(lab, "allow 443/tcp", "allow proto tcp from 192.0.2.200 to any port 22")
    assert lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"}).returncode == 0
    lab.timer().unlink()  # confirmed
    lab.tool("iptables", f'cat {lab.root}/run/ufw.json | grep -o "allow.*22" >/dev/null && echo "-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT"')
    before = rules(lab, "443")
    r = move(lab)
    assert r.returncode == 0 and "port 22: the rule 'NovaShield management' is for 203.0.113.77 now" in r.stdout, r.stdout
    assert decides(lab, "203.0.113.77") == "allow" and decides(lab, NS) == decides(lab, "192.0.2.9") == "limit"  # like everybody else
    assert ("allow", "192.0.2.200") in rules(lab) and rules(lab, "443") == before
    now = in_force(lab)
    assert move(lab).returncode == 10 and in_force(lab) == now  # nothing left to do
    for client, net in ((NS6, "2001:db8:5::/64"), ("2001:db8:9::1", "2001:db8:9::/64")):  # IPv6 has a rule of its own, for the whole network
        assert move(lab, client).returncode == 0 and rules(lab) == {("limit", "0.0.0.0/0"), ("limit", "::/0"), ("allow", "192.0.2.200"), ("allow", "203.0.113.77"), ("allow", net)}
        assert decides(lab, client) == "allow"
    assert move(lab, "2001:db8:9::2").returncode == move(lab).returncode == 10


def test_the_rule_moves_only_where_everybody_may_use_ssh(tmp_path):
    lab = server(tmp_path)
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"ssh_sources": "203.0.113.0/24"})
    lab.timer().unlink()
    now = in_force(lab)
    assert r.returncode == 0 and move(lab).returncode == 10 and in_force(lab) == now  # it got in by another rule, and may be back at the old address
    lab.file("run/novashield-rollback-t9.sh", "")
    assert move(lab).returncode == 75 and in_force(lab) == now  # a playbook is at work


def test_no_rule_moves_without_ufw_or_the_playbook(tmp_path):
    lab = server(tmp_path)
    assert move(lab).returncode == 10 and in_force(lab) is None
    ufw(lab, "limit 22/tcp", "allow proto tcp from 198.51.100.9 to any port 22", "enable")
    now = in_force(lab)
    assert move(lab).returncode == 10 and in_force(lab) == now


def test_an_empty_chain_is_filled_again(tmp_path):
    """ufw empties its chain before it loads the changed rules. When that fails in between, nobody would get in."""
    lab = server(tmp_path)
    assert lab.run("firewall_policy", {"ns_ip": NS}).returncode == 0
    lab.timer().unlink()
    (lab.bin / "ufw").rename(lab.bin / "ufw.real")
    lab.tool("ufw", f'echo "$*" >> {tmp_path}/calls; exec {lab.bin}/ufw.real "$@"')
    lab.tool("iptables", "exit 0")
    assert move(lab).returncode == 0 and lab.file("calls").splitlines()[-1] == "reload"


# --------------------------------------------------------------------------------------------- firewalld


def test_firewalld_undo_brings_back_everything(tmp_path):
    lab = server(tmp_path, tool="firewalld")
    lab.sh(f"PATH={lab.bin}; systemctl enable --now firewalld; firewall-cmd --add-port=9999/tcp; : > {tmp_path}/systemctl")
    before = fwd(lab), lab.file("etc/firewalld/state.json")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"allow_tcp": "443", "ssh_sources": "10.8.0.0/24"})
    assert r.returncode == 0, r.stdout
    for where in ("run/firewalld.json", "etc/firewalld/state.json"):
        z = fwd(lab, where)
        assert not z["services"] and "443/tcp" in z["ports"] and {re.search('address="(.*?)"', x)[1] for x in z["rich rules"]} == {NS, "10.8.0.0/24"}
    assert "9999/tcp" in fwd(lab)["ports"] and "9999/tcp" not in fwd(lab, "etc/firewalld/state.json")["ports"]
    lab.fire()
    assert (fwd(lab), lab.file("etc/firewalld/state.json")) == before and lab.file("systemctl") == ""


def test_firewalld_that_was_off_goes_off_again(tmp_path):
    lab = server(tmp_path, tool="firewalld")
    lab.tool("iptables", '[ "$*" != "-S FORWARD" ] || echo "-P FORWARD DROP"')
    stored = lab.file("etc/firewalld/state.json")
    r = lab.run("firewall_policy", {"ns_ip": NS}, {"allow_tcp": "443"})
    assert r.returncode == 0 and "443/tcp" in fwd(lab)["ports"] and fwd(lab)["services"] == ["ssh"], r.stdout
    lab.fire()
    assert not lab.file("run/firewalld.json") and lab.file("etc/firewalld/state.json") == stored and lab.file("systemctl").splitlines()[-1] == "disable --now firewalld"


def test_firewalld_an_earlier_open_port_is_closed_when_ssh_is_restricted(tmp_path):
    lab = server(tmp_path, tool="firewalld")
    lab.sh(f"PATH={lab.bin}; firewall-cmd --permanent --add-port=22/tcp; systemctl enable --now firewalld; for p in '' --permanent; do firewall-cmd $p --add-port=22/tcp; done")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24"})
    assert r.returncode == 0 and "22/tcp" not in fwd(lab)["ports"] and not fwd(lab)["services"], r.stdout
    lab.timer().unlink()
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {}, "t2")  # nothing entered: as it is
    assert r.returncode == 0 and "22/tcp" not in fwd(lab)["ports"] and len(fwd(lab)["rich rules"]) == 2, r.stdout


def test_firewalld_refuses_what_it_cannot_keep(tmp_path):
    lab = server(tmp_path, tool="firewalld")
    lab.file("proc/sys/net/ipv4/ip_forward", "1\n")
    r = lab.run("firewall_policy", {"ns_ip": NS})
    assert r.returncode == 10 and "passes traffic on" in r.stdout and not lab.file("run/firewalld.json")
    lab.file("etc/firewalld/state.json", json.dumps({"default": "public", "zones": {"public": {"services": ["remote"]}}}))
    lab.sh(f"PATH={lab.bin}; systemctl enable --now firewalld")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24"})
    assert r.returncode == 1 and "22,5900/tcp from anywhere (remote)" in r.stdout and fwd(lab)["services"] == ["remote"]


@pytest.mark.parametrize("rule,refused", [
    ('rule service name="ssh" reject', True), ('rule family="ipv4" port port="22" protocol="tcp" drop', True), ('rule port port="1-1024" protocol="tcp" reject', True),
    ('rule priority="100" service name="ssh" reject', False), ('rule family="ipv6" service name="ssh" reject', False), ('rule port port="25" protocol="tcp" reject', False),
    ('rule family="ipv4" source address="192.0.2.66" drop', False),
])
def test_firewalld_rules_that_block_everybody_come_first(tmp_path, rule, refused):
    lab = server(tmp_path, tool="firewalld")
    lab.sh(f"PATH={lab.bin}; firewall-cmd --permanent --add-rich-rule='{rule}'; systemctl enable --now firewalld; for p in '' --permanent; do firewall-cmd $p --add-rich-rule='{rule}'; done")
    before = fwd(lab)
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "10.8.0.0/24"})
    if refused:
        assert r.returncode == 1 and "Nothing was changed" in r.stdout and "/tcp from anywhere" in r.stdout and fwd(lab) == before and not lab.timer().exists(), r.stdout
        r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {})
        assert r.returncode == 0 and "SSH stays restricted as it was" in r.stdout and not fwd(lab).get("ports"), r.stdout
    else:
        assert r.returncode == 0 and rule in fwd(lab)["rich rules"] and not fwd(lab)["services"], r.stdout


def firewalld(tmp_path, shell="sh", **zones):
    """firewalld that runs, with these zones besides the one to the outside."""
    lab = server(tmp_path, shell, "firewalld")
    lab.file("etc/firewalld/state.json", json.dumps({"default": "public", "zones": {"public": {"services": ["ssh"], "interfaces": ["eth0"]}, **zones}}))
    lab.sh(f"PATH={lab.bin}; systemctl enable --now firewalld")
    return lab


def who(lab, zone):
    """Networks that may use SSH in this zone."""
    z = fwd(lab, zone=zone)
    return {re.search('address="(.*?)"', x)[1] for x in z.get("rich rules", []) if x.endswith("accept")} | ({"all"} if "ssh" in z.get("services", []) or "22/tcp" in z.get("ports", []) else set())


@pytest.mark.parametrize("shell", SHELLS)
def test_firewalld_networks_for_ssh_count_in_every_zone(tmp_path, shell):
    lab = firewalld(tmp_path, shell, internal={"services": ["dns", "ssh"], "interfaces": ["eth1", "eth2"]}, work={"services": ["ssh"], "sources": ["10.8.0.0/24"]},
                    dmz={"services": ["dns"], "interfaces": ["eth3"]}, home={"services": ["ssh"]}, docker={"target": "ACCEPT", "interfaces": ["docker0"]},
                    trusted={"target": "ACCEPT", "sources": ["10.9.0.0/24"]})
    before = fwd(lab), fwd(lab, zone="internal"), fwd(lab, zone="work")
    for token in ("t1", "t2"):
        r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "192.0.2.0/24"}, token)
        assert r.returncode == 0, r.stdout
        assert [who(lab, z) for z in ("public", "internal", "work")] == [{NS, "192.0.2.0/24"}] * 3
        assert who(lab, "dmz") == set() and who(lab, "home") == {"all"} and "dns" in fwd(lab, zone="internal")["services"]  # closed there today, not in use
        assert "allow 22/tcp from 192.0.2.0/24 in zone internal (eth1,eth2)\n" in r.stdout and "in zone work (10.8.0.0/24)\n" in r.stdout
        assert "zone docker (docker0) is left as it is: what comes in" in r.stdout and "zone trusted (10.9.0.0/24) is left as it is: what comes in" in r.stdout
        assert "zone dmz (eth3) is left as it is: SSH stays closed there" in r.stdout and r.stdout.count("left as it is") == 3
        if token == "t1":
            lab.fire()
            assert (fwd(lab), fwd(lab, zone="internal"), fwd(lab, zone="work")) == before
    lab.timer("t2").unlink()
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "anywhere"}, "t3")
    assert r.returncode == 0 and all("all" in who(lab, z) for z in ("public", "internal", "work")) and who(lab, "dmz") == set(), r.stdout


def test_firewalld_other_zones_stay_when_nothing_is_entered(tmp_path):
    lab = firewalld(tmp_path, internal={"services": ["ssh"], "interfaces": ["eth1"]})
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"allow_tcp": "443"})
    assert r.returncode == 0 and fwd(lab, zone="internal") == {"services": ["ssh"], "interfaces": ["eth1"]} and who(lab, "public") == {NS, "all"}, r.stdout


def test_firewalld_a_zone_that_takes_no_rule_ends_with_the_earlier_state(tmp_path):
    lab = firewalld(tmp_path, internal={"services": ["ssh"], "interfaces": ["eth1"]})
    before = lab.file("run/firewalld.json")
    lab.tool("firewall-cmd", FIREWALL_CMD.replace("import json, os, sys\n", "import json, os, sys\nif '--zone=internal' in sys.argv and '192.0.2.0/24' in sys.argv[-1] and 'add' in sys.argv[-1]: print('success'); sys.exit()\n", 1))
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "192.0.2.0/24"})
    assert r.returncode == 1 and "zone internal would not let 192.0.2.0/24 use SSH" in r.stdout and json.loads(lab.file("run/firewalld.json")) == json.loads(before), r.stdout


def test_firewalld_a_rule_for_one_address_is_none_for_everybody(tmp_path):
    lab = firewalld(tmp_path)
    rule = 'rule family="ipv4" destination address="10.9.0.1" port port="22" protocol="tcp" accept'
    lab.sh(f"PATH={lab.bin}; for p in '' --permanent; do firewall-cmd $p --remove-service=ssh; firewall-cmd $p --add-rich-rule='{rule}'; done")
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES})
    assert r.returncode == 0 and "SSH stays restricted as it was" in r.stdout and "allow 22/tcp to 10.9.0.1 from anywhere\n" in r.stdout and not fwd(lab).get("ports"), r.stdout
    lab.timer().unlink()
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "192.0.2.0/24"}, "t2")
    assert r.returncode == 0 and rule not in fwd(lab)["rich rules"], r.stdout
    lab.timer("t2").unlink()
    r = lab.run("firewall_policy", {"ns_ip": NS, **DENIES}, {"ssh_sources": "anywhere"}, "t3")
    assert r.returncode == 0 and "22/tcp" in fwd(lab)["ports"], r.stdout


@pytest.mark.parametrize("address", ["2001:db8:5::9", "2001:db8:5:0:1:2:3:4", "2001:db8::5:6:7:8:9", "2001:DB8:0:7::1", "2001:db8::1", "::1", "2001:0:0:7::", "2001:db8:1:2:3:4:5:6"])
def test_the_network_of_an_ipv6_client_is_written_like_everywhere_else(tmp_path, address):
    net = str(ipaddress.ip_network(address + "/64", strict=False))
    for ns_ip in ("", address, NS):
        out = Lab(tmp_path / (ns_ip.replace(":", "_") or "none")).sh(pbs._ns_nets({"ns_ip": ns_ip}) + "echo $NS_NETS", {"NS_SSH_CLIENT": f"{address} 50000 22"}).stdout
        assert out.split() == ([NS] if ns_ip == NS else []) + [net]


def test_the_network_of_an_ipv6_address_is_allowed():
    script = pbs.render(pbs.get("firewall_policy"), {"ssh_ports": [22], "ns_ip": "2001:db8:1:2::3", "facts": {}}, {"ssh_sources": "10.8.0.0/24"}, "t1")
    assert "NS_NETS=2001:db8:1:2::/64;" in script  # the address changes within it
