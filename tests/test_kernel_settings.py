# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The sysctl playbook changes only what is weaker than the profile, keeps the earlier values and brings them back."""
import shutil

import pytest

from gate_lab import SHELLS
from novashield.remediation import playbooks as pbs
from novashield.scanner import checks
from playbook_lab import Lab

F = "etc/sysctl.d/90-novashield.conf"
FINE = {k: {"rp_filter": "2"}.get(k.rpartition(".")[2], line.split()[2]) for line in pbs.SYSCTL_PROFILE for k in [line.split()[0]] if "conntrack" not in k}  # nothing to do
OLD = "# Managed by NovaShield: network (SYN flood, spoofing, redirects) and kernel hardening\n" + "".join(  # the file of version 0.6.2
    f"{k} = {'1' if k.endswith(('rp_filter', 'kptr_restrict', 'ptrace_scope')) else v}\n" for k, v in FINE.items())


def server(tmp_path, shell="sh", interfaces=("eth0",), each="0", **values):
    """each: rp_filter of the interfaces, one digit for all or one for each; values: settings that differ from the profile, "." written as "__"."""
    lab = Lab(tmp_path, shell)
    lab.tool("ip", "\n".join(f'echo "{n}: {i}    inet 192.0.2.{n}/24 scope global {i}"' for n, i in enumerate(interfaces, 1)))
    for k, v in {**FINE, "net.ipv4.ip_forward": "0", **{k.replace("__", "."): v for k, v in values.items()}}.items():
        lab.file("proc/sys/" + k.replace(".", "/"), v + "\n")
    for i, v in (*zip(interfaces, each * len(interfaces)), ("lo", "0")):
        lab.file(f"proc/sys/net/ipv4/conf/{i}/rp_filter", v + "\n")
    return lab


def now(lab, *keys):
    return tuple(lab.file("proc/sys/" + k.replace(".", "/")).strip() for k in keys)


ALL, DEFAULT, KPTR, PTRACE, DMESG, BACKLOG = ("net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter", "kernel.kptr_restrict", "kernel.yama.ptrace_scope",
                                              "kernel.dmesg_restrict", "net.ipv4.tcp_max_syn_backlog")


def test_the_profile_and_the_checks_agree():
    wanted = {**checks.NET_SYSCTL, **checks.KERNEL_SYSCTL}
    profile = {k: (ok, v) for k, ok, v in (line.split() for line in pbs.SYSCTL_PROFILE)}
    assert wanted.keys() <= profile.keys() and all(wanted[k][0] == profile[k][0] and profile[k][1] in profile[k][0].split("|") for k in wanted)


@pytest.mark.parametrize("shell", SHELLS)
def test_stricter_values_stay_and_undo_brings_back_the_rest(tmp_path, shell):
    lab = server(tmp_path, shell, net__ipv4__tcp_max_syn_backlog="65535", kernel__kptr_restrict="2", kernel__yama__ptrace_scope="3", kernel__dmesg_restrict="0",
                 net__ipv4__conf__all__rp_filter="0", net__ipv4__ip_forward="1")
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and now(lab, BACKLOG, KPTR, PTRACE, DMESG, ALL) == ("65535", "2", "3", "1", "2"), r.stdout
    assert [l for l in lab.file(F).splitlines() if not l.startswith("#")] == ["net.ipv4.conf.all.rp_filter = 2", "kernel.dmesg_restrict = 1"]
    lab.fire()
    assert now(lab, DMESG, ALL) == ("0", "0") and not lab.file(F)


@pytest.mark.parametrize("each,forward", [("1", "0"), ("0", "0"), ("11", "0"), ("00", "1"), ("12", "0"), ("22", "0"), ("111", "1"), ("10", "0"), ("012", "1")])
def test_source_filtering_no_interface_gets_looser_or_loses_its_path(tmp_path, each, forward):
    names = tuple(f"eth{i}" for i in range(len(each)))
    lab = server(tmp_path, interfaces=names, each=each, net__ipv4__conf__all__rp_filter="0", net__ipv4__ip_forward=forward)
    r = lab.run("sysctl_hardening", {})
    after = [max(now(lab, ALL)[0], v) for v in each]  # the higher one of both counts
    if {"0", "1"} <= {*each}:  # one value for all cannot suit both
        assert r.returncode == 10 and now(lab, ALL) == ("0",) and "eth0" in r.stdout and not lab.file(F) and not lab.timer().exists(), r.stdout
    else:
        assert r.returncode == 0 and after == [{"0": "2"}.get(v, v) for v in each] and now(lab, ALL) != ("0",), r.stdout


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("ignored", [False, True])  # writing fails, or it changes nothing without an error
def test_a_setting_that_cannot_be_changed_is_named(tmp_path, shell, ignored):
    lab = server(tmp_path, shell, kernel__dmesg_restrict="0")
    kptr = tmp_path / "proc/sys/kernel/kptr_restrict"
    if not ignored:
        kptr.unlink()
        kptr.mkdir()
    (lab.bin / "cat").unlink()
    lab.tool("cat", f'case "$1" in */kptr_restrict) echo 0 ;; *) exec {shutil.which("cat")} "$@" ;; esac')
    lab.file(F, OLD)
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and f"{DMESG}: 0 -> 1" in r.stdout and f"{KPTR}: 0 ->" not in r.stdout and KPTR in r.stdout, r.stdout
    lab.timer().unlink()
    stored = lab.file(F)
    for token in ("t2", "t3"):  # the next nights
        r = lab.run("sysctl_hardening", {}, token=token)
        assert r.returncode == (0 if ignored else 10) and KPTR in r.stdout and lab.file(F) == stored, r.stdout
        assert ignored or not lab.timer(token).exists()
        lab.timer(token).unlink(missing_ok=True)


def test_a_second_run_changes_nothing_and_remove_restores(tmp_path):
    lab = server(tmp_path, kernel__dmesg_restrict="0", net__ipv4__tcp_max_syn_backlog="512")
    assert lab.run("sysctl_hardening", {}).returncode == 0
    lab.timer().unlink()
    stored = lab.file(F)
    r = lab.run("sysctl_hardening", {}, token="t2")
    assert r.returncode == 0 and "nothing to do" in r.stdout and lab.file(F) == stored and not lab.timer("t2").exists()
    lab.file("proc/sys/kernel/randomize_va_space", "0\n")  # another setting later on: the earlier ones stay in the file
    assert lab.run("sysctl_hardening", {}, token="t3").returncode == 0 and {*stored.splitlines()} < {*lab.file(F).splitlines()}
    lab.timer("t3").unlink()
    r = lab.run("sysctl_hardening", {}, {"action": "remove"}, token="t4")
    assert r.returncode == 0 and now(lab, DMESG, BACKLOG, "kernel.randomize_va_space") == ("0", "512", "0") and not lab.file(F), r.stdout
    assert "NovaShield has set nothing here" in lab.run("sysctl_hardening", {}, {"action": "remove"}, token="t5").stdout


def test_the_file_of_an_earlier_version(tmp_path):
    lab = server(tmp_path, interfaces=("eth0", "eth1"), each="0", net__ipv4__conf__all__rp_filter="1", net__ipv4__conf__default__rp_filter="1", kernel__kptr_restrict="1")
    lab.file(F, OLD)
    lab.file("etc/sysctl.d/10-network.conf", "net.ipv4.conf.default.rp_filter=2\n")
    lab.file("etc/sysctl.d/50-admin.conf", "kernel/kptr_restrict = 2\nnet.ipv4.tcp_max_syn_backlog = 8192\n")
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and now(lab, ALL, DEFAULT, KPTR, BACKLOG) == ("2", "2", "2", "8192"), r.stdout
    left = lab.file(F)
    assert "conf.all.rp_filter = 2" in left and "kernel.dmesg_restrict = 1" in left and not any(k in left for k in (DEFAULT, KPTR, BACKLOG))
    lab.fire()
    assert now(lab, ALL, DEFAULT, KPTR, BACKLOG) == ("1", "1", "1", "4096") and lab.file(F) == OLD


def test_a_strict_source_filter_of_the_admin_stays_strict(tmp_path):
    lab = server(tmp_path, interfaces=("eth0", "docker0"), each="1", net__ipv4__ip_forward="1", net__ipv4__conf__all__rp_filter="1", net__ipv4__conf__default__rp_filter="1")
    lab.file(F, OLD)
    lab.file("etc/sysctl.conf", f"{ALL} = 1\n")
    for token in ("t1", "t2"):
        r = lab.run("sysctl_hardening", {}, token=token)
        assert r.returncode == 0 and now(lab, ALL, DEFAULT) == ("1", "2") and ALL not in lab.file(F), r.stdout
        lab.timer(token).unlink(missing_ok=True)
    assert "nothing to do" in r.stdout


def test_the_playbook_can_run_unattended():
    pb = pbs.get("sysctl_hardening")
    assert pb.auto_safe and pb.confirm_reconnect and pb.merged({}, {}) == {"action": "install"}


CT = "net.netfilter.nf_conntrack_"
MAX, BUCKETS, OPEN, CLOSED, HALF = (CT + k for k in ("max", "buckets", "tcp_timeout_established", "tcp_timeout_time_wait", "tcp_timeout_syn_recv"))
MODULES = "etc/modules-load.d/90-novashield.conf"
LINUX = {MAX: "65536", BUCKETS: "16384", OPEN: "432000", CLOSED: "120", HALF: "60"}  # what the kernel starts with


def tracking(tmp_path, shell="sh", mem_mb=1945, **values):
    """A server that tracks connections, with the values Linux starts with."""
    lab = server(tmp_path, shell, **{k.replace(".", "__"): v for k, v in {**LINUX, **{CT + k: v for k, v in values.items()}}.items()})
    lab.file("proc/meminfo", f"MemTotal:       {mem_mb * 1024} kB\nMemFree:        1 kB\n")
    return lab


@pytest.mark.parametrize("shell", SHELLS)
def test_the_connection_table_grows_with_the_memory_and_lasts(tmp_path, shell):
    lab = tracking(tmp_path, shell)
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and now(lab, MAX, BUCKETS, OPEN, CLOSED, HALF) == ("262144", "65536", "7440", "60", "30"), r.stdout
    assert f"{MAX}: 65536 -> 262144" in r.stdout and f"{MAX} = 262144" in lab.file(F) and lab.file(MODULES) == "nf_conntrack\n"  # else the start of the server would skip them
    lab.timer().unlink()
    assert "nothing to do" in lab.run("sysctl_hardening", {}, token="t2").stdout
    r = lab.run("sysctl_hardening", {}, {"action": "remove"}, token="t3")
    assert r.returncode == 0 and now(lab, *LINUX) == tuple(LINUX.values()) and not lab.file(F) and not lab.file(MODULES), r.stdout


def test_without_a_confirmation_the_table_is_as_before(tmp_path):
    lab = tracking(tmp_path)
    assert lab.run("sysctl_hardening", {}).returncode == 0
    lab.fire()
    assert now(lab, *LINUX) == tuple(LINUX.values()) and not lab.file(F) and not (tmp_path / MODULES).exists()


@pytest.mark.parametrize("mem,size", [(0, 16384), (240, 32768), (480, 65536), (980, 131072), (1945, 262144), (64000, 262144)])
def test_the_playbook_and_the_check_want_the_same_size(tmp_path, mem, size):
    lab = tracking(tmp_path, mem_mb=mem, max="4096", buckets="1024")
    r = lab.run("sysctl_hardening", {})
    assert now(lab, MAX, BUCKETS) == (str(size), str(size // 4)) and checks.conntrack_size(mem) == size, r.stdout


def test_a_larger_table_and_shorter_times_stay(tmp_path):
    lab = tracking(tmp_path, max="1048576", buckets="262144", tcp_timeout_established="3600", tcp_timeout_time_wait="30", tcp_timeout_syn_recv="10")
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and "nothing to do" in r.stdout and now(lab, *LINUX) == ("1048576", "262144", "3600", "30", "10") and not lab.file(F) and not lab.file(MODULES)


@pytest.mark.parametrize("name", [MAX, "net.nf_conntrack_max", "net/netfilter/nf_conntrack_max"])
def test_what_the_admin_has_written_down_counts(tmp_path, name):
    """Read at the start before the module was there, it never took effect. A smaller line of NovaShield would even come after it."""
    lab = tracking(tmp_path)
    lab.file("etc/sysctl.d/50-admin.conf", f"{name} = 500000\n{OPEN} = 86400\n")
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and now(lab, MAX, OPEN, CLOSED) == ("500000", "86400", "60"), r.stdout
    assert MAX not in lab.file(F) and OPEN not in lab.file(F) and CLOSED in lab.file(F) and lab.file(MODULES) == "nf_conntrack\n"
    lab.timer().unlink()
    assert "nothing to do" in lab.run("sysctl_hardening", {}, token="t2").stdout


def test_a_server_without_connection_tracking_gets_no_module(tmp_path):
    lab = server(tmp_path, kernel__dmesg_restrict="0")
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and "conntrack" not in r.stdout + lab.file(F) and not (tmp_path / "etc/modules-load.d").exists(), r.stdout


def test_a_container_keeps_the_table_of_its_host(tmp_path):
    lab = tracking(tmp_path)
    (tmp_path / "proc/sys/net/netfilter/nf_conntrack_max").chmod(0o444)
    (tmp_path / "proc/sys/net/netfilter/nf_conntrack_buckets").chmod(0o444)
    r = lab.run("sysctl_hardening", {})
    assert r.returncode == 0 and now(lab, MAX, BUCKETS, OPEN) == ("65536", "16384", "7440") and f"{MAX} stays 65536" in r.stdout and BUCKETS not in r.stdout, r.stdout
