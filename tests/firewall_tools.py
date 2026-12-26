# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Small stand-ins for ufw and firewall-cmd: the same files, options and lists as far as the firewall playbook uses them."""

# /etc/ufw/user.rules, user6.rules and /etc/default/ufw like the real one; what is in force stands in /run/ufw.json
UFW = r'''import json, os, re, sys
E, D, LIVE = ROOT + "/etc/ufw/", ROOT + "/etc/default/ufw", ROOT + "/run/ufw.json"
a = [x for x in sys.argv[1:] if x != "--force"]
read = lambda f: open(f).read() if os.path.exists(f) else ""
rules = {f: [l[14:].split() for l in read(E + f).splitlines() if l.startswith("### tuple ### ")] for f in ("user.rules", "user6.rules")}
pol = dict(re.findall(r'^DEFAULT_(\w+)_POLICY="(\w+)"', read(D), re.M))
def store():
    for f, l in rules.items():
        open(E + f, "w").write("".join("### tuple ### " + " ".join(r) + "\n-A something\n\n" for r in l))
    t = read(D)
    for k, v in pol.items():
        t = re.sub(rf'DEFAULT_{k}_POLICY="\w+"', f'DEFAULT_{k}_POLICY="{v}"', t)
    open(D, "w").write(t)
def live():
    json.dump({"policy": pol, "rules": rules["user.rules"] + rules["user6.rules"]}, open(LIVE, "w"))
on = os.path.exists(LIVE)
if a[0] == "status":
    print("Status: " + ("active" if on else "inactive"))
elif a[0] == "enable" or (a[0] == "reload" and on):
    live(); print("Firewall is active")
elif a[0] == "disable":
    if on: os.remove(LIVE)
elif a[0] == "default":
    pol[{"incoming": "INPUT", "outgoing": "OUTPUT", "routed": "FORWARD"}[a[2]]] = {"deny": "DROP", "allow": "ACCEPT", "reject": "REJECT"}[a[1]]
    store(); on and live()
elif a[0] != "reload":
    comment = "-"
    if "comment" in a:
        i = a.index("comment"); comment = "comment=" + a[i + 1].encode().hex(); a = a[:i]
    delete = a[0] == "delete"; a = a[delete:]
    place = 0  # "prepend": -1; "insert N" counts through the IPv4 rules and then the IPv6 rules
    if a[0] == "prepend" and not os.path.exists(ROOT + "/ufw-0.35"): place = -1; a = a[1:]
    elif a[0] == "insert": place = int(a[1]); a = a[2:]
    elif a[0] not in ("allow", "limit", "deny", "reject"): sys.exit("ERROR: Invalid syntax")
    r = {"action": a[0], "proto": "any", "port": "any", "dst": "", "sport": "any", "src": "", "dir": "in", "dapp": "-", "sapp": "-"}; a = a[1:]
    if a[0] in ("in", "out"): r["dir"] = a[0]; a = a[1:]
    if a[0] == "on": r["dir"] += "_" + a[1]; a = a[2:]
    side = "dst"
    if len(a) == 1:
        if a[0][0].isdigit(): r["port"], _, p = a[0].partition("/"); r["proto"] = p or "any"
        else: r["dapp"] = a[0].replace(" ", "%20")
    else:
        for k, v in zip(a[::2], a[1::2]):
            if k in ("from", "to"): side = {"from": "src", "to": "dst"}[k]; r[side] = "" if v == "any" else v.removesuffix("/128" if ":" in v else "/32")
            elif k == "proto": r["proto"] = v
            elif k == "port": r["port" if side == "dst" else "sport"] = v
            elif k == "app": r["dapp" if side == "dst" else "sapp"] = v.replace(" ", "%20")
    if r["dapp"] != "-":
        r["port"], r["proto"] = {"OpenSSH": ("22", "tcp"), "Web%20Full": ("80,443", "tcp")}[r["dapp"]]
    six = [":" in r["src"] + r["dst"]] if r["src"] + r["dst"] else [False, True]
    if "IPV6=yes" not in read(D):
        if six == [True]: sys.exit("ERROR: IPv6 support not enabled")
        six = [False]
    done, four = False, len(rules["user.rules"])
    if place > 0 and not (place <= four if six == [False] else four < place <= four + len(rules["user6.rules"])): sys.exit(f"ERROR: Invalid position '{place}'")
    for v6 in six:
        l, z = rules["user6.rules" if v6 else "user.rules"], "::/0" if v6 else "0.0.0.0/0"
        t = [r["action"], r["proto"], r["port"], r["dst"] or z, r["sport"], r["src"] or z, *([r["dapp"], r["sapp"]] if r["dapp"] + r["sapp"] != "--" else []), r["dir"]]
        n = len(t); same = [x for x in l if x[1:n] == t[1:]]
        if delete:
            hit = [x for x in same if x[0] == t[0]]; done |= bool(hit)
            for x in hit: l.remove(x)
        else:
            done = True; t += [comment] if comment != "-" else []
            at = 0 if place < 0 else (place - 1 - four * v6 if place else len(l))
            if place and l and same: continue  # "Skipping inserting existing rule", whatever its action
            if same: l[l.index(same[0])] = t
            else: l.insert(at, t)
    if not done: sys.exit("ERROR: Could not delete non-existent rule")
    store(); on and live()
'''

# the stored state in /etc/firewalld/state.json, what is in force in /run/firewalld.json
FIREWALL_CMD = r'''import json, os, sys
STORED, LIVE = ROOT + "/etc/firewalld/state.json", ROOT + "/run/firewalld.json"
a = [x for x in sys.argv[1:] if x != "--permanent"]; f = STORED if "--permanent" in sys.argv else LIVE
if not os.path.exists(LIVE): print("not running"); sys.exit(252)
s = json.load(open(f)); o = dict(x[2:].partition("=")[::2] for x in a); zone = o.pop("zone", "") or s["default"]; service = o.pop("service", "")
k = next(iter(o)); v = o[k]; z = s["zones"].setdefault(zone, {}); KEYS = {"port": "ports", "service": "services", "rich-rule": "rich rules", "interface": "interfaces"}
def listing(name, z):
    return [name, "  target: " + z.get("target", "default")] + [f"  {t}: " + " ".join(z.get(t, [])) for t in ("interfaces", "sources", "services", "ports")] + ["  rich rules: "] + ["\t" + r for r in z.get("rich rules", [])]
if k == "state": print("running")
elif k == "reload": json.dump(json.load(open(STORED)), open(LIVE, "w")); print("success")
elif k == "get-default-zone": print(s["default"])
elif k == "get-target": print(z.get("target", "default"))
elif k == "get-zone-of-interface": n = [x for x, y in s["zones"].items() if v in y.get("interfaces", [])]; print(n[0] if n else "no zone"); sys.exit(0 if n else 2)
elif k == "get-ports": print({"ssh": "22/tcp", "mail": "25/tcp 587/tcp", "dns": "53/tcp 53/udp", "remote": "22/tcp 5900/tcp"}[service])
elif k == "list-all-zones": [print("\n".join(listing(n, y)) + "\n") for n, y in s["zones"].items()]
elif k == "list-all": print("\n".join(listing(zone, z)))
elif k.startswith("list-"): print({"list-ports": " ", "list-services": " ", "list-rich-rules": "\n"}[k].join(z.get(k[5:].replace("-", " "), [])))
else:
    what, _, t = k.partition("-"); l = z.setdefault(KEYS[t], [])
    if t == "rich-rule" and 'address="' not in v and "address=" in v:  # the way firewalld writes a rule down
        w = v.split(); v = " ".join(x.partition("=")[0] + '="' + x.partition("=")[2] + '"' if "=" in x else x for x in w)
    if what == "add" and v not in l: l.append(v)
    if what == "remove" and v in l: l.remove(v)
    json.dump(s, open(f, "w"))
'''
