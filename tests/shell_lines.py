# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Command lines for the fake shell, made up at random (used by test_honeypot_shell_budget.py)."""
import random

WORDS = ("a", "x1", "/etc/passwd", "/proc/cpuinfo", "/tmp/f", "/tmp", "/", "-", "-n", "-c", "-e", "-r", "-o", "-v", "-i", "-d", "-l", "-la", "$x", "$HOME", "*", "/etc/*",
         "/usr/bin/*", "'q r'", '"$x"', '"a b"', "1", "0", "20", "99999999999999999999", "-1", "²", "٣", "ü", "😀", "~", "..", "\\", "=", "x=1", "x=$x$x", "%s", "%5d\\n", "%999s",
         "{}", "[", "]", "!", "-name", "-type", "f", "root", ".", "/srv", "/home", "--part", "-O", "http://192.0.2.9/m", "10.0.0.1", "vol-001")
COMMANDS = ("cat", "echo", "echo -e", "printf", "grep", "grep -E", "grep -oP", "egrep", "fgrep", "sed", "sed -E", "sed -n", "awk", "awk -F:", "tr", "cut -d: -f", "cut -c", "sort", "sort -n",
            "uniq -c", "wc", "head -n", "head -c", "tail", "xargs", "xargs echo", "tee", "nl", "rev", "yes", "seq", "base64", "base64 -d", "md5sum", "find", "ls", "ls -l", "ls -lt",
            "cp -r", "mv", "rm -rf", "mkdir -p", "touch", "chmod +x", "stat", "file", "du", "df", "ps", "ps aux", "top", "pgrep -f", "pkill", "kill", "pidof", "test", "expr", "let",
            "export", "unset", "set", "env", "history", "bash -c", "sh", "bash", "watch", "sudo", "timeout 5", "nohup", "command", "read", "cd", "pwd", "id", "date", "ping -c", "wget", "curl",
            "ip a", "ss -tlnp", "systemctl status", "dpkg -l", "crontab -l", "uname -a", "which", "type", "true", "false", "exit", "free", "nmap", "ssh", "nc", "tar xzf", "gunzip", "nope",
            "vault-unlock", "decrypt", "session-verify", "session-register --agent", "x=1", "x=$(", "source", "./f", "/tmp/f", "dirname", "realpath", "mysql -h", "arp", "sudo -l", "lsblk")
PATTERNS = ("(a+)+$", "(a|a)*b", ".*.*.*.*.*x", "[0-9]+", "^root", "\\(a*\\)*$", "a{1,900}{1,900}", "((a{9}){9}){9}", "[", "(", "*", "+", "\\", "$", "^", "", "(?<=a)b", "\\K", "\\1", "[[:digit:]]", "a\\{2\\}",
            "(((((a?)*)*)*)*)*", "(x+x+)+y", "[^a]*[^b]*[^c]*$", "s/(a*)*b/x/g", "s/a/&&&&&&&&/g", "s/./\\1\\2&/g", "s///", "s/a", "s|a|b|p", "1,3p", "$d", "/a/d", "/(a+)+$/p", "2q", "z",
            "{print $1}", "{print", "/(a+)+$/{print $1,$2}", "NR==2{print $NF}", "{print $0,$0,$0,$0}", "/[/{print}", "a-z", "[:lower:]", "1,3,5-", "-", "-5", "3-1")
TEXT = " \t'\"`$(){}[]<>|&;#\\*?!~=/.-+%,:\nab10xX²é😀"


def pattern(r: random.Random) -> str:
    p = r.choice(PATTERNS) if r.random() < 0.8 else "".join(r.choice("ab.*+?()[]{}|^$\\1,2-xyz") for _ in range(r.randint(1, 60)))
    p *= r.choice((1, 1, 1, 1, 7, 60))
    return "'" + p.replace("'", "") + "'"


def simple(r: random.Random, depth: int) -> str:
    out = [r.choice(COMMANDS)]
    if any(out[0].startswith(x) for x in ("grep", "egrep", "sed", "awk", "pgrep", "tr", "find")) and r.random() < 0.9:
        out.append(pattern(r))
    for _ in range(r.choice((0, 1, 1, 2, 3, 6, 25))):
        k = r.random()
        if k < 0.1 and depth < 4:
            out.append(r.choice(("$(%s)", "`%s`", '"$(%s)"', "$((%s))", "${%s}", "'%s'")) % line(r, depth + 2))
        elif k < 0.15:
            out.append(r.choice(("> /tmp/f", ">> /tmp/f", "2>&1", "> /dev/null", "2>/dev/null", "< /etc/passwd", "<<< $x", "&> /tmp/g", "<<E", "< /nope", "> /tmp/$x", ">&2", ">& /dev/tcp/192.0.2.9/80 0>&1", "< /dev/tcp/$x/$(id -u)",
                                 "196<>/dev/tcp/127.0.0.1/22", "3>&1 1>&2 2>&3", ">&196", "<&196")))
        elif k < 0.2:
            out.append(pattern(r))
        else:
            out.append(r.choice(WORDS) * r.choice((1, 1, 1, 1, 1, 40)))
    return " ".join(out)


def line(r: random.Random, depth: int = 0) -> str:
    """One command line: pipes, lists, loops and branches in each other, words from the lists above."""
    k = r.random()
    if depth < 4 and k < 0.2:
        body, head = line(r, depth + 1), line(r, depth + 2)
        out = r.choice((f"for x in {' '.join(r.choice(WORDS) for _ in range(r.choice((1, 3, 100))))}; do {body}; done", f"while {head}; do {body}; done",
                        f"until {head}; do {body}; done", f"while true; do {body}; done", f"if {head}; then {body}; else {head}; fi", f"{{ {body}; }}",
                        f"{head} | while read x; do {body}; done", f"({body})", f"( {body} ) > /tmp/f", f"! {body}", f"time ( {body} )",
                        f"f() {{ {body}; }}; f a $x", f"function g {{ {body}; }}; g | {head}", f"f() {{ {body}; f $1; }}; f 1 2", f"f(){{ f|f& }};f", f"f() ( {body} ); f; return 2",
                        f"case $x in a|1) {body};; *) {head};; esac", f"case {r.choice(WORDS)} in ({r.choice(WORDS)}) {body} ;; esac", f"for ((i=0; i<{r.choice(('3', '$x', '99999'))}; i++)); do {body}; done",
                        f"for x in 1 2 3; do {body}; {r.choice(('break', 'continue', 'return 1', 'exit'))}; done", f"cat <({body})", f"while read x; do {head}; done < <({body})", f"((x++, x<9)) && {body}"))
    elif k < 0.6:
        out = " | ".join(simple(r, depth) for _ in range(r.choice((1, 1, 2, 3, 8))))
    else:
        out = simple(r, depth)
    if r.random() < 0.25 and depth < 3:
        out += r.choice((" ; ", " && ", " || ", " & ", "\n", " | ")) + line(r, depth + 1)
    if depth == 0:
        if r.random() < 0.3:  # something missing, doubled or in the wrong place
            chars = list(out[:4096])
            for _ in range(r.randint(1, 5)):
                at = r.randrange(len(chars))
                chars[at:at + r.randint(0, 2)] = [r.choice(TEXT)] * r.choice((1, 1, 2, 300))
            out = "".join(chars)
        elif r.random() < 0.1:
            out = "".join(r.choice(TEXT) for _ in range(r.choice((5, 40, 400, 4096))))
    return out
