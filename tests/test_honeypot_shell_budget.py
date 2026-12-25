# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every command line in the fake shell ends soon and stays small, whatever it is made of (honeysys.py, honeymatch.py, honeybox.py)."""
import asyncio
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from novashield import honeybox, honeymatch, honeyshell, honeysys, honeyworld, traps

HERE = Path(__file__).resolve().parent
B = "\\"
LINES = {
    "groups in groups": "echo " + "a" * 60 + "! | grep -E '(a+)+$'", "the same in sed": "echo " + "a" * 60 + "! | sed -E 's/(a+)+$/x/'",
    "the same in awk": "echo " + "a" * 60 + "! | awk '/(a+)+$/{print}'", "basic pattern": "echo " + "a" * 60 + "! | grep '" + B + "(a*" + B + ")*$'",
    "many stars": "echo " + "a" * 300 + " | grep '" + ".*a" * 12 + "Q'", "pgrep": "pgrep -f '" + ".*" * 12 + "QQ'", "find": "find /etc -name '" + "*a" * 20 + "Q'",
    "glob": "echo /etc/" + "*s" * 20 + "Q", "dashes": "cat /proc/cpuinfo" + (" | cat" + " -" * 20) * 7,
    "loops": " ".join(f"for {v} in {' '.join('x' * 100)}; do" for v in "abcd") + " true;" + " done;" * 4,
    "loops without a command": " ".join(f"for {v} in {' '.join('x' * 100)}; do" for v in "abcd") + " z=1;" + " done;" * 4,
    "endless loops": "while true; do " * 6 + "id;" + " done;" * 6, "backtick": 'echo "`"', "apostrophe": 'echo "it`s"', "quote": "echo $${ '}", "here-string": 'cat <<< "`"',
    "redirection": 'echo a > "`"', "words of a loop": 'for x in "`"; do echo $x; done', "backslashes": 'for x in "' + B * 4000, "spaces": "while x;do" + " " * 4000 + "x;fi",
    "spaces in awk": 'awk "{print' + " " * 4000 + 'x"', "branches": "if x" + ";then x" * 150 + " else x" * 150 + ";done", "slashes": "sed 's" + "/" * 4000 + "x'",
    "ampersands": "yes " + "x" * 3000 + " | sed 's/./" + "&" * 900 + "/g'", "columns": "yes " + "x" * 2000 + " | awk '{print " + ",".join(["$0"] * 600) + "}'",
    "ranges": "yes " + "x" * 2000 + " | cut -c " + ",".join(["1-"] * 600), "wide": "printf '" + "%999s" * 500 + "' $(seq 1 1000)",
    "itself": "x='bash -c \"$x\"'; bash -c \"$x\"", "xargs": "yes " + "xargs " * 600 + "| xargs", "brackets": "echo $((" + "(" * 390 + "1", "signs": "echo $((" + "-" * 390 + "1))",
    "commands in commands": "echo " + "$(" * 1300, "in quotes": "echo " + '"$(' * 1300, "roots": "find " + "/ " * 1900 + "-name '*x*'",
    "variables": "a=xxxxxxxxxxxxxxxx; " + "a=$a$a; " * 14 + "echo " + "$a" * 1300 + " | wc -c", "words": "x='" + "sudo " * 700 + "'; " + "$x " * 400, "env": "env " * 900 + "id",
    "letters to delete": "cat" + " /proc/cpuinfo" * 20 + " | tr -d '" + "a-z" * 1200 + "'", "letters to change": "cat" + " /proc/cpuinfo" * 20 + " | tr '" + "a-z" * 600 + "' '" + "A-Z" * 600 + "'",
    "a function in itself": "f() { f; f; }; f", "in a pipe": ":(){ :|:& };:", "in the background": "f() { (f &); (f &); }; f", "functions of functions": "f0() { :; }; " + "".join(f"f{n}() {{ {f'f{n - 1}; ' * 20}}}; " for n in range(1, 12)) + "f11",
    "without a command": "f0() { for x in; do y; done; }; " + "".join(f"f{n}() {{ {f'f{n - 1}; ' * 20}}}; " for n in range(1, 12)) + "f11", "many functions": "".join(f"f{n}(){{ a;}};" for n in range(300)) + "while :; do (:); done",
    "a function that makes functions": "f() { " + "g() { a b c; }; " * 200 + "}; while :; do f; done", "subshells": "(" * 4000, "in each other": "(" * 28 + "id" + ")" * 28, "math brackets": "((" * 2000, "sums in subshells": "(((1);" * 10 + "id" + ");id)" * 10 + ";id",
    "long sums": "((" + "x++," * 1000 + "1))", "loops with sums": "".join(f"for (({v}=0;;{v}++)); do " for v in "abcd") + "((x+=" + "1+" * 150 + "1)); " + "done; " * 4, "sums alone": "for ((;;)); do " * 5 + ":; " + "done; " * 5,
    "cases": "case x in " + "a|" * 1900 + "x) id;; esac", "stars in cases": "for x in " + "a" * 900 + "; do case $x in " + "|".join(["*a" * 20 + "Q"] * 60) + ") id;; esac; done", "case in case": "case x in x) " * 300, "not": "! " * 2000 + "id",
    "blanks in a format": "a='" + " " * 3600 + "'; docker version --format \"{{" + "$a" * 28 + '"',
    "names": "function " + "a" * 4000, "spaces after a name": "a" + " " * 4000 + "(", "arguments": "f() { shift; f \"$@\" $@ $@; }; f a b c d", "files": "f() { cat <(f) <(f) <(f); }; f", "lists": "x=(" * 1300,
}


def system(seed="budget", **kw):
    return honeysys.System(honeysys.identity(seed), honeysys.Overlay(), peer="198.51.100.20", **kw)


def _child(*args: str) -> list[str]:
    """This file as a process of its own - one that can be ended when a line never does."""
    try:
        p = subprocess.run([sys.executable, str(Path(__file__).resolve()), *args], text=True, capture_output=True, timeout=300, cwd=HERE.parent,
                           env={**os.environ, "PYTHONPATH": str(HERE.parent)})
    except subprocess.TimeoutExpired as exc:
        pytest.fail(f"no end after {(exc.stdout or b'').decode()[-300:]}")
    assert p.returncode == 0, (p.stdout[-2000:], p.stderr[-2000:])
    return p.stdout.splitlines()


def test_a_line_ends_within_its_budget():
    """An answer, not too late and without much memory - and the next line works."""
    for row in _child("lines"):
        name, took, memory, after = row.split("|")
        assert float(took) < honeysys.LINE_S + 0.5 and int(memory) < 100_000 and after == "still here", row


def all_lines() -> None:
    import resource

    s = system("budget-2")
    assert "docker" in s.ident.stack  # or the line with docker would only say that there is no such command
    s.run("id")
    base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for name, line in LINES.items():
        t = time.thread_time()
        print(name, end="|", flush=True)
        s.execute(line)
        print(time.thread_time() - t, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base, s.run("echo still here"), sep="|", flush=True)


def test_every_command_with_long_words_and_a_lot_of_input():
    line, took, number = _child("commands")[-3:]
    assert float(took) < honeysys.LINE_S + 0.5 and int(number) > 1000, (line, took)


def every_command() -> None:
    """Prints the slowest line, its time and the number of lines."""
    names = sorted({n[2:] for kind in (honeysys.System, honeyshell.Shell) for n in dir(kind) if n.startswith("c_")})
    slowest, line, number = 0.0, "", 0
    for name in names:
        sh = world_shell()
        for option in ("", "-d", "-e", "-c", "-k"):
            for word in ("'" + "a-z" * 1100 + "'", "'" + "1,3-" * 800 + "'", "a " * 1600):
                text = "cat" + " /proc/cpuinfo" * 20 + f" | {name} {option} {word}"
                t = time.thread_time()
                sh.execute(text)
                took, number = time.thread_time() - t, number + 1
                if took > slowest:
                    slowest, line = took, text
    print(repr(line[:400]), slowest, number, sep="\n")


def test_one_command_with_a_lot_of_text_takes_a_small_part_of_the_time():
    """The clock is read between the commands of a line: what the last one takes comes on top."""
    s = system("budget-2")
    for text, line in (("${V}" * 500, 'dpkg-query -W -f "' + "$a" * 65 + '"'), ("curl " * 780, "dpkg -L " + "$a" * 12),
                       *(("docker " * 500, f"{cmd} " + "$a" * 18) for cmd in ("which", "whereis", "type"))):
        s.run(f"a='{text}'")
        took = []
        for _ in range(3):  # the best of three: in any of them Python may clean up the memory of all tests before
            t = time.thread_time()
            s.execute(line)
            took.append(time.thread_time() - t)
        assert min(took) < honeysys.LINE_S / 10, (line[:20], took)


def test_made_up_lines_stay_within_the_budget():
    """Random command lines from the shell's grammar, some of them damaged: none takes longer, needs more memory or finds a mistake."""
    line, numbers = _child("made-up", "62", "1200")[-2:]
    slowest, memory, mistakes = numbers.split()
    assert float(slowest) < honeysys.LINE_S + 0.5 and int(memory) < 200_000 and mistakes == "0", (line, numbers)


def made_up(seed: int, number: int) -> None:
    """Prints the slowest line, then its time, the memory all took (kB) and how many mistakes were found."""
    import random
    import resource

    import shell_lines

    r, slowest, line = random.Random(seed), 0.0, ""
    sh = None
    for n in range(number):
        if n % 40 == 0:
            sh = system(terminal=n % 80 == 0) if n % 120 else world_shell()
        if n == 40:
            base = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        text = shell_lines.line(r)
        t = time.thread_time()
        answer = sh.execute(text)[0]
        took = time.thread_time() - t
        assert len(answer) <= honeysys.OUT_MAX and sh.ov.size <= honeysys.MAX_TOTAL and sum(map(len, sh.env.values())) <= honeysys.ENV_MAX, text
        if took > slowest:
            slowest, line = took, text
    print(repr(line[:300]))
    print(slowest, resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - base, len(honeysys._reported))


def world_shell():
    bait = traps.Bait(1, "honeypot", None, "", "abcdefg", "ops_abcdefg", "pw123", "seed-b")
    return honeyshell.Shell(bait, honeyshell.Visitor(0), {}, "srv", None, True, opts=honeyworld.Options(endless=True, network=True, downloads=True))


def test_unusual_lines_get_an_answer_and_the_session_goes_on():
    s = system()
    for line, part in {'echo "`"': "unexpected EOF while looking for matching ``'", "kill ²": "arguments must be process or job IDs", 'echo "${"': "matching `}'", "echo x > $((1+))": "syntax error: operand expected",
                       "for i in $(; do id; done": "matching `)'", "awk '/(/{print}' /etc/passwd": "Unmatched (", "grep '[' /etc/passwd": "grep: Unmatched [", "env " * 900 + "id": "uid=0(root)",
                       "done": "near unexpected token `done'", "esac": "near unexpected token `esac'", "f() { id": "unexpected end of file", "f() id": "near unexpected token `id'", "(id": "unexpected end of file",
                       "case x in": "unexpected end of file", "return": "can only `return' from a function", "((1+))": "syntax error: operand expected", "f() { f; }; f": "Killed", "if true; then": "unexpected end of file", "cut -d: -f3-1-2 /etc/passwd": "invalid field range", "sed 's/a/b' /etc/passwd": "unterminated `s' command",
                       "a=1; echo $((" + "(" * 60 + "1" + ")" * 60 + "))": "recursion level exceeded", "cat -" + " -" * 19 + " < /proc/cpuinfo | cat" + " -" * 20 + "| cat" + " -" * 20: "Killed"}.items():
        assert part in s.run(line), (line[:60], s.run(line)[:200])
        assert s.status != 0 or "uid=0" in part
        s.run("unset f")
        assert s.run("echo ok") == "ok"
    assert s.run('pgrep "*"') == "" and s.status == 1


def test_a_mistake_inside_is_logged_once_and_ends_nothing(monkeypatch, caplog):
    s = system()
    monkeypatch.setattr(honeysys, "_reported", set())
    monkeypatch.setattr(honeysys.System, "c_uptime", lambda self, a, i: 1 // 0)
    for _ in range(3):
        assert s.run("uptime; echo after") == "after"
    assert [r.message for r in caplog.records].count(caplog.records[0].message) == 1 and "ZeroDivisionError" in caplog.records[0].message and "c_uptime" not in s.run("uptime")
    monkeypatch.setattr(honeysys.System, "_list", lambda self, line, capture=False: 1 // 0)
    assert s.execute("id") == ("", False)


# --------------------------------------------------------------------------- the process of the fake shell


def test_the_state_of_a_session_goes_along():
    async def go():
        a, b = system(), world_shell()
        assert (await honeybox.run(a, "cd /tmp; X=7; echo hi > f; echo $X"))[0] == "7"
        assert await honeybox.run(a, "pwd; cat f; echo $X; false") == ("/tmp\nhi\n7", 0.0, False) and a.status == 1
        assert a.cwd == "/tmp" and a.ov.files["/tmp/f"][0] == "hi\n" and len(a.history) == 2
        assert (await honeybox.run(a, "f() { cat <(echo \"$1 $X\"); }"))[0] == "" and (await honeybox.run(a, "f a"))[0] == "a 7"
        v = b.v
        text, wait, end = await honeybox.run(b, f"decrypt {b.archive}/vol-001/part-01.enc")
        assert "fragment 2 missing" in text and wait >= 8 and not end and b.v is v and v.deepest == 1
        assert await honeybox.run(b, "echo bye; exit 3") == ("bye", 0.05, True) and b.status == 3
        return honeybox._box["proc"].pid
    assert asyncio.run(go()) != os.getpid()


def test_a_process_that_hangs_is_replaced(monkeypatch):
    monkeypatch.setattr(honeybox, "ANSWER_S", 1.0)

    async def go():
        s = system()
        assert (await honeybox.run(s, "cd /etc; echo one"))[0] == "one"
        pid = honeybox._box["proc"].pid
        os.kill(pid, 19)  # it stands still, whatever the reason
        task, beats = asyncio.create_task(honeybox.run(s, "echo two")), 0
        while not task.done():
            await asyncio.sleep(0.05)
            beats += 1
        assert task.result()[0] == "Killed" and beats >= 10  # the event loop went on
        assert (await honeybox.run(s, "pwd"))[0] == "/etc" and honeybox._box["proc"].pid != pid  # and so does the session
        os.kill(honeybox._box["proc"].pid, 9)  # ended while nobody used it: the next line does not notice
        await asyncio.sleep(0.2)
        assert (await honeybox.run(s, "echo three"))[0] == "three"
    asyncio.run(go())


def test_the_process_ends_when_nobody_uses_it(monkeypatch):
    monkeypatch.setattr(honeybox, "IDLE_S", 0.3)

    async def go():
        honeybox.warm()  # a login, and then nothing
        for _ in range(100):
            await asyncio.sleep(0.05)
            if honeybox._box["proc"] is not None:
                proc = honeybox._box["proc"]
                break
        for _ in range(100):
            if honeybox._box["proc"] is None and proc.poll() is not None:
                return
            await asyncio.sleep(0.05)
        pytest.fail("still there")
    asyncio.run(go())


def test_the_process_has_little_memory_and_none_of_our_secrets(monkeypatch):
    monkeypatch.setenv("NOVASHIELD_SECRET_KEY", "not-for-the-fake-shell")

    async def go():
        honeybox.stop()
        await honeybox.run(system(), "id")
        pid = honeybox._box["proc"].pid
        limits = Path(f"/proc/{pid}/limits").read_text()
        size = int(next(x for x in limits.splitlines() if x.startswith("Max address space")).split()[3])
        assert size < 1024 ** 3 and "NOVASHIELD" not in Path(f"/proc/{pid}/environ").read_text()
        assert next(x for x in limits.splitlines() if x.startswith("Max file size")).split()[3] == "0"
        assert next(x for x in limits.splitlines() if x.startswith("Max cpu time")).split()[3].isdigit()
    asyncio.run(go())


def test_without_the_process_bash_cannot_fork(monkeypatch):
    honeybox.stop()
    monkeypatch.setattr(honeybox.sys, "executable", "/nonexistent/python")
    monkeypatch.setitem(honeybox._box, "failed", 0.0)
    try:
        text, _, end = asyncio.run(honeybox.run(system(), "id"))
        assert text == "-bash: fork: retry: Resource temporarily unavailable" and not end and "does not start" in honeybox.problem()
    finally:
        honeybox._box.update(failed=0.0, problem="")


def test_only_a_session_is_read_from_the_process():
    import pickle

    with pytest.raises(pickle.UnpicklingError):
        honeybox._Loader(__import__("io").BytesIO(pickle.dumps(os.getcwd))).load()


# --------------------------------------------------------------------------- patterns


@pytest.mark.parametrize("pattern,letter,tail", [("(a+)+$", "a", "!"), ("(a|a)*b", "a", "c"), (".*a" * 12 + "Q", "a", "Qb"), ("(x+x+)+y", "x", "!y"), ("(a?){1,300}b", "a", "cb")])
def test_a_search_takes_steps_in_proportion_to_the_text(pattern, letter, tail):
    steps = []
    for size in (1000, 2000):
        n = [0]
        rx = honeymatch.Pattern(pattern, spend=lambda k: n.__setitem__(0, n[0] + k))
        assert rx.search(letter * size + tail) is None or tail == "Qb" or tail == "cb"
        steps.append(n[0])
    assert steps[1] <= 2.2 * steps[0] and steps[1] <= 2010 * 2 * len(rx.prog)


if __name__ == "__main__":
    sys.path.insert(0, str(HERE))
    {"lines": all_lines, "commands": every_command, "made-up": made_up}[sys.argv[1]](*map(int, sys.argv[2:]))
