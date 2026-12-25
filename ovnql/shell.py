"""Interactive shell with history and tab completion."""
from __future__ import annotations

import os
import re

from . import forest
from .cli import FORMATS, execute, fail, shared, split, usage
from .engine import MODES, OvnqlError
from .ovsdb import OvsdbError

try:
    import readline
except ImportError:
    readline = None
HISTORY = os.path.expanduser("~/.ovnql_history")


def _split_pipes(line: str) -> list[str]:
    """Split shell command line on unquoted single `|` (preserving SQL `||`)."""
    parts, buf, quote = [], [], None
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                i += 1
                buf.append(line[i])
            elif c == quote:
                quote = None
        elif c in ("'", '"'):
            quote = c
            buf.append(c)
        elif c == "|":
            if i + 1 < n and line[i + 1] == "|":
                buf.append("||")
                i += 1
            else:
                parts.append("".join(buf).strip())
                buf = []
        else:
            buf.append(c)
        i += 1
    parts.append("".join(buf).strip())
    return parts


def _apply_pipe(text: str, stage: str) -> str:
    tokens = split(stage)
    if not tokens:
        raise OvnqlError("empty pipe stage")
    cmd, args = tokens[0], tokens[1:]
    lines = text.splitlines() if text else []

    if cmd in ("grep", "include", "exclude"):
        flags = set()
        pat_parts = []
        before = after = 0
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                pat_parts.extend(args[i + 1:])
                break
            if a in ("-A", "-B", "-C") and i + 1 < len(args) and args[i + 1].isdigit():
                n = int(args[i + 1])
                if a in ("-A", "-C"):
                    after = max(after, n)
                if a in ("-B", "-C"):
                    before = max(before, n)
                i += 2
                continue
            if len(a) > 2 and a[:2] in ("-A", "-B", "-C") and a[2:].isdigit():
                n = int(a[2:])
                if a[:2] in ("-A", "-C"):
                    after = max(after, n)
                if a[:2] in ("-B", "-C"):
                    before = max(before, n)
                i += 1
                continue
            if a == "-e" and i + 1 < len(args):
                pat_parts.append(args[i + 1])
                i += 2
                continue
            if a.startswith("-") and len(a) > 1 and not pat_parts and set(a[1:]) <= set("ivEFcnw"):
                flags.update(a[1:])
            else:
                pat_parts.append(a)
            i += 1
        if cmd == "exclude":
            flags.add("v")
        if not pat_parts:
            raise OvnqlError(f"usage: | {cmd} [-i] [-v] [-F] [-w] [-c] [-n] [-A N] [-B N] [-C N] PATTERN")
        pattern = "|".join(f"(?:{p})" for p in pat_parts) if len(pat_parts) > 1 and "-e" in args else " ".join(pat_parts)
        raw_pat = re.escape(pattern) if "F" in flags else pattern
        if "w" in flags:
            raw_pat = rf"\b(?:{raw_pat})\b"
        re_flags = re.IGNORECASE if "i" in flags else 0
        try:
            rx = re.compile(raw_pat, re_flags)
        except re.error as e:
            raise OvnqlError(f"invalid pattern {pattern!r}: {e}") from None
        invert = "v" in flags
        hit_idx = [idx for idx, ln in enumerate(lines) if bool(rx.search(ln)) != invert]
        if "c" in flags:
            return str(len(hit_idx))
        if not hit_idx:
            return ""
        if before or after:
            keep = set()
            for idx in hit_idx:
                for j in range(max(0, idx - before), min(len(lines), idx + after + 1)):
                    keep.add(j)
            out_lines, prev = [], None
            for idx in sorted(keep):
                if prev is not None and idx > prev + 1:
                    out_lines.append("--")
                sep = ":" if idx in hit_idx else "-"
                out_lines.append(f"{idx + 1}{sep}{lines[idx]}" if "n" in flags else lines[idx])
                prev = idx
            return "\n".join(out_lines)
        if "n" in flags:
            return "\n".join(f"{idx + 1}:{lines[idx]}" for idx in hit_idx)
        return "\n".join(lines[idx] for idx in hit_idx)

    if cmd in ("head", "tail"):
        n = 10
        i = 0
        while i < len(args):
            a = args[i]
            if a == "-n" and i + 1 < len(args):
                n = int(args[i + 1])
                i += 2
            elif a.startswith("-") and a[1:].isdigit():
                n = int(a[1:])
                i += 1
            elif a.isdigit():
                n = int(a)
                i += 1
            else:
                raise OvnqlError(f"usage: | {cmd} [-n N]")
        return "\n".join(lines[:n] if cmd == "head" else (lines[-n:] if n else []))

    if cmd in ("wc", "count"):
        if cmd == "count" or args == ["-l"]:
            return str(len(lines))
        if args == ["-w"]:
            return str(sum(len(ln.split()) for ln in lines))
        if args == ["-c"]:
            return str(len(text.encode()))
        if not args:
            return f"{len(lines)} {sum(len(ln.split()) for ln in lines)} {len(text.encode())}"
        raise OvnqlError("usage: | wc [-l|-w|-c]")

    if cmd == "sort":
        rev = "-r" in args
        uniq = "-u" in args
        bad = [a for a in args if a not in ("-r", "-u")]
        if bad:
            raise OvnqlError("usage: | sort [-r] [-u]")
        out = sorted(set(lines) if uniq else lines, reverse=rev)
        return "\n".join(out)

    raise OvnqlError(f"unsupported pipe filter {cmd!r}; supported: grep, include, exclude, head, tail, wc, count, sort")


class Shell:
    def __init__(self, engine, opts):
        self.engine, self.format = engine, opts.format or "table"

    def complete(self, text, state):
        words = readline.get_line_buffer()[:readline.get_begidx()].split()
        return ([*self.options(words, text), None])[state]

    def _is_ic(self):
        try:
            return self.engine.is_ic
        except (OvnqlError, OvsdbError):
            return False

    def options(self, words, text):
        ic = self._is_ic()
        node = {**forest.FOREST, "mode": None, "format": None, "help": None, "exit": None}
        if words and words[0] in ("mode", "format"):
            opts = MODES if words[0] == "mode" else FORMATS
        else:
            for w in words:
                w = forest.ALIASES.get(w, w) if isinstance(node, dict) and w not in node else w
                if not isinstance(node, dict) or node.get(w) is None:
                    break
                node = node[w]
            if isinstance(node, dict):
                if node is forest.FOREST["show"]:
                    opts = [k for k, v in node.items() if (isinstance(v, forest.Leaf) and v.ic) if ic] if ic else [k for k in node if k not in ("az", "gateways")]
                else:
                    opts = node
            else:
                fn = node.load(node.ic) if ic and node.ic and node.ic != "same" else node.load()
                opts = [n for names, _ in fn.args for n in names if n.startswith("-")]
                opts += [s for a in shared()._actions for s in a.option_strings if s.startswith("--")]
        return [o + " " for o in opts if o.startswith(text)]

    def line(self, line):
        stages = _split_pipes(line)
        cmd_line, pipes = stages[0], stages[1:]
        words = split(cmd_line)
        if not words:
            return True
        if words[0] in ("exit", "quit"):
            return False
        if words[0] == "mode":
            if len(words) != 2 or words[1] not in MODES:
                raise OvnqlError("usage: mode both|nb|sb")
            self.engine.mode = words[1]
        elif words[0] == "format":
            if len(words) != 2 or words[1] not in FORMATS:
                raise OvnqlError("usage: format " + "|".join(FORMATS))
            self.format = words[1]
        elif words[0] == "help":
            out = usage(words[1:], ic=self._is_ic())
            for st in pipes:
                out = _apply_pipe(out, st)
            if out:
                print(out)
        else:
            if cmd_line.split()[0] == "sql" and len(words) > 2 and cmd_line.split(None, 1)[1][0] not in "\"'":
                words = ["sql", cmd_line.split(None, 1)[1]]  # allow unquoted SQL
                opts, rest = shared().parse_args([]), words
            else:
                opts, rest = shared().parse_known_args(words)
            if opts.help:
                out = usage(rest, ic=self._is_ic())
                for st in pipes:
                    out = _apply_pipe(out, st)
                if out:
                    print(out)
                return True
            if any((opts.nb, opts.sb, opts.nb_dump, opts.sb_dump, opts.ic, opts.demo, opts.snapshot)):
                raise OvnqlError("connection flags only work when starting ovnql")
            opts.format = opts.format or self.format
            was = self.engine.mode
            self.engine.mode = opts.mode or was
            try:
                if pipes:
                    buf = []
                    execute(rest, opts, self.engine, out=buf.append)
                    out = "\n".join(buf)
                    for st in pipes:
                        out = _apply_pipe(out, st)
                    if out:
                        print(out)
                else:
                    execute(rest, opts, self.engine)
            finally:
                self.engine.mode = was
        return True

    def loop(self):
        from .ovsdb import Snapshot
        ic_tag = ""
        if any(isinstance(db, Snapshot) for db in self.engine.db.values()) and self._is_ic():
            ic_tag = ", OVN-IC"
        print("connected: " + "  ".join(f"{k}={v}" for k, v in self.engine.endpoints.items()) + f"  (mode {self.engine.mode}{ic_tag})")
        print("tab completes commands and options; Ctrl+R searches history; type help for the list, exit to quit")
        if readline:
            readline.set_completer(self.complete)
            readline.set_completer_delims(" ")
            readline.set_history_length(2000)
            if "libedit" in (readline.__doc__ or ""):  # macOS Python: libedit needs explicit bindings
                readline.parse_and_bind("bind -e")
                readline.parse_and_bind("bind ^I rl_complete")
                readline.parse_and_bind("bind ^R em-inc-search-prev")
                readline.parse_and_bind("bind ^S em-inc-search-next")
            else:
                readline.parse_and_bind("tab: complete")
                readline.parse_and_bind(r'"\C-r": reverse-search-history')
                readline.parse_and_bind(r'"\C-s": forward-search-history')
            try:
                readline.read_history_file(HISTORY)
            except OSError:
                pass
        while True:
            try:
                if not self.line(input(f"ovnql[{self.engine.mode}]> ")):
                    break
            except EOFError:
                print()
                break
            except KeyboardInterrupt:
                print()
            except (OvnqlError, OvsdbError) as e:
                fail(e, self.format)
        if readline:
            try:
                readline.write_history_file(HISTORY)
            except OSError:
                pass
        return 0
