"""A small, deliberately conservative shell splitter.

It does not try to be bash. Anything it cannot read with certainty
(substitutions, variables, subshells, heredocs) is flagged as `opaque`,
and the analyzer then refuses to promise that the command is reversible.
"""
from __future__ import annotations

from dataclasses import dataclass, field

KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "while", "until", "do",
            "done", "case", "esac", "function", "select", "{", "}", "!", "[["}


@dataclass
class Word:
    text: str
    dynamic: bool = False   # value depends on runtime ($VAR, $(..), `..`, {a,b})
    glob: bool = False      # contains unquoted * ? [


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    sep: str = ""           # operator that follows this command


@dataclass
class Parsed:
    commands: list[Command]
    opaque: list[str]       # reasons the text could not be fully understood


def parse(text: str) -> Parsed:
    commands: list[Command] = []
    opaque: list[str] = []
    cur = Command()
    buf: list[str] = []
    started = dynamic = glob = False
    pending: str | None = None  # redirect operator waiting for its target
    i, n = 0, len(text)

    def end_word() -> None:
        nonlocal started, dynamic, glob, pending
        if not started:
            return
        word = Word("".join(buf), dynamic, glob)
        if pending:
            cur.redirects.append((pending, word))
            pending = None
        else:
            cur.words.append(word)
        buf.clear()
        started = dynamic = glob = False

    def end_command(sep: str) -> None:
        nonlocal cur, pending
        end_word()
        if pending:
            opaque.append("redirect without a target")
            pending = None
        if cur.words or cur.redirects:
            cur.sep = sep
            commands.append(cur)
            cur = Command()

    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "\\":
            if nxt == "\n":
                i += 2
                continue
            buf.append(nxt)
            started = True
            i += 2
            continue
        if c == "'":
            end = text.find("'", i + 1)
            if end < 0:
                opaque.append("unterminated quote")
                break
            buf.append(text[i + 1:end])
            started = True
            i = end + 1
            continue
        if c == '"':
            j = i + 1
            started = True
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n and text[j + 1] in '"\\$`\n':
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == "`" or text[j:j + 2] == "$(":
                    opaque.append("command substitution")
                if text[j] in "$`":
                    dynamic = True
                buf.append(text[j])
                j += 1
            if j >= n:
                opaque.append("unterminated quote")
                break
            i = j + 1
            continue
        if c in " \t\r":
            end_word()
            i += 1
            continue
        if c == "#" and not started:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "$" and nxt == "'":
            opaque.append("ANSI-C quoting")
            dynamic = started = True
            buf.append(c)
            i += 1
            continue
        if c == "`":
            opaque.append("command substitution")
        if c in "$`":
            dynamic = started = True
            buf.append(c)
            i += 1
            continue
        if c in "()":
            opaque.append("subshell or command substitution")
            end_command(";")
            i += 1
            continue
        if c == "<":
            if nxt == "<":
                opaque.append("heredoc or here-string")
                i += 3 if text[i:i + 3] == "<<<" else 2
                continue
            end_word()
            pending = "<"
            i += 1
            continue
        if c == ">" or (c == "&" and nxt == ">"):
            if c == "&":
                i += 1
            # "2>" : the digits are a file descriptor, not an argument
            if started and "".join(buf).isdigit():
                buf.clear()
                started = False
            end_word()
            op = ">"
            i += 1
            if i < n and text[i] == ">":
                op = ">>"
                i += 1
            elif i < n and text[i] == "|":
                i += 1
            elif i < n and text[i] == "&":
                i += 1
                j = i
                while j < n and (text[j].isdigit() or text[j] == "-"):
                    j += 1
                if j > i:          # 2>&1 : duplicates a descriptor, no file
                    i = j
                    continue
            pending = op
            continue
        if c in ";&|\n":
            two = c + nxt
            if two in ("&&", "||", ";;", "|&"):
                end_command(two)
                i += 2
            else:
                end_command(";" if c == "\n" else c)
                i += 1
            continue
        if c in "*?[":
            glob = True
        if c == "{" and started:
            dynamic = True
        if c == "{" and not started and nxt not in (" ", "\n", "}"):
            dynamic = True
        buf.append(c)
        started = True
        i += 1

    end_command("")
    if any(cmd.words and cmd.words[0].text in KEYWORDS for cmd in commands):
        opaque.append("shell control flow")
    return Parsed(commands, opaque)
