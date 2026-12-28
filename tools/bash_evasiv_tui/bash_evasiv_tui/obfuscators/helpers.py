"""Shell-aware helpers shared by the obfuscators.

Nothing here starts a process. The module contains a small lexer that is just
good enough to keep quote-aware transformations from corrupting their input.
"""

from __future__ import annotations

import base64
import gzip
import re
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

from .base import ObfuscationError

ALL_SHELLS = ("bash", "sh", "dash", "zsh")
# zsh supports $'...', here-strings and process substitution. POSIX sh and
# dash do not. Keeping this explicit lets the UI explain incompatibilities.
BASH_ZSH = ["bash", "zsh"]

# Plain words that can safely be quoted, backslashed or encoded as one token.
# Deliberately excludes quotes, dollar, backslash, globs, braces, brackets,
# tilde and equals (so variable assignments are never mangled).
SAFE_WORD_RE = re.compile(r"^[A-Za-z0-9_./:@%+,^-]+$")
# String concatenation uses assignments, so commas are fine there; STRICT is
# for brace expansion where a comma would change the expansion.
STRICT_WORD_RE = re.compile(r"^[A-Za-z0-9_./:@%+^-]+$")
PATH_WORD_RE = re.compile(r"^[A-Za-z0-9_./:@%+,^-]+$")
ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Words that change shell grammar when quoted/encoded. Leave them alone.
RESERVED_WORDS = {
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do",
    "done", "case", "esac", "in", "function", "select", "time", "coproc",
    "!", "[[", "]]", "}", "{",
}

# Longest first so that <<< wins over << and && over &.
OPERATORS = (
    "<<<", "<<-", ";;&", "&&", "||", ";;", ";&", "&>>", "&>", ">>", "<<",
    ">&", "<&", "<>", ">|", "&", ";", "|", "<", ">", "(", ")", "\n",
)
REDIRECT_OPS = {"<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "<>", ">|", "&>", "&>>"}
HEREDOC_OPS = {"<<", "<<-"}
SEPARATOR_OPS = {"|", "||", "&&", ";", "\n", "&"}

# Commands for which `cmd FILE` and `cmd < FILE` are equivalent enough for the
# redirection trick (single input, same output, no filename header).
STDIN_EQUIVALENT_READERS = {
    "cat", "tac", "rev", "sort", "uniq", "nl", "base64", "base32", "xxd",
}

# Bash builtins that `builtin` may prefix. Only bash/zsh have this builtin.
BASH_BUILTINS = {
    ":", ".", "alias", "bg", "bind", "break", "builtin", "caller", "cd",
    "command", "compgen", "complete", "compopt", "continue", "declare",
    "dirs", "disown", "echo", "enable", "eval", "exec", "exit", "export",
    "false", "fc", "fg", "getopts", "hash", "help", "history", "jobs",
    "kill", "let", "local", "logout", "mapfile", "popd", "printf", "pushd",
    "pwd", "read", "readarray", "readonly", "return", "set", "shift",
    "shopt", "source", "suspend", "test", "times", "trap", "true", "type",
    "typeset", "ulimit", "umask", "unalias", "unset", "wait",
}

# Commands that change shell state; wrapping internal `cd` tricks in a subshell
# around them would not be equivalent.
STATEFUL_BUILTINS = {
    "cd", "pushd", "popd", "export", "unset", "set", "shopt", "alias",
    "unalias", "source", ".", "eval", "exec", "read", "declare", "typeset",
    "local", "readonly", "trap", "umask", "ulimit", "let", "getopts",
}


@dataclass
class ShellToken:
    kind: str
    text: str

    def copy(self) -> "ShellToken":
        return ShellToken(self.kind, self.text)


# ---------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------


def _consume_single(command: str, i: int) -> int:
    """Consume a single-quoted string; ``i`` points at the opening quote."""
    end = command.find("'", i + 1)
    return len(command) if end == -1 else end + 1


def _consume_ansi(command: str, i: int) -> int:
    """Consume ``$'...'`` (ANSI-C quoting); ``i`` points at the dollar."""
    i += 2
    n = len(command)
    while i < n:
        if command[i] == "\\" and i + 1 < n:
            i += 2
        elif command[i] == "'":
            return i + 1
        else:
            i += 1
    return n


def _consume_backtick(command: str, i: int) -> int:
    i += 1
    n = len(command)
    while i < n:
        if command[i] == "\\" and i + 1 < n:
            i += 2
        elif command[i] == "`":
            return i + 1
        else:
            i += 1
    return n


def _consume_double(command: str, i: int) -> int:
    """Consume a double-quoted string; ``i`` points at the opening quote."""
    i += 1
    n = len(command)
    while i < n:
        c = command[i]
        if c == "\\" and i + 1 < n:
            i += 2
        elif c == '"':
            return i + 1
        elif c == "`":
            i = _consume_backtick(command, i)
        elif c == "$" and i + 1 < n and command[i + 1] == "(":
            i = _consume_balanced(command, i + 1, "(", ")")
        elif c == "$" and i + 1 < n and command[i + 1] == "{":
            i = _consume_balanced(command, i + 1, "{", "}")
        else:
            i += 1
    return n


def _consume_balanced(command: str, i: int, opening: str, closing: str) -> int:
    """Consume a balanced (...) or {...} group; ``i`` points at the opener.

    Quotes, ANSI-C strings and nested groups are handled. This is not a full
    shell parser (nothing here is), but it is sufficient to avoid splitting on
    spaces/operators that belong to a substitution.
    """
    n = len(command)
    depth = 0
    while i < n:
        c = command[i]
        if c == "'":
            i = _consume_single(command, i)
        elif c == '"':
            i = _consume_double(command, i)
        elif c == "`":
            i = _consume_backtick(command, i)
        elif c == "$" and i + 1 < n and command[i + 1] == "'":
            i = _consume_ansi(command, i)
        elif c == "\\" and i + 1 < n:
            i += 2
        elif command.startswith(opening, i):
            depth += 1
            i += 1
        elif command.startswith(closing, i):
            depth -= 1
            i += 1
            if depth == 0:
                return i
        else:
            i += 1
    return n


def _consume_word(command: str, i: int) -> int:
    n = len(command)
    while i < n:
        c = command[i]
        if c in " \t":
            break
        if c == "'":
            i = _consume_single(command, i)
            continue
        if c == '"':
            i = _consume_double(command, i)
            continue
        if c == "`":
            i = _consume_backtick(command, i)
            continue
        if c == "\\" and i + 1 < n:
            i += 2
            continue
        if c == "$" and i + 1 < n:
            nxt = command[i + 1]
            if nxt == "'":
                i = _consume_ansi(command, i)
                continue
            if nxt == "(":
                i = _consume_balanced(command, i + 1, "(", ")")
                continue
            if nxt == "{":
                i = _consume_balanced(command, i + 1, "{", "}")
                continue
        if c in "<>" and i + 1 < n and command[i + 1] == "(":
            i = _consume_balanced(command, i + 1, "(", ")")
            continue
        if c == "\n" or any(command.startswith(op, i) for op in OPERATORS):
            # A single "(" or ")" always ends a top-level word. Other
            # operators only end a word when they are not escaped/quoted.
            break
        i += 1
    return i


def lex_shell(command: str) -> list[ShellToken]:
    """Split a command into coarse tokens whose concatenation is the input."""
    tokens: list[ShellToken] = []
    i = 0
    n = len(command)
    at_token_start = True
    while i < n:
        c = command[i]
        if c in " \t":
            j = i
            while j < n and command[j] in " \t":
                j += 1
            tokens.append(ShellToken("space", command[i:j]))
            i = j
            at_token_start = True
            continue
        if c == "#" and at_token_start:
            j = command.find("\n", i)
            if j == -1:
                j = n
            tokens.append(ShellToken("comment", command[i:j]))
            i = j
            at_token_start = False
            continue
        if c == "\n":
            tokens.append(ShellToken("op", "\n"))
            i += 1
            at_token_start = True
            continue
        # Process substitution is a word, not a redirection operator.
        if c in "<>" and i + 1 < n and command[i + 1] == "(":
            j = _consume_word(command, i)
            tokens.append(ShellToken("word", command[i:j]))
            i = j
            at_token_start = False
            continue
        op = next((op for op in OPERATORS if command.startswith(op, i)), None)
        if op is not None and op != "\n":
            tokens.append(ShellToken("op", op))
            i += len(op)
            at_token_start = True
            continue
        j = _consume_word(command, i)
        if j == i:  # defensive: never loop forever on unknown input
            j = i + 1
        tokens.append(ShellToken("word", command[i:j]))
        i = j
        at_token_start = False
    return tokens


def tokens_to_text(tokens: Iterable[ShellToken]) -> str:
    return "".join(token.text for token in tokens)


# ---------------------------------------------------------------------------
# Word-level transforms
# ---------------------------------------------------------------------------


def _significant_indices(tokens: list[ShellToken]) -> list[int]:
    return [i for i, t in enumerate(tokens) if t.kind not in ("space", "comment")]


def ensure_no_heredoc(command: str) -> None:
    """Reject token-wise transforms on here-documents.

    Transforming words inside a here-document body would silently change data
    or the terminator. Whole-command encoders are still free to use them.
    """
    for token in lex_shell(command):
        if token.kind == "op" and token.text in HEREDOC_OPS:
            raise ObfuscationError(
                "命令包含 here-doc；逐词变换可能破坏终止符，请改用整条命令编码类技术。"
            )


def transform_safe_words(command: str, transform: Callable[[str], str]) -> str:
    """Apply ``transform`` to safe bare words, leaving shell syntax intact."""
    ensure_no_heredoc(command)
    tokens = lex_shell(command)
    significant = _significant_indices(tokens)
    position = {idx: n for n, idx in enumerate(significant)}
    for idx in significant:
        token = tokens[idx]
        if token.kind != "word":
            continue
        word = token.text
        if not SAFE_WORD_RE.fullmatch(word) or word in RESERVED_WORDS:
            continue
        prev_idx = significant[position[idx] - 1] if position[idx] > 0 else None
        next_idx = significant[position[idx] + 1] if position[idx] + 1 < len(significant) else None
        prev_tok = tokens[prev_idx] if prev_idx is not None else None
        next_tok = tokens[next_idx] if next_idx is not None else None
        # Do not quote a redirection fd ("2>").
        if word.isdigit() and next_tok is not None and next_tok.kind == "op" and next_tok.text in REDIRECT_OPS:
            continue
        # Do not touch a here-doc delimiter (we already reject heredocs, but
        # this keeps the function safe if called with <<<).
        if prev_tok is not None and prev_tok.kind == "op" and prev_tok.text in HEREDOC_OPS:
            continue
        token.text = transform(word)
    return tokens_to_text(tokens)


def find_first_command(command: str, *, allow_expansions: bool = False) -> tuple[list[ShellToken], int, str]:
    """Locate the first real command word, skipping leading env assignments.

    When ``allow_expansions`` is true, a command word that is itself a command
    substitution (``$(...)`` or backticks) is accepted. This is needed when a
    previous step (for example the tr technique) has replaced the command word
    with a runtime transform.
    """
    tokens = lex_shell(command)
    significant = _significant_indices(tokens)
    for idx in significant:
        token = tokens[idx]
        if token.kind == "op":
            raise ObfuscationError("命令以运算符开头（如子 Shell/重定向），无法安全定位首个命令词。")
        if token.kind == "comment":
            continue
        assert token.kind == "word"
        if ASSIGNMENT_RE.match(token.text):
            continue
        is_runtime_word = allow_expansions and (
            token.text.startswith("$(") or token.text.startswith("`")
        )
        if (not SAFE_WORD_RE.fullmatch(token.text) and not is_runtime_word) or token.text in RESERVED_WORDS:
            raise ObfuscationError(
                "首个命令词包含引号、变量、通配符或为 Shell 保留字，无法安全变换。"
            )
        return tokens, idx, token.text
    raise ObfuscationError("命令为空或没有可识别的命令词。")


def modify_first_command_word(command: str, modify: Callable[[str], str]) -> str:
    tokens, idx, word = find_first_command(command)
    tokens[idx].text = modify(word)
    return tokens_to_text(tokens)


def prefix_first_command_word(command: str, prefix: str) -> str:
    return modify_first_command_word(command, lambda word: prefix + word)


def insert_into_first_command_word(command: str, insertion: str) -> str:
    """Insert text after the first character of the command word."""
    return modify_first_command_word(
        command, lambda word: word[0] + insertion + word[1:] if len(word) > 1 else word + insertion
    )


def is_path_word(word: str) -> bool:
    """True for ordinary filesystem-looking path tokens (not URLs/dev-tcp)."""
    if "://" in word or not PATH_WORD_RE.fullmatch(word):
        return False
    if word.startswith("/dev/tcp/") or word.startswith("/dev/udp/"):
        return False
    if "/" not in word or word.startswith("-"):
        return False
    return True


def transform_path_words(command: str, transform: Callable[[str], str]) -> str:
    """Apply ``transform`` to path-looking words, not to the command word."""
    ensure_no_heredoc(command)
    tokens = lex_shell(command)
    significant = _significant_indices(tokens)
    position = {idx: n for n, idx in enumerate(significant)}
    command_idx: int | None = None
    for idx in significant:
        token = tokens[idx]
        if token.kind == "word" and not ASSIGNMENT_RE.match(token.text):
            command_idx = idx
            break
    for idx in significant:
        token = tokens[idx]
        if token.kind != "word" or idx == command_idx:
            continue
        if not is_path_word(token.text):
            continue
        prev_tok = tokens[significant[position[idx] - 1]] if position[idx] > 0 else None
        if prev_tok is not None and prev_tok.kind == "op" and prev_tok.text in HEREDOC_OPS:
            continue
        token.text = transform(token.text)
    return tokens_to_text(tokens)


def absolute_path_words(command: str, *, include_command: bool = True) -> list[str]:
    tokens = lex_shell(command)
    words: list[str] = []
    sig = _significant_indices(tokens)
    command_idx = None
    for idx in sig:
        token = tokens[idx]
        if token.kind == "word" and not ASSIGNMENT_RE.match(token.text):
            command_idx = idx
            break
    for idx in sig:
        token = tokens[idx]
        if token.kind != "word" or not token.text.startswith("/"):
            continue
        if "://" in token.text:
            continue
        if not include_command and idx == command_idx:
            continue
        if PATH_WORD_RE.fullmatch(token.text):
            words.append(token.text)
    return words


# ---------------------------------------------------------------------------
# Character-level helpers
# ---------------------------------------------------------------------------


def _skip_comment(command: str, i: int) -> int:
    end = command.find("\n", i)
    return len(command) if end == -1 else end


def replace_unquoted_spaces(command: str, replacement: str) -> str:
    """Replace unquoted literal spaces, preserving quotes and comments."""
    out: list[str] = []
    i = 0
    n = len(command)
    at_token_start = True
    while i < n:
        c = command[i]
        if c == "'":
            j = _consume_single(command, i)
            out.append(command[i:j])
            i = j
            at_token_start = False
        elif c == '"':
            j = _consume_double(command, i)
            out.append(command[i:j])
            i = j
            at_token_start = False
        elif c == "`":
            j = _consume_backtick(command, i)
            out.append(command[i:j])
            i = j
            at_token_start = False
        elif c == "$" and i + 1 < n and command[i + 1] == "'":
            j = _consume_ansi(command, i)
            out.append(command[i:j])
            i = j
            at_token_start = False
        elif c == "\\" and i + 1 < n:
            out.append(command[i : i + 2])
            i += 2
            at_token_start = False
        elif c == "#" and at_token_start:
            j = _skip_comment(command, i)
            out.append(command[i:j])
            i = j
            at_token_start = False
        elif c == "$" and i + 1 < n and command[i + 1] in "({":
            closing = ")" if command[i + 1] == "(" else "}"
            j = _consume_balanced(command, i + 1, command[i + 1], closing)
            out.append(command[i:j])
            i = j
            at_token_start = False
        elif c == " ":
            out.append(replacement)
            i += 1
            at_token_start = True
        elif c in "\t\n":
            out.append(c)
            i += 1
            at_token_start = True
        else:
            out.append(c)
            i += 1
            at_token_start = c in "|&;()<>"
    return "".join(out)


def insert_after_unquoted_runs(command: str, suffix: str) -> str:
    """Insert ``suffix`` after each unquoted path word component.

    ``cat /etc/passwd`` becomes ``cat$u /etc$u/passwd$u``. Suffixes are not
    inserted into quotes, parameter expansions or redirection fd numbers.
    """
    out: list[str] = []
    run: list[str] = []

    def flush(next_char: str = "") -> None:
        if not run:
            return
        text = "".join(run)
        # "2>" needs its literal fd digits; 2$u> would no longer be an fd.
        if text.isdigit() and next_char in "<>":
            out.append(text)
        else:
            out.append(text + suffix)
        run.clear()

    i = 0
    n = len(command)
    while i < n:
        c = command[i]
        if c == "'":
            flush()
            j = _consume_single(command, i)
            out.append(command[i:j])
            i = j
        elif c == '"':
            flush()
            j = _consume_double(command, i)
            out.append(command[i:j])
            i = j
        elif c == "`":
            flush()
            j = _consume_backtick(command, i)
            out.append(command[i:j])
            i = j
        elif c == "$" and i + 1 < n and command[i + 1] == "'":
            flush()
            j = _consume_ansi(command, i)
            out.append(command[i:j])
            i = j
        elif c == "$" and i + 1 < n and command[i + 1] in "({":
            flush()
            closing = ")" if command[i + 1] == "(" else "}"
            j = _consume_balanced(command, i + 1, command[i + 1], closing)
            out.append(command[i:j])
            i = j
        elif c == "\\" and i + 1 < n:
            flush()
            out.append(command[i : i + 2])
            i += 2
        elif c == "#" and (i == 0 or command[i - 1] in " \t\n;|&(){}"):
            flush()
            j = _skip_comment(command, i)
            out.append(command[i:j])
            i = j
        elif c in " \t\n|&;<>(){}":
            flush(c)
            out.append(c)
            i += 1
        elif c == "/":
            flush()
            out.append(c)
            i += 1
        else:
            run.append(c)
            i += 1
    flush()
    return "".join(out)


def quote_split(word: str, quote: str) -> str:
    """Quote odd-indexed characters of each path component.

    ``cat`` -> ``c'a't`` and ``/etc/passwd`` -> ``/e't'c/p'a's's'w'd``.
    """
    parts = word.split("/")
    rendered: list[str] = []
    for part_idx, part in enumerate(parts):
        if part_idx:
            rendered.append("/")
        for idx, char in enumerate(part):
            if idx % 2 == 1:
                rendered.append(quote + char + quote)
            else:
                rendered.append(char)
    return "".join(rendered)


def empty_quote_insert(word: str) -> str:
    """Insert empty single quotes after the first character of each component."""
    parts = word.split("/")
    rendered: list[str] = []
    for idx, part in enumerate(parts):
        if idx:
            rendered.append("/")
        if len(part) > 1:
            rendered.append(part[0] + "''" + part[1:])
        elif part:
            rendered.append(part + "''")
    return "".join(rendered)


def replace_separator_groups(command: str, targets: set[str], replacement: str) -> str:
    """Replace runs of separator ops (and spaces between them) with one op.

    Only separator groups between two actual commands are replaced, so trailing
    semicolons/newlines remain valid. This is used by the separator techniques
    and deliberately does not touch separators inside quotes.
    """
    tokens = lex_shell(command)
    out: list[ShellToken] = []
    i = 0
    n = len(tokens)

    def is_sig(index: int) -> bool:
        return tokens[index].kind not in ("space", "comment")

    while i < n:
        tok = tokens[i]
        if tok.kind == "op" and tok.text in targets:
            j = i
            group: list[ShellToken] = []
            while j < n:
                if tokens[j].kind == "space":
                    group.append(tokens[j])
                    j += 1
                elif tokens[j].kind == "op" and tokens[j].text in targets:
                    group.append(tokens[j])
                    j += 1
                else:
                    break
            # Was this group between commands?
            prev_sig = i - 1
            while prev_sig >= 0 and not is_sig(prev_sig):
                prev_sig -= 1
            next_sig = j
            while next_sig < n and not is_sig(next_sig):
                next_sig += 1
            has_before = prev_sig >= 0
            has_after = next_sig < n and tokens[next_sig].kind == "word"
            if has_before and has_after:
                # Drop the group entirely (including padding spaces).
                out.append(ShellToken("op", replacement))
                i = j
                continue
            out.extend(group)
            i = j
            continue
        out.append(tok.copy())
        i += 1
    return tokens_to_text(out)


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------


def b64encode(command: str) -> str:
    return base64.b64encode(command.encode("utf-8")).decode("ascii")


def b32encode(command: str) -> str:
    return base64.b32encode(command.encode("utf-8")).decode("ascii")


def urlsafe_b64encode(command: str) -> str:
    return base64.urlsafe_b64encode(command.encode("utf-8")).decode("ascii")


def gzip_b64encode(command: str) -> str:
    compressed = gzip.compress(command.encode("utf-8"), compresslevel=9, mtime=0)
    return base64.b64encode(compressed).decode("ascii")


def ansi_octal_escape(text: str) -> str:
    return "".join(f"\\{byte:03o}" for byte in text.encode("utf-8"))


def ansi_hex_escape(text: str) -> str:
    return "".join(f"\\x{byte:02x}" for byte in text.encode("utf-8"))


def ansi_unicode_escape(text: str) -> str:
    pieces: list[str] = []
    for char in text:
        codepoint = ord(char)
        if codepoint <= 0xFFFF:
            pieces.append(f"\\u{codepoint:04x}")
        else:
            pieces.append(f"\\U{codepoint:08x}")
    return "".join(pieces)


def printf_octal_escape(text: str) -> str:
    # POSIX %b understands \0ddd. The leading zero also delimits each escape.
    return "".join(f"\\0{byte:03o}" for byte in text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Misc helpers
# ---------------------------------------------------------------------------


def require_nonempty(command: str) -> None:
    if not command.strip():
        raise ObfuscationError("原始命令为空。")


def require_single_line_ascii(command: str, technique: str) -> None:
    if "\n" in command or "\r" in command:
        raise ObfuscationError(f"{technique} 仅支持单行命令（rev/行缓冲依赖按行处理）。")
    if not command.isascii():
        raise ObfuscationError(f"{technique} 当前实现仅支持 ASCII，以避免多字节字符被逐字节/逐字符反转后不等价。")


def choose_marker(word: str, candidates: str = "XQZJ") -> str:
    for candidate in candidates:
        if candidate not in word:
            return candidate
    raise ObfuscationError("找不到不在命令词中的干扰字符，请先使用其他技术。")


def simple_two_word_command(command: str) -> tuple[str, str] | None:
    """Return (cmd, arg) for a bare two-word command, else None."""
    tokens = lex_shell(command)
    sig = [t for t in tokens if t.kind not in ("space", "comment")]
    if len(sig) != 2 or any(t.kind != "word" for t in sig):
        return None
    if any(not SAFE_WORD_RE.fullmatch(t.text) or t.text in RESERVED_WORDS for t in sig):
        return None
    return sig[0].text, sig[1].text


def simple_words(command: str) -> list[str] | None:
    """Return all words when the command is only bare safe words/spaces."""
    tokens = lex_shell(command)
    words: list[str] = []
    for token in tokens:
        if token.kind == "space":
            continue
        if token.kind != "word" or not STRICT_WORD_RE.fullmatch(token.text):
            return None
        words.append(token.text)
    return words


def iter_segments(tokens: list[ShellToken]) -> Iterator[list[ShellToken]]:
    """Yield token runs separated by command separators (kept out)."""
    segment: list[ShellToken] = []
    for token in tokens:
        if token.kind == "op" and token.text in SEPARATOR_OPS:
            yield segment
            segment = []
        else:
            segment.append(token)
    yield segment


def is_abs_safe_word(word: str) -> bool:
    return word.startswith("/") and is_path_word(word)


def word_basename(word: str) -> str:
    return word.rstrip("/").rsplit("/", 1)[-1]


def split_word_stem(word: str) -> tuple[str, str, str]:
    """Split a path word into (prefix_with_basename_without_last_two, last_two, ...).

    Returned as (head, tail) where head includes everything before the last two
    characters of the basename and tail is the final two characters.
    """
    base = word_basename(word)
    prefix = word[: len(word) - len(base)]
    if len(base) < 2:
        return prefix, base
    return prefix + base[:-2], base[-2:]


def replace_unquoted_spaces_preserving_assignments(command: str, replacement: str) -> str:
    """Replace unquoted spaces except those in a leading assignment prefix.

    ``FOO=bar cmd arg`` must not become ``FOO=bar${IFS}cmd...``: Bash decides
    that the first word is an assignment before field splitting, so the IFS
    trick would absorb the command into the value. Spaces between a leading
    assignment prefix and the command are preserved, and therefore remain
    visible to a literal-space filter (the conflict analyser reports that).
    """
    spaces = _assignment_prefix_space_offsets(command)
    if not spaces:
        return replace_unquoted_spaces(command, replacement)
    sentinel = next(chr(0xE000 + index) for index in range(6400) if chr(0xE000 + index) not in command)
    protected = "".join(sentinel if index in spaces else char for index, char in enumerate(command))
    replaced = replace_unquoted_spaces(protected, replacement)
    return replaced.replace(sentinel, " ")


def _assignment_prefix_space_offsets(command: str) -> set[int]:
    """Offsets of spaces that are part of a simple command's assignment prefix.

    Only segments that actually begin with one or more ``NAME=VALUE`` words
    need protecting. For ordinary segments the spaces are replaced normally,
    which keeps ``echo one; echo two`` free of literal spaces.
    """
    tokens = lex_shell(command)
    starts: list[int] = []
    ends: list[int] = []
    position = 0
    for token in tokens:
        starts.append(position)
        position += len(token.text)
        ends.append(position)

    segments: list[tuple[int, int]] = []
    segment_start = 0
    for index, token in enumerate(tokens):
        if token.kind == "op" and (token.text in SEPARATOR_OPS or token.text in ("(", ")")):
            segments.append((segment_start, index))
            segment_start = index + 1
    segments.append((segment_start, len(tokens)))

    offsets: set[int] = set()
    for start_idx, end_idx in segments:
        significant = [
            idx for idx in range(start_idx, end_idx) if tokens[idx].kind not in ("space", "comment")
        ]
        if not significant:
            continue
        assignment_count = 0
        for idx in significant:
            token = tokens[idx]
            if token.kind == "word" and ASSIGNMENT_RE.match(token.text):
                assignment_count += 1
            else:
                break
        if assignment_count == 0:
            continue
        if assignment_count < len(significant):
            prefix_end = starts[significant[assignment_count]]
        else:
            prefix_end = ends[significant[-1]]
        segment_start_char = starts[start_idx]
        for idx in range(start_idx, end_idx):
            token = tokens[idx]
            if token.kind != "space":
                continue
            for char_offset in range(starts[idx], ends[idx]):
                if segment_start_char <= char_offset < prefix_end:
                    offsets.add(char_offset)
    return offsets
