import ast
import io
import re
import subprocess
import sys
import tokenize
from dataclasses import dataclass
from pathlib import Path

INLINE_HASH_COMMENT_FILE = re.compile(r"(\.ya?ml|\.toml|Makefile)$")
LINE_HASH_COMMENT_FILE = re.compile(r"(Dockerfile|\.env\.example|ignore)$")
HASH_COMMENT_LINE = re.compile(r"^\s*#(?!!)(?! syntax=)")
GENERATED_FILE = re.compile(r"(^|/)migrations/|^openapi\.yaml$|^uv\.lock$")
QUOTES = "\"'"
DOCSTRING_HOLDERS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class Comment:
    line: int
    text: str


def main() -> int:
    comments_found = [
        f"{file}:{comment.line}  {comment.text}"
        for file in hand_written_files()
        for comment in find_comments(file, Path(file).read_text(encoding="utf-8"))
    ]
    if comments_found:
        sys.stderr.write("\n".join(comments_found))
        sys.stderr.write(f"\n\n{len(comments_found)} comment(s) found. See docs/CLEAN_CODE.md.\n")
        return 1
    return 0


def hand_written_files() -> list[str]:
    listing = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    return [
        file
        for file in listing.splitlines()
        if Path(file).is_file() and not GENERATED_FILE.search(file)
    ]


def find_comments(file_name: str, text: str) -> list[Comment]:
    if file_name.endswith(".py"):
        return python_comments(text)
    if INLINE_HASH_COMMENT_FILE.search(file_name):
        return inline_hash_comments(text)
    if LINE_HASH_COMMENT_FILE.search(file_name):
        return hash_comment_lines(text)
    return []


def python_comments(text: str) -> list[Comment]:
    return sorted(
        [*python_line_comments(text), *docstrings(text)], key=lambda comment: comment.line
    )


def python_line_comments(text: str) -> list[Comment]:
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    return [
        Comment(token.start[0], token.string)
        for token in tokens
        if token.type == tokenize.COMMENT and not is_shebang(token)
    ]


def is_shebang(token: tokenize.TokenInfo) -> bool:
    return token.start == (1, 0) and token.string.startswith("#!")


def docstrings(text: str) -> list[Comment]:
    holders = [node for node in ast.walk(ast.parse(text)) if isinstance(node, DOCSTRING_HOLDERS)]
    return [
        Comment(holder.body[0].lineno, ast.get_source_segment(text, holder.body[0]) or "")
        for holder in holders
        if ast.get_docstring(holder, clean=False) is not None
    ]


def inline_hash_comments(text: str) -> list[Comment]:
    comments = ((number, comment_part_of(line)) for number, line in enumerate(text.splitlines(), 1))
    return [Comment(number, comment) for number, comment in comments if comment]


def comment_part_of(line: str) -> str:
    open_quote = ""
    for position, character in enumerate(line):
        if character in QUOTES and open_quote in ("", character):
            open_quote = "" if open_quote else character
        if character == "#" and not open_quote and starts_a_word(line, position):
            return line[position:]
    return ""


def starts_a_word(line: str, position: int) -> bool:
    return position == 0 or line[position - 1].isspace()


def hash_comment_lines(text: str) -> list[Comment]:
    return [
        Comment(number, line)
        for number, line in enumerate(text.splitlines(), 1)
        if HASH_COMMENT_LINE.match(line)
    ]


if __name__ == "__main__":
    sys.exit(main())
