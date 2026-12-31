#!/usr/bin/env python3
"""Check the links in the Markdown files of a repository, without network.

    python3 scripts/check-links.py [directory]

The directory is the top of a git working tree; the default is the repository
that holds this script. Every tracked `*.md` file is read, except those below
a directory named in SKIPPED_DIRECTORIES. The files are read as they are in
the working tree. A tracked file that is missing there is no link target. A
Markdown file that git does not track is named on stderr and not read: run
`git add` first.

Checked: a relative link or image has a tracked file, or a directory with
tracked files, as its target, in the same upper and lower case, inside the
repository; an anchor in a Markdown file exists; a `blob` or `tree` link to
this repository on GitHub names a path of the checkout; a reference with two
brackets is defined. Fenced and indented code, inline code and HTML comments
hold no links.

Not covered: links to other sites are not fetched; anchors in files that are
not Markdown (line numbers) are not looked up; emoji codes such as `:smile:`
in a heading and anchors of headings written in HTML are not known; a branch
name with a `/` in a GitHub link is read as a branch and a path.

One line `file:line: message` for each problem, then one line with the numbers
of files and links. Exit status: 0 no problem, 1 a problem or no link found,
2 nothing was checked (wrong argument, no git, not the top of a working tree).
"""

import bisect
import html
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys
import unicodedata
from urllib.parse import unquote

# Test data, and copies of files from other projects: what their links point
# to is not kept in this repository.
SKIPPED_DIRECTORIES = {"fixtures", "fixtures-src", "third_party", "third-party", "vendor"}

QUOTE = re.compile(r" {0,3}> ?")
LIST_ITEM = re.compile(r"( {0,3})([-+*]|\d{1,9}[.)])( +|$)")
FENCE = re.compile(r" {0,3}(`{3,}(?=[^`]*$)|~{3,})")
ATX_HEADING = re.compile(r" {0,3}#{1,6}(?:[ \t]+|$)")
SETEXT_UNDERLINE = re.compile(r" {0,3}(?:=+|-+) *$")
THEMATIC_BREAK = re.compile(r" {0,3}(?:(?:\* *){3,}|(?:- *){3,}|(?:_ *){3,})$")
TABLE_DELIMITER = re.compile(r" *\|? *:?-+:? *(?:\| *:?-+:? *)*\|? *$")

LABEL = r"(?:\\.|[^\[\]\\])"
DEFINITION = re.compile(rf" {{0,3}}\[({LABEL}+)\]:[ \t]*(.*)$", re.S)
TITLE = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\))"""
DEFINITION_TARGET = re.compile(rf"(<[^<>]*>|[^\s<]\S*)(?:\s+{TITLE})?\s*$", re.S)
SECOND_BRACKET = re.compile(rf"\[({LABEL}*)\]")

AUTOLINK = re.compile(r"<([A-Za-z][A-Za-z0-9+.-]{1,31}:[^<>\s]*)>")
ATTRIBUTE = r"""\s+[A-Za-z_:][\w.:-]*(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?"""
TAG = re.compile(rf"</?([A-Za-z][A-Za-z0-9-]*)((?:{ATTRIBUTE})*)\s*/?>")
ATTRIBUTE_VALUE = re.compile(
    r"""([A-Za-z_:][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))"""
)
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]+:")
OWN_URL = re.compile(
    r"https?://(?:www\.)?github\.com/thekozugroup/entanglement/(?:blob|tree)/", re.I
)
BARE_URL = re.compile(OWN_URL.pattern + r"""[^\s<>"'`\]]*""", re.I)
COMMIT = re.compile(r"[0-9a-f]{40}")
ESCAPED = re.compile(r"""\\([!-/:-@\[-`{-~])""")


class Document:
    """The links, anchors and reference definitions of one Markdown text."""

    def __init__(self, text):
        self.links = []  # (line, target)
        self.undefined = []  # (line, label)
        self.anchors = set()
        self.definitions = {}
        self._slugs = {}
        blocks = list(read_blocks(text))
        inline = []
        for heading, lines in blocks:
            if not heading:
                lines = self._take_definitions(lines)
            if lines:
                inline.append((heading, lines))
        for heading, lines in inline:
            content = self._read_inline(lines)
            if heading:
                self._add_heading(content)

    def _take_definitions(self, lines):
        """Reference definitions start a paragraph; return what follows them."""
        while lines:
            number, first = lines[0]
            found = DEFINITION.match(first)
            if not found or found[1].startswith("^"):
                break
            used, rest = 1, found[2]
            if not rest.strip() and len(lines) > 1:
                used, rest = 2, lines[1][1].strip()
            target = DEFINITION_TARGET.match(rest)
            if not target:
                break
            destination = target[1][1:-1] if target[1].startswith("<") else target[1]
            self.definitions.setdefault(label_key(found[1]), destination)
            self.links.append((number, unescape(destination)))
            lines = lines[used:]
        return lines

    def _add_heading(self, content):
        kept = "".join(
            c
            for c in content.strip().lower()
            if c in " -" or unicodedata.category(c)[0] in "LM"
            or unicodedata.category(c) in ("Nd", "Pc")
        )
        slug = kept.replace(" ", "-")
        anchor = slug
        while anchor in self._slugs:
            self._slugs[slug] += 1
            anchor = f"{slug}-{self._slugs[slug]}"
        self._slugs[anchor] = 0
        self.anchors.add(anchor)

    def _read_inline(self, lines):
        """Record the links of one block; return its text without markup."""
        text = "\n".join(line for _, line in lines)
        starts, offset = [], 0
        for _, line in lines:
            starts.append(offset)
            offset += len(line) + 1

        def line_of(position):
            return lines[bisect.bisect_right(starts, position) - 1][0]

        # Each piece is (is_plain, string). Only plain pieces can hold emphasis.
        pieces = []
        openers = []  # (index of the piece, start of the link text, is_image)
        position = 0
        while position < len(text):
            character = text[position]
            if BARE_URL.match(text, position):
                url = trim_url(BARE_URL.match(text, position)[0])
                self.links.append((line_of(position), url))
                pieces.append((False, url))
                position += len(url)
            elif character == "\\" and ESCAPED.match(text, position):
                pieces.append((False, text[position + 1]))
                position += 2
            elif character == "`":
                run = len(text) - position - len(text[position:].lstrip("`"))
                end = re.compile(rf"(?<!`)`{{{run}}}(?!`)").search(text, position + run)
                if end:
                    code = text[position + run : end.start()].replace("\n", " ")
                    if code.startswith(" ") and code.endswith(" ") and code.strip():
                        code = code[1:-1]
                    pieces.append((False, code))
                    position = end.end()
                else:
                    pieces.append((False, "`" * run))
                    position += run
            elif text.startswith("<!--", position) and text.find("-->", position + 2) >= 0:
                position = text.find("-->", position + 2) + 3
            elif character == "<" and AUTOLINK.match(text, position):
                found = AUTOLINK.match(text, position)
                self.links.append((line_of(position), found[1]))
                pieces.append((False, found[1]))
                position = found.end()
            elif character == "<" and TAG.match(text, position):
                found = TAG.match(text, position)
                self._read_tag(line_of(position), found[1].lower(), found[2])
                position = found.end()
            elif text.startswith("![", position):
                openers.append((len(pieces), position + 2, True))
                pieces.append((True, "!["))
                position += 2
            elif character == "[":
                openers.append((len(pieces), position + 1, False))
                pieces.append((True, "["))
                position += 1
            elif character == "]" and openers:
                index, start, is_image = openers.pop()
                end = self._close_bracket(text, start, position, line_of)
                if end is None:
                    pieces.append((True, "]"))
                    position += 1
                    continue
                if is_image:
                    del pieces[index:]  # the alternative text is not in an anchor
                else:
                    del pieces[index]
                position = end
            else:
                pieces.append((True, character))
                position += 1
        return text_content(pieces)

    def _close_bracket(self, text, start, close, line_of):
        """`text[start:close]` was in brackets. Return where the link ends, or
        None if this is no link."""
        after = close + 1
        if text.startswith("(", after):
            found = inline_target(text, after + 1)
            if found:
                target, end = found
                self.links.append((line_of(close), unescape(target)))
                return end
        second = SECOND_BRACKET.match(text, after)
        if second:
            label = second[1] or text[start:close]
            if label_key(label) in self.definitions:
                return second.end()
            if label.strip() and not label.startswith("^"):
                self.undefined.append((line_of(close), " ".join(label.split())))
            return None
        return after if label_key(text[start:close]) in self.definitions else None

    def _read_tag(self, line, name, attributes):
        for found in ATTRIBUTE_VALUE.finditer(attributes):
            key = found[1].lower()
            value = html.unescape(next(v for v in found.groups()[1:] if v is not None))
            if name == "a" and key in ("id", "name"):
                self.anchors.add(value)
            elif (name, key) in (("a", "href"), ("img", "src")):
                self.links.append((line, value.strip()))


def read_blocks(text):
    """Yield (is_heading, [(line number, text)]) for the parts of a document
    that hold inline markup. Code blocks and comment blocks are left out."""
    lines = text.lstrip("\ufeff").split("\n")
    first = 0
    if lines and lines[0].rstrip() == "---":  # front matter
        first = next((n + 1 for n in range(1, len(lines)) if lines[n].rstrip() == "---"), 0)

    containers = []  # "quote", or the width of a list item
    paragraph = []
    fence = comment = None  # (end marker, number of containers around it)
    table = False

    def flush():
        if paragraph:
            yield False, list(paragraph)
            paragraph.clear()

    for number, line in enumerate(lines[first:], first + 1):
        line = line.rstrip("\r").expandtabs(4)
        position = matched = 0
        for container in containers:
            if container == "quote":
                quote = QUOTE.match(line, position)
                if not quote:
                    break
                position = quote.end()
            elif not line[position:].strip():
                pass
            elif line[position : position + container].isspace():
                position += container
            else:
                break
            matched += 1
        rest = line[position:]
        if fence and matched < fence[1]:
            fence = None
        if comment and matched < comment[1]:
            comment = None
        if matched < len(containers):
            lazy = paragraph and rest.strip() and not starts_block(rest)
            if not lazy:
                yield from flush()
                table = False
                del containers[matched:]

        if fence:
            marker = fence[0]
            closing = rest.strip()
            indent = len(rest) - len(rest.lstrip(" "))
            if indent < 4 and closing.startswith(marker) and not closing.strip(marker[0]):
                fence = None
            continue
        if comment:
            end = rest.find("-->")
            if end < 0:
                continue
            rest, comment = rest[end + 3 :].lstrip(), None

        while True:
            quote = QUOTE.match(rest)
            item = None if THEMATIC_BREAK.match(rest) else LIST_ITEM.match(rest)
            # An empty item, or a number other than 1, cannot end a paragraph.
            if item and paragraph:
                number_marker = item[2][0].isdigit() and item[2][:-1] != "1"
                if number_marker or not rest[item.end() :].strip():
                    item = None
            if not quote and not item:
                break
            yield from flush()
            table = False
            if quote:
                containers.append("quote")
                rest = rest[quote.end() :]
            else:
                spaces = len(item[3])
                width = len(item[1]) + len(item[2]) + (spaces if 1 <= spaces <= 4 else 1)
                containers.append(width)
                rest = rest[width:]

        if not rest.strip():
            yield from flush()
            table = False
            continue
        if rest.startswith("    ") and not paragraph:
            continue  # indented code
        opening = FENCE.match(rest)
        if opening:
            yield from flush()
            table = False
            fence = opening[1], len(containers)
            continue
        if rest.lstrip().startswith("<!--") and "-->" not in rest:
            yield from flush()
            comment = "-->", len(containers)
            continue
        heading = ATX_HEADING.match(rest)
        if heading:
            yield from flush()
            table = False
            content = re.sub(r"(?:^|[ \t]+)#+[ \t]*$", "", rest[heading.end() :])
            yield True, [(number, content)]
        elif paragraph and SETEXT_UNDERLINE.match(rest) and matched == len(containers):
            yield True, list(paragraph)
            paragraph.clear()
        elif THEMATIC_BREAK.match(rest):
            yield from flush()
        elif paragraph and "|" in rest and TABLE_DELIMITER.match(rest):
            yield from flush()
            table = True
        elif table or rest.lstrip().startswith("|"):
            # A code span cannot reach from one row of a table into the next.
            yield from flush()
            yield False, [(number, rest)]
        else:
            paragraph.append((number, rest))
    yield from flush()


def starts_block(line):
    """Whether the line ends a paragraph of a list item or of a quote."""
    return any(p.match(line) for p in (QUOTE, LIST_ITEM, FENCE, ATX_HEADING, THEMATIC_BREAK))


def inline_target(text, position):
    """Read `target "title")` from `position`, the character after the `(`.
    Return (target, end), or None."""

    def skip_space(at):
        return re.compile(r"\s*").match(text, at).end()

    position = skip_space(position)
    if text.startswith("<", position):
        found = re.compile(r"<((?:\\.|[^<>\n\\])*)>").match(text, position)
        if not found:
            return None
        target, position = found[1], found.end()
    else:
        start, depth = position, 0
        while position < len(text) and not text[position].isspace():
            if text[position] == "\\":
                position += 1
            elif text[position] == "(":
                depth += 1
            elif text[position] == ")":
                if not depth:
                    break
                depth -= 1
            position += 1
        target = text[start:position]
    after = skip_space(position)
    if after > position:
        title = re.compile(TITLE).match(text, after)
        if title:
            after = skip_space(title.end())
    return (target, after + 1) if text.startswith(")", after) else None


def text_content(pieces):
    """The text of a heading: emphasis markers around words are removed, but
    not underscores inside a word or in code."""
    literals = []
    joined = ""
    for plain, string in pieces:
        if plain:
            joined += string
        else:
            joined += f"\ue000{len(literals)}\ue001"
            literals.append(string)
    joined = html.unescape(joined)
    emphasis = re.compile(r"(?<!\w)(_{1,3})(?=[^\s_])(.+?)(?<=[^\s_])\1(?!\w)", re.S)
    joined = emphasis.sub(r"\2", joined)
    return re.sub("\ue000(\\d+)\ue001", lambda found: literals[int(found[1])], joined)


def label_key(label):
    return " ".join(label.split()).casefold()


def unescape(target):
    return html.unescape(ESCAPED.sub(r"\1", target))


def trim_url(url):
    """Punctuation after a URL in running text is not part of it."""
    while url and (url[-1] in "?!.,:;*_~" or url[-1] == ")" and url.count(")") > url.count("(")):
        url = url[:-1]
    return url


class Unusable(Exception):
    """The directory cannot be checked."""


def git(root, *arguments):
    """Return the output of one git command in the directory `root`."""
    try:
        result = subprocess.run(["git", "-C", str(root), *arguments], capture_output=True)
    except FileNotFoundError:
        raise Unusable("git is not installed or not in PATH") from None
    if result.returncode:
        reason = result.stderr.decode("utf-8", "replace").strip().partition("\n")[0]
        raise Unusable(f"git cannot read `{root}`: {reason}")
    return result.stdout.decode("utf-8", "surrogateescape")


def directories_of(files):
    """The directories that hold the files, with "" for the top."""
    found = {""}
    for path in files:
        parts = path.split("/")[:-1]
        found.update("/".join(parts[: n + 1]) for n in range(len(parts)))
    return found


def is_document(path):
    return path.lower().endswith(".md") and not SKIPPED_DIRECTORIES & set(path.split("/")[:-1])


class Repository:
    def __init__(self, root):
        self.root = root
        top = git(root, "rev-parse", "--show-toplevel").removesuffix("\n")
        if not os.path.samefile(top, root):
            raise Unusable(f"`{root}` is not the top of its working tree, which is `{top}`")

        def listed(*options):
            return {path for path in git(root, "ls-files", "-z", *options).split("\0") if path}

        tracked = listed()
        self.files = tracked - listed("--deleted")
        self.directories = directories_of(self.files)
        # Tracked files and directories that the working tree does not have.
        self.missing = (tracked | directories_of(tracked)) - self.files - self.directories
        self.untracked = sorted(filter(is_document, listed("--others", "--exclude-standard")))
        self.any_case = {}
        for path in sorted(self.files | self.directories):
            self.any_case.setdefault(path.casefold(), path)
        self._documents = {}

    def documents(self):
        return sorted(filter(is_document, self.files))

    def document(self, path):
        if path not in self._documents:
            text = (self.root / path).read_text(encoding="utf-8", errors="replace")
            self._documents[path] = Document(text)
        return self._documents[path]

    def check(self, source, target):
        """Return (checked, problem) for one link of the file `source`."""
        own = OWN_URL.match(target)
        if own:
            address, _, fragment = target[own.end() :].partition("#")
            address, _, query = address.partition("?")
            branch, _, path = address.partition("/")
            if COMMIT.fullmatch(branch):
                return False, None  # a commit does not change with the checkout
            path = posixpath.normpath(unquote(path).strip("/") or ".")
            path = "" if path == "." else path
            return True, self._check_path(target, path, fragment if not query else "", False)
        if SCHEME.match(target) or target.startswith("//"):
            return False, None
        address, _, fragment = target.partition("#")
        address, _, query = address.partition("?")
        address = unquote(address)
        if not address:
            return True, self._check_anchor(target, source, fragment)
        base = "" if address.startswith("/") else posixpath.dirname(source)
        path = posixpath.normpath(posixpath.join(base, address.lstrip("/")) or ".")
        if path == ".." or path.startswith("../"):
            return True, f"link `{target}` leaves the repository"
        path = "" if path == "." else path
        directory_only = address.endswith("/")
        return True, self._check_path(target, path, fragment if not query else "", directory_only)

    def _check_path(self, target, path, fragment, directory_only):
        if path in self.files:
            if directory_only:
                return f"link `{target}`: `{path}` is a file, not a directory"
            return self._check_anchor(target, path, fragment)
        if path in self.directories:
            readme = posixpath.join(path, "README.md")
            if fragment and readme not in self.files:
                return f"link `{target}`: `{path}` has no README.md that could hold the anchor"
            return self._check_anchor(target, readme, fragment)
        if path in self.missing:
            return f"link `{target}`: `{path}` is tracked but missing from the working tree"
        other = self.any_case.get(path.casefold())
        if other is not None:
            return f"link `{target}`: `{path}` differs in upper and lower case from `{other}`"
        return f"link `{target}`: `{path}` is not a tracked file or directory"

    def _check_anchor(self, target, path, fragment):
        if not fragment or not path.lower().endswith(".md"):
            return None
        if unquote(fragment) in self.document(path).anchors:
            return None
        return f"link `{target}`: `{path}` has no anchor `#{unquote(fragment)}`"


def run(repository):
    """Return (problems, files, links checked, links to other sites)."""
    problems = set()
    checked = external = 0
    files = repository.documents()
    for path in files:
        try:
            document = repository.document(path)
        except OSError as error:
            problems.add((path, 0, f"cannot be read: {error.strerror}"))
            continue
        for line, target in document.links:
            try:
                is_local, problem = repository.check(path, target)
            except OSError as error:  # the file that should hold the anchor
                other = os.path.relpath(error.filename, repository.root)
                is_local = True
                problem = f"link `{target}`: `{other}` cannot be read: {error.strerror}"
            checked += is_local
            external += not is_local
            if problem:
                problems.add((path, line, problem))
        for line, label in document.undefined:
            checked += 1
            problems.add((path, line, f"reference `[{label}]` is not defined"))
    return sorted(problems), len(files), checked, external


def main(arguments):
    if "-h" in arguments or "--help" in arguments:
        print(__doc__.strip())
        return 0
    if len(arguments) > 1 or any(argument.startswith("-") for argument in arguments):
        print("usage: check-links.py [directory]", file=sys.stderr)
        return 2
    root = Path(arguments[0]) if arguments else Path(__file__).resolve().parents[1]
    try:
        repository = Repository(root)
    except Unusable as error:
        print(f"check-links.py: {error}", file=sys.stderr)
        return 2
    for path in repository.untracked:
        print(f"{path}: not read, because git does not track it (git add)", file=sys.stderr)
    problems, files, checked, external = run(repository)
    for path, line, message in problems:
        print(f"{path}:{line}: {message}")
    if not checked + external:
        print("no link found: the documents or this script are broken")
    print(f"{files} files, {checked} links checked, {external} links to other places not checked")
    return 1 if problems or not checked + external else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
