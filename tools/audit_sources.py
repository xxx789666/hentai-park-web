r"""Read-only, offline inventory of plugin scripts. No plugin is ever executed.

This is text analysis, not a JavaScript engine. A small tokenizer separates
comments, strings, templates and regular expressions; literal values are resolved
only when the script spells them out. The result is a list of places a reviewer has
to look at. It is not a verdict, and an empty list does not prove that a script lacks
the behaviour. The tool prefers reporting too much over missing something.

What it cannot see:
- addresses, header names or store keys that only exist at run time: values a site
  returns, values read from settings or the store, joined arrays, replaced or sliced
  strings, character codes, decrypted or Base64 text. Only literal concatenation,
  template literals and uniquely named constants are folded. Where a request address
  cannot be resolved it is reported as dynamic instead of being guessed;
- data flow across functions. A credential is linked to a request, store, log or
  error only when its name appears inside that call, inside one local object that the
  call sends, or inside a call to a function of the same script that sends requests.
  Passing it through a differently named variable, or through a value returned by
  another function, still hides it. Functions are matched by name, so two with the
  same name are one;
- dynamic code reached without any of the searched names, for example a constructor
  looked up through a computed key on an ordinary object. Computed calls on "this" and
  computed access to global objects are listed for that reason;
- what a request does on the site. An operation name, such as one that follows an account, is
  ordinary text here, and so is the moment a method is called by the host;
- what happens after a script has waited. Requests that start-up, changed settings or a timer callback
  reach are listed by function name; a request sent after awaiting a timer is not linked to it;
- a credential in an address whose parameter and value both carry ordinary names;
- whether a declared domain belongs to the site. Names that differ from the homepage's are listed;
- whether a form or link taken from a page is the one the user meant. Requests that can change
  something on the site are listed with their readOnly mark, also when a helper sends them, but
  the mark is the script's own claim and the target may be text that other users wrote;
- requests sent by a helper under another name. Direct calls, renamed aliases,
  destructuring from this or from another named object, storing this.http or
  name.http in a variable and then calling a method, and bracket keys that fold to a
  known name are listed as requests. A named object other than this that then calls
  .http.get, .post, .text, .json or .request is listed for inspection, with the
  method, whether a body is present and whether a credential name appears; the tool
  does not prove that the object is the plugin. A computed key that is only known at
  run time, a helper that receives the HTTP object as an argument, or an alias built
  through a returned value or a computed property, can still hide a call; those
  computed keys are listed for inspection;
- a response object's .json() is not a request. A name is treated as this.http only
  when the whole right-hand side is this.http, not this.http.ensureOk(...) or another
  call;
- Array.from({length: N}, ...) is folded only when N is a small integer and the
  mapper is a concatenation of literals and the index. Other generated lists stay
  unresolved;
- a helper whose request address is its own parameter is resolved only when every
  call site of that helper passes an address the tool can fold. Otherwise the
  helper's request stays unknown;
- a hostPattern that uses a numeric serial such as [0-9] is listed. The tool does
  not decide whether the script uses that pattern to choose a request target;
- Park.url.parse called with an allow list that is read from the checked address, such
  as [url.hostname], is listed, because every public host passes it. Requests in the
  same function and in other functions are both named when the target is not a fixed
  origin. "host_check": "possible" on a request does not tell such a list from a real
  one. A host check in one function and a request of a differently named value in
  another can still be missed;
- a pagination cursor that is stored from a response URL and later requested is
  listed when the cursor name is visible. A cursor rebuilt from pieces, or passed
  through a differently named field, can still hide the later request;
- a host whose subdomain is assembled from a variable is listed. The tool does not
  decide who controls that subdomain;
- a credential that is copied through several differently named variables or through a
  value returned by another function. One local object literal is followed;
- what the runtime or the host does with a returned address: images, media, chat,
  web pages and external links are opened outside the script;
- a slash after a closing bracket is read as division. A regular expression in that
  position can confuse the tokenizer. Searches for dynamic code and addresses are
  therefore repeated over the raw text, and unbalanced brackets are reported;
- compressed bundles. Their names and structure are gone, so they are marked as not
  reviewable by text analysis. Their readable counterpart is analysed separately, but
  nothing here proves that the two match.

Standard output only ever shows counts and file names. Matched text, which can hold
addresses or keys, goes to the output file. Literals that look like a hardcoded key
are recorded by position and length, never by value.
"""

import argparse
import bisect
import csv
import hashlib
import json
import os
import re
import secrets as token_source
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "assets/sources"
LEDGER = ROOT / "docs/ios-private/sources.csv"
TOOLS = ROOT / "tools"
DEFAULT_OUT = ROOT / "test/p1-sources/audit.json"
SCHEMA = 1
MAX_SCRIPT_BYTES = 1_048_576
PLAIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HTTP_OBJECTS = {"http", "chatHttp"}
HTTP_CALLS = {"request", "get", "post", "text", "json"}
STORE_OBJECTS = {"store", "cookies"}
STORE_CALLS = {"get", "set", "clear", "all", "flush"}
LITERAL_MARKERS = {"__CATALOG_START__", "__CATALOG_END__"}

# --- tokenizer ------------------------------------------------------------------

ESCAPED_NAME = r"\\u(?:[0-9a-fA-F]{4}|\{[0-9a-fA-F]+\})"
TOKEN = re.compile(
    r"(?P<space>\s+)"
    r"|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)"
    r"|(?P<str>'(?:[^'\\\n]|\\[\s\S])*'|\"(?:[^\"\\\n]|\\[\s\S])*\")"
    r"|(?P<num>0[xXbBoO][0-9a-fA-F_]+n?|\d[\d_]*(?:\.\d*)?(?:[eE][+-]?\d+)?n?|\.\d+(?:[eE][+-]?\d+)?)"
    r"|(?P<name>#?(?:[A-Za-z_$\u0080-\uffff]|" + ESCAPED_NAME + r")(?:[\w$\u0080-\uffff]|" + ESCAPED_NAME + r")*)"
    r"|(?P<punct>=>|\.\.\.|\?\.(?!\d)|\?\?=?|[=!]==?|[<>]=?|&&=?|\|\|=?|\*\*=?|\+\+|--|[-+*/%&|^]=|.)"
)
REGEX = re.compile(r"/(?:[^/\\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+/[a-z]*")
BEFORE_REGEX = {"return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else",
                "do", "instanceof", "yield", "await"}
OPEN = {"(": ")", "[": "]", "{": "}"}


class Token:
    __slots__ = ("kind", "text", "start", "value")

    def __init__(self, kind, text, start, value=None):
        self.kind, self.text, self.start, self.value = kind, text, start, value


def unescape(body: str) -> str:
    """Decode the escape sequences of a JavaScript string or template."""
    simple = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}

    def one(match):
        code = match.group(1)
        if code[0] == "x" and len(code) == 3:
            return chr(int(code[1:], 16))
        if code[0] == "u" and len(code) > 1:
            point = int(code.strip("u{}"), 16)
            return chr(point) if point < 0x110000 else "\ufffd"
        return simple.get(code, code)

    return re.sub(r"\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|[\s\S])", one, body)


def tokenize(text: str):
    """Return tokens without white space, and the comments on their own."""
    tokens, comments, stack = [], [], []
    pos, size = 0, len(text)

    def template(start, opening):
        """Read template text up to the closing back quote or the next substitution."""
        index = start
        while index < size:
            char = text[index]
            if char == "\\":
                index += 2
            elif char == "`":
                tokens.append(Token("tail" if not opening else "str", text[start - 1:index + 1], start - 1,
                                    unescape(text[start:index])))
                return index + 1
            elif text.startswith("${", index):
                tokens.append(Token("head" if opening else "middle", text[start - 1:index + 2], start - 1,
                                    unescape(text[start:index])))
                stack.append("${")
                return index + 2
            else:
                index += 1
        tokens.append(Token("broken", text[start - 1:start + 1], start - 1))
        return size

    while pos < size:
        char = text[pos]
        if char == "`":
            pos = template(pos + 1, True)
            continue
        if char == "}" and stack and stack[-1] == "${":
            stack.pop()
            pos = template(pos + 1, False)
            continue
        if char == "/" and text[pos + 1:pos + 2] not in {"/", "*"}:
            last = tokens[-1] if tokens else None
            if last is None or (last.kind == "punct" and last.text not in {")", "]", "}"}) \
                    or last.kind in {"head", "middle"} or (last.kind == "name" and last.text in BEFORE_REGEX):
                match = REGEX.match(text, pos)
                if match:
                    tokens.append(Token("regex", match.group(), pos))
                    pos = match.end()
                    continue
        match = TOKEN.match(text, pos)
        if match is None:
            tokens.append(Token("broken", char, pos))
            pos += 1
            continue
        kind, body = match.lastgroup, match.group()
        if kind == "comment":
            comments.append(Token(kind, body, pos, body))
        elif kind == "str":
            tokens.append(Token(kind, body, pos, unescape(body[1:-1])))
        elif kind == "name":
            tokens.append(Token(kind, unescape(body) if "\\" in body else body, pos))
        elif kind != "space":
            if body in OPEN:
                stack.append(body)
            elif body in OPEN.values() and stack and OPEN.get(stack[-1]) == body:
                stack.pop()
            elif body in {"'", '"', "\\"}:
                kind = "broken"
            tokens.append(Token(kind, body, pos))
        pos = match.end()
    return tokens, comments


# --- names the searches look for ------------------------------------------------

SENSITIVE = re.compile(r"pass(?:word|wd|phrase)?$|pwd|secret|token|credential|cookie|session|"
                       r"auth(?!or(?!iz))|bearer|signature|api_?key|csrf|xsrf|otp$|captcha|modhash|pass[-_]?hash", re.I)
CREDENTIAL_HEADER = re.compile(
    r"^(?:proxy-)?authorization$|^cookie2?$|^x-.*(?:auth|token|key|sign|session|csrf|xsrf|modhash|secret|device|uuid|client|id)"
    r"|(?:^|[-_])(?:api[-_]?key|access[-_]?token|csrf[-_]?token|token|signature|uuid)$"
    r"|-(?:session|client|device)-(?:id|check)$", re.I)
SECRET_NAME = re.compile(r"(?:api|app|access|client|auth|aes|hmac|sign|private|public)[-_]?(?:key|secret|token|id)$"
                         r"|^(?:key|iv|salt|secret|token)$|(?:secret|token|password|passwd|bearer)$", re.I)
GLOBALS = {"globalThis", "window", "self", "global", "top", "parent", "frames", "document", "Park"}
TLDS = set("""com net org io tv cc me xyz top fun biz info app dev club live site online vip pro one la to ws co
jp cn tw hk kr us uk de fr ru eu sx cx in is it nl se no fi pl cz at ch be es pt gr tr ua ro hu bg ai gg im moe
icu cam cloud space store link page wiki porn sex xxx adult video pics photos gallery art blog world today life
plus zone red pink ink run work works media news network team tech pub la li lol bar buzz click icu su st so sh
ph ph id my sg th vn au nz ca mx br ar cl pe ee lv lt by kz am ge az il ae sa ir iq onion cfd sbs rest bond hair
quest mom lat skin makeup beauty boats homes autos yachts""".split())
NOT_HOST = {"html", "htm", "js", "mjs", "css", "json", "xml", "png", "jpg", "jpeg", "webp", "gif", "svg", "ico",
            "mp4", "m3u8", "ts", "mp3", "php", "aspx", "asp", "txt", "zip", "vtt", "srt", "lrc"}
URL = re.compile(r"(?P<scheme>[a-z][a-z0-9+.\-]{1,30}\??|\$\{…\}):(?:\\?/){2}(?P<host>(?:\$\{…\}|[^/\s'\"`<>?#\\,;|(){}$])*)",
                 re.I)
HOST = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z0-9-]{2,}$|\[[0-9a-f:.]+\]$", re.I)
RELATIVE = re.compile(r"(?:^|[\s\"'(=,])\\?/\\?/(?P<host>(?:[a-z0-9-]+\.)+[a-z]{2,})(?=$|[/:?#\"'\s)\\])", re.I)
BARE = re.compile(r"(?<![\w.@$%/\\-])(?P<host>(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24})(?![\w(-])", re.I)
SCHEME_ONLY = re.compile(r"(?<![\w-])(magnet|javascript|data|blob|ftp|file|intent|tg|thunder|ed2k|wss?|https?)(?=:)", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.])")
IPV6 = re.compile(r"(?<![\w:.])(?:[0-9a-f]{1,4}:){1,7}(?::|(?::?[0-9a-f]{1,4}){1,7})(?![\w:])|(?<![\w:.])::[0-9a-f]{1,4}(?![\w:])",
                  re.I)
ENCODED = re.compile(r"[A-Za-z0-9+/_-]{80,}={0,2}")
HEXADECIMAL = re.compile(r"(?:0x)?[0-9a-fA-F]{48,}")
ESCAPE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]+\}|[0-7]{2,3})")
# Invisible characters and direction overrides can make code read differently from what runs.
HIDDEN = re.compile(r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff"
                    r"\uffa0\U000e0000-\U000e01ef]")
DYNAMIC_RAW = {
    "eval": re.compile(r"(?<![\w$])eval(?![\w$])"),
    "function_constructor": re.compile(r"(?<![\w$])(?:Async|Generator|AsyncGenerator)?Function(?![\w$])"),
    "constructor": re.compile(r"(?<![\w$])constructor(?![\w$])"),
    "dynamic_import": re.compile(r"(?<![\w$.])(?:import\s*\(|importScripts(?![\w$])|require\s*\()"),
    "webassembly": re.compile(r"(?<![\w$])WebAssembly(?![\w$])"),
    "worker": re.compile(r"(?<![\w$])(?:Shared|Service)?Worker(?![\w$])"),
}
FIELDS = ("key", "name", "version", "minAppVersion", "type", "category", "reverseSearchCategory", "homepage", "domains",
          "network", "media", "imageNetwork", "imageHeaders", "imageDecrypt", "settings", "linkPatterns", "chat")
METHODS = {"feed", "search", "searchSuggestions", "interaction", "related", "resolveLink", "random", "detail", "chapter",
           "resolveImage", "thumbnails", "videos", "textChapter", "onlineGame", "gameResources", "resolveGameResource",
           "comments", "resolveContentLink", "searchLink", "liveChat", "liveChatEvent", "reverseSearch", "reverseSearchMore",
           "reverseSearchResult", "favorites", "favoriteFolders", "filterOptions", "ranking", "rankingOptions",
           "metadataSearch", "metadataDetail", "metadataMagnets", "tavernAsset", "voiceDirectory", "voiceResource",
           "webVideo", "init", "onSettingsChanged"}
BODY_KEYS = ("json", "form", "body", "bodyBase64", "multipart")
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
EXIT_LOOKUP = re.compile(r"(?:^|/)cdn-cgi/trace|\b(?:ipify\.org|ipinfo\.io|ip-api\.com|ipapi\.co|ifconfig\.(?:me|co)|icanhazip\.com)\b", re.I)
HOLE = "${…}"


class Script:
    """One script with its tokens, brackets and resolvable constants."""

    def __init__(self, text: str):
        self.text = text
        self.tokens, self.comments = tokenize(text)
        self.lines = [0] + [m.end() for m in re.finditer("\n", text)]
        self.match, self.parent, self.balanced = self._brackets()
        self.register = self._register()
        self.props = self.object(self.register) if self.register is not None else []
        self.constants = self._constants()
        self.functions = self._functions()

    def line(self, index: int) -> int:
        return self.at(self.tokens[index].start)

    def at(self, offset: int) -> int:
        return bisect.bisect_right(self.lines, offset)

    def is_punct(self, index, *texts):
        return 0 <= index < len(self.tokens) and self.tokens[index].kind == "punct" and self.tokens[index].text in texts

    def is_name(self, index, *texts):
        return 0 <= index < len(self.tokens) and self.tokens[index].kind == "name" \
            and (not texts or self.tokens[index].text in texts)

    def _brackets(self):
        match, parent, stack, balanced = {}, {}, [], True
        for index, token in enumerate(self.tokens):
            closing = token.kind in {"middle", "tail"} or (token.kind == "punct" and token.text in OPEN.values())
            if closing:
                wanted = {"head", "middle"} if token.kind in {"middle", "tail"} else \
                    {k for k, v in OPEN.items() if v == token.text}
                top = self.tokens[stack[-1]] if stack else None
                if top is not None and (top.kind if token.kind in {"middle", "tail"} else top.text) in wanted:
                    match[stack.pop()] = index
                else:
                    balanced = False
            parent[index] = stack[-1] if stack else None
            if token.kind in {"head", "middle"} or (token.kind == "punct" and token.text in OPEN):
                stack.append(index)
            if token.kind == "broken":
                balanced = False
        return match, parent, balanced and not stack

    def end(self, index):
        return self.match.get(index, len(self.tokens) - 1)

    def split(self, start, stop):
        """Split a bracket's content at its top-level commas."""
        parts, begin, index = [], start, start
        while index < stop:
            if index in self.match:
                index = self.match[index]
                continue
            if self.is_punct(index, ","):
                parts.append((begin, index))
                begin = index + 1
            index += 1
        if begin < stop:
            parts.append((begin, stop))
        return parts

    def object(self, index):
        """List the properties of the object literal that opens at this token."""
        rows = []
        for start, stop in self.split(index + 1, self.end(index)):
            row = {"name": None, "kind": "value", "start": start, "stop": stop, "at": start}
            cursor = start
            if self.is_punct(cursor, "..."):
                row.update(kind="spread", start=cursor + 1)
                rows.append(row)
                continue
            while self.is_name(cursor, "async", "get", "set", "static") and cursor + 1 < stop \
                    and not self.is_punct(cursor + 1, ":", "(", ","):
                cursor += 1
            if self.is_punct(cursor, "*"):
                cursor += 1
            if self.is_punct(cursor, "["):
                row["name"], after = "[computed]", self.end(cursor) + 1
            else:
                token = self.tokens[cursor]
                row["name"], after = (token.value if token.kind == "str" else token.text), cursor + 1
            if self.is_punct(after, ":") and after < stop:
                row["start"] = after + 1
            elif self.is_punct(after, "(") and after < stop:
                row.update(kind="method", start=after)
            else:
                row.update(kind="shorthand", start=cursor)
            rows.append(row)
        return rows

    def _register(self):
        for index in range(len(self.tokens) - 4):
            if self.is_name(index, "Park") and self.is_punct(index + 1, ".") and self.is_name(index + 2, "register") \
                    and self.is_punct(index + 3, "(") and self.is_punct(index + 4, "{"):
                return index + 4
        return None

    def _constants(self):
        """Constants that are declared once. A name declared twice is left unresolved."""
        found, seen = {}, Counter()
        for index in range(len(self.tokens) - 3):
            if self.is_name(index, "const", "let", "var") and self.tokens[index + 1].kind == "name":
                cursor = index + 1
                while True:
                    name = self.tokens[cursor].text if cursor < len(self.tokens) else ""
                    seen[name] += 1
                    if not self.is_punct(cursor + 1, "="):
                        break
                    stop = self.expression(cursor + 2)
                    if self.tokens[index].text == "const":
                        found[name] = (cursor + 2, stop)
                    if not self.is_punct(stop, ",") or not self.is_name(stop + 1):
                        break
                    cursor = stop + 1
            elif self.is_name(index, "function") and self.is_name(index + 1):
                seen[self.tokens[index + 1].text] += 1
        return {name: span for name, span in found.items() if seen[name] == 1}

    def expression(self, index):
        """First token after the expression that starts here."""
        while index < len(self.tokens):
            if index in self.match:
                index = self.match[index] + 1
                continue
            token = self.tokens[index]
            if token.kind == "punct" and token.text in {",", ";", ")", "]", "}"} or token.kind in {"middle", "tail"}:
                break
            previous = self.tokens[index - 1]
            if token.kind == "name" and previous.kind not in {"punct", "head", "middle"} \
                    and previous.text not in BEFORE_REGEX | {"async", "function", "class"} \
                    and token.text not in {"in", "of", "instanceof"}:
                break
            index += 1
        return index

    def _functions(self):
        """Spans of named functions and methods, used to name the place of a finding."""
        spans = []
        for index, token in enumerate(self.tokens):
            if token.kind != "name":
                continue
            if token.text == "function":
                cursor = index + 1 + self.is_punct(index + 1, "*")
                if self.is_name(cursor) and self.is_punct(cursor + 1, "("):
                    spans.append((index, self.end(self.end(cursor + 1) + 1), self.tokens[cursor].text))
            elif self.is_punct(index + 1, "(") and index + 1 in self.match and self.is_punct(self.end(index + 1) + 1, "{") \
                    and token.text not in {"if", "for", "while", "switch", "catch", "function", "with"} \
                    and not self.is_punct(index - 1, ".", "?."):
                spans.append((index, self.end(self.end(index + 1) + 1), token.text))
            elif self.is_punct(index + 1, "=", ":"):
                cursor = index + 2 + self.is_name(index + 2, "async")
                arrow = self.end(cursor) + 1 if self.is_punct(cursor, "(") else cursor + 1
                if self.is_punct(arrow, "=>"):
                    stop = self.end(arrow + 1) if self.is_punct(arrow + 1, "{") else self.expression(arrow + 1)
                    spans.append((index, stop, token.text))
                elif self.is_name(cursor, "function"):
                    body = next((i for i in range(cursor, min(cursor + 4, len(self.tokens))) if self.is_punct(i, "(")), None)
                    if body is not None:
                        spans.append((index, self.end(self.end(body) + 1), token.text))
        return sorted(spans, key=lambda span: span[1] - span[0])

    def inside(self, index):
        for start, stop, name in self.functions:
            if start <= index <= stop:
                return name
        return ""

    def senders(self, requests):
        """Names of functions that send a request themselves or call one that does."""
        found = {name for at in requests for start, stop, name in self.functions if start <= at <= stop}
        while True:
            more = {name for index, token in enumerate(self.tokens)
                    if token.kind == "name" and token.text in found and self.is_punct(index + 1, "(")
                    for start, stop, name in self.functions if start < index <= stop} - found
            if not more:
                return found
            found |= more

    def prop(self, name, rows=None):
        return next((row for row in (self.props if rows is None else rows) if row["name"] == name), None)

    def local_object(self, start, stop):
        """The object literal a constant of the same function stands for, or None."""
        if stop - start != 1 or not self.is_name(start):
            return None
        around = [span for span in self.functions if span[0] <= start <= span[1]]
        for index in range(start - 1, around[0][0] if around else 0, -1):
            if self.is_name(index, self.tokens[start].text) and self.is_name(index - 1, "const") \
                    and self.is_punct(index + 1, "=") and self.is_punct(index + 2, "{"):
                return index + 2, self.end(index + 2) + 1
        return None

    def marked(self, rows, name):
        """Whether the last word on a property is true. A spread that follows could replace it."""
        last = next((row for row in reversed(rows) if row["name"] == name or row["kind"] == "spread"), None)
        return last is not None and last["kind"] != "spread" and self.value(last["start"], last["stop"]) is True

    def source(self, start, stop, limit=160):
        if start >= stop:
            return ""
        last = self.tokens[stop - 1]
        body = " ".join(self.text[self.tokens[start].start:last.start + len(last.text)].split())
        return body if len(body) <= limit else body[:limit] + "…"

    # --- literal values ---------------------------------------------------------

    def value(self, start, stop, depth=0):
        """Resolve a literal expression. Anything else becomes {"$expr": source}."""
        unknown = {"$expr": self.source(start, stop)}
        if start >= stop or depth > 12:
            return unknown
        token = self.tokens[start]
        if stop - start == 1:
            if token.kind == "str":
                return token.value
            if token.kind == "num":
                try:
                    number = token.text.replace("_", "").rstrip("n")
                    return int(number, 0) if re.fullmatch(r"0[xXbBoO].+|0|[1-9]\d*", number) else float(number)
                except ValueError:
                    return unknown
            if token.kind == "name":
                if token.text in {"true", "false", "null", "undefined"}:
                    return {"true": True, "false": False}.get(token.text)
                if token.text in self.constants:
                    return self.value(*self.constants[token.text], depth + 1)
            return unknown
        if self.is_punct(start, "!") and stop - start == 2 and self.tokens[start + 1].text in {"0", "1"}:
            return self.tokens[start + 1].text == "0"
        if self.is_punct(start, "[") and self.end(start) == stop - 1:
            out = []
            for begin, end in self.split(start + 1, stop - 1):
                if self.is_punct(begin, "..."):
                    inner = self.value(begin + 1, end, depth + 1)
                    out.extend(inner if isinstance(inner, list) else [{"$spread": self.source(begin + 1, end)}])
                else:
                    out.append(self.value(begin, end, depth + 1))
            return out
        if self.is_punct(start, "{") and self.end(start) == stop - 1:
            out = {}
            for row in self.object(start):
                if row["kind"] == "spread":
                    inner = self.value(row["start"], row["stop"], depth + 1)
                    if isinstance(inner, dict) and "$expr" not in inner:
                        out.update(inner)
                    else:
                        out["$spread"] = self.source(row["start"], row["stop"])
                elif row["kind"] == "method":
                    out[row["name"]] = {"$method": True}
                else:
                    out[row["name"]] = self.value(row["start"], row["stop"], depth + 1)
            return out
        parts = self.text_parts(start, stop, depth)
        if parts is not None and all(isinstance(part, str) for part in parts):
            return "".join(parts)
        if token.kind == "name":
            found = self.member(start, stop, depth)
            if found is not None:
                return found
            found = self.array_from(start, stop, depth)
            if found is not None:
                return found
        return unknown

    def array_from(self, start, stop, depth):
        """Fold Array.from({length: N}, mapper) when N and the mapper stay literal."""
        if not (self.is_name(start, "Array") and self.is_punct(start + 1, ".") and self.is_name(start + 2, "from")
                and self.is_punct(start + 3, "(") and self.end(start + 3) == stop - 1):
            return None
        args = self.split(start + 4, stop - 1)
        if len(args) != 2 or not self.is_punct(args[0][0], "{"):
            return None
        length = None
        for row in self.object(args[0][0]):
            if row["name"] == "length":
                length = self.value(row["start"], row["stop"], depth + 1)
        if not isinstance(length, int) or not 0 <= length <= 64:
            return None
        mapper = self.arrow_mapper(*args[1])
        if mapper is None:
            return None
        index_name, body_start, body_stop = mapper
        out = []
        for number in range(length):
            piece = self.fold_index(body_start, body_stop, index_name, number, depth + 1)
            if not isinstance(piece, str):
                return None
            out.append(piece)
        return out

    def arrow_mapper(self, start, stop):
        """Return (index name, body start, body stop) for a simple arrow mapper."""
        cursor = start
        names = []
        if self.is_punct(cursor, "("):
            close = self.end(cursor)
            if close >= stop:
                return None
            for begin, end in self.split(cursor + 1, close):
                if end - begin != 1 or not self.is_name(begin):
                    return None
                names.append(self.tokens[begin].text)
            cursor = close + 1
        elif self.is_name(cursor):
            names.append(self.tokens[cursor].text)
            cursor += 1
        else:
            return None
        if not names or not self.is_punct(cursor, "=>"):
            return None
        index_name = names[1] if len(names) > 1 else names[0]
        body_start = cursor + 1
        if self.is_punct(body_start, "{"):
            return None
        return index_name, body_start, stop

    def fold_index(self, start, stop, index_name, number, depth):
        """Fold a concatenation that may use the mapper index as a number."""
        if start >= stop or depth > 12:
            return None
        if self.is_punct(start, "(") and self.end(start) == stop - 1:
            return self.fold_index(start + 1, stop - 1, index_name, number, depth + 1)
        if stop - start == 1:
            token = self.tokens[start]
            if token.kind == "str":
                return token.value
            if token.kind == "num":
                return token.text
            if token.kind == "name" and token.text == index_name:
                return str(number)
            return None
        operands, begin, index = [], start, start
        while index < stop:
            if index in self.match:
                index = self.match[index]
            elif self.is_punct(index, "+"):
                operands.append((begin, index))
                begin = index + 1
            elif self.tokens[index].kind == "punct" and self.tokens[index].text not in {"(", ")"}:
                return None
            index += 1
        operands.append((begin, stop))
        if len(operands) < 2:
            return None
        parts = []
        for begin, end in operands:
            piece = self.fold_index(begin, end, index_name, number, depth + 1)
            if piece is None:
                return None
            parts.append(piece)
        if all(re.fullmatch(r"-?\d+", part) for part in parts):
            return str(sum(int(part) for part in parts))
        return "".join(parts)

    def member(self, start, stop, depth):
        """Resolve constant.name and this.NAME chains."""
        cursor, current = start + 1, None
        if self.is_name(start, "this") and self.is_punct(start + 1, ".") and self.is_name(start + 2):
            row = self.prop(self.tokens[start + 2].text)
            if row is None or row["kind"] != "value":
                return None
            current, cursor = self.value(row["start"], row["stop"], depth + 1), start + 3
        elif self.tokens[start].text in self.constants:
            current = self.value(*self.constants[self.tokens[start].text], depth + 1)
        while cursor < stop:
            if not (self.is_punct(cursor, ".", "?.") and self.is_name(cursor + 1) and isinstance(current, dict)):
                return None
            current = current.get(self.tokens[cursor + 1].text)
            cursor += 2
        return None if isinstance(current, dict) and "$expr" in current else current

    def text_parts(self, start, stop, depth=0):
        """Split a concatenation or template into known text and holes (None). None if it is no text."""
        if start >= stop or depth > 12:
            return None
        operands, begin, index = [], start, start
        while index < stop:
            if index in self.match:
                index = self.match[index]
                if self.tokens[index].kind in {"middle"}:
                    continue
            elif self.is_punct(index, "+"):
                operands.append((begin, index))
                begin = index + 1
            elif self.tokens[index].kind == "punct" and self.tokens[index].text not in {".", "?.", ")", "]", "}"}:
                return None
            index += 1
        operands.append((begin, stop))
        if len(operands) == 1 and self.tokens[start].kind not in {"str", "head"}:
            return None
        parts = []
        for begin, end in operands:
            if begin >= end:
                return None
            token = self.tokens[begin]
            if token.kind == "head":
                index = begin
                while index < end and self.tokens[index].kind in {"head", "middle"}:
                    parts.append(self.tokens[index].value)
                    close = self.end(index)
                    inner = self.value(index + 1, close, depth + 1)
                    parts.append(str(inner) if isinstance(inner, (str, int)) else None)
                    index = close
                parts.append(self.tokens[index].value if index < end and self.tokens[index].kind == "tail" else None)
                if index != end - 1:
                    parts[-1:] = [None]
            elif end - begin == 1 and token.kind == "str":
                parts.append(token.value)
            elif end == begin + 1 and token.kind == "num":
                parts.append(token.text)
            else:
                inner = self.value(begin, end, depth + 1) if token.kind == "name" else None
                parts.append(inner if isinstance(inner, str) else None)
        return parts

    def pattern(self, start, stop):
        """An address or text with ${…} where a piece is only known at run time."""
        parts = self.text_parts(start, stop)
        if parts is None:
            value = self.value(start, stop)
            parts = [value if isinstance(value, str) else None]
        return re.sub(r"(?:\$\{…\})+", HOLE, "".join(HOLE if part is None else part for part in parts))


# --- facts ----------------------------------------------------------------------

def within(host: str, domains) -> bool:
    host = host.lower().rstrip(".")
    return any(isinstance(d, str) and d and (host == d.lower() or host.endswith("." + d.lower())) for d in domains)


def split_host(raw: str):
    """Strip user information and port from an authority."""
    host = raw.rsplit("@", 1)[-1]
    return re.sub(r":\d*$", "", host) if not host.startswith("[") else host


def classify(address: str, domains) -> dict:
    """Say where an address pattern points, as far as its text shows."""
    match = URL.match(address)
    if match is None:
        return {"place": "dynamic" if address.startswith(HOLE) or not address.startswith("/") else "relative", "host": ""}
    host = split_host(match.group("host"))
    if HOLE in host or not host:
        fixed = host.rsplit(HOLE, 1)[-1]
        if fixed.startswith(".") and within(fixed[1:], domains):
            return {"place": "declared", "host": host}
        return {"place": "dynamic", "host": host}
    return {"place": "declared" if within(host, domains) else "undeclared", "host": host}


def addresses(script: Script, domains) -> dict:
    hosts, ips, schemes, dynamic = {}, {}, defaultdict(set), []
    covered = set()

    def note(table, key, line, origin, **extra):
        row = table.setdefault(key, {"lines": set(), "origins": set(), **extra})
        row["lines"].add(line)
        row["origins"].add(origin)
        for name, value in extra.items():
            row[name] = row[name] or value

    def scan(text, line, origin):
        for match in URL.finditer(text):
            scheme, host = match.group("scheme").lower(), split_host(match.group("host")).strip(".,:")
            if scheme != "https":
                schemes[scheme].add(line)
            if HOLE in host or (not host and origin != "comment"):
                dynamic.append({"line": line, "text": text[match.start():match.end()][:120], "origin": origin})
            elif HOST.match(host):
                note(hosts, host.lower(), line, origin, full=True)
        for match in RELATIVE.finditer(text):
            note(hosts, match.group("host").lower(), line, origin, full=True)
        for match in BARE.finditer(text):
            host = match.group("host").lower()
            if host.rsplit(".", 1)[-1] not in NOT_HOST:
                note(hosts, host, line, origin, full=False)
        for match in SCHEME_ONLY.finditer(text):
            if match.group(1).lower() != "https":
                schemes[match.group(1).lower()].add(line)
        for match in IPV4.finditer(text):
            # Chrome/120.0.0.0 in a user agent is a version, kept apart but not dropped.
            before = text[:match.start()]
            version = re.search(r"[A-Za-z]/$", before) is not None
            note(ips, match.group(), line, origin, address=not version)
        for match in IPV6.finditer(text):
            if "::" in match.group() or match.group().count(":") == 7:
                note(ips, match.group().lower(), line, origin, address=True)

    for index, token in enumerate(script.tokens):
        if index in covered:
            continue
        if token.kind in {"str", "head"}:
            stop = index
            # Fold a concatenation from its first piece on. An unresolved piece becomes a hole.
            while stop < len(script.tokens):
                stop = (_template_end(script, stop) if script.tokens[stop].kind == "head" else script.match.get(stop, stop)) + 1
                while script.is_punct(stop, ".", "?.") or stop in script.match and script.is_punct(stop, "(", "["):
                    stop = script.end(stop) + 1 if stop in script.match else stop + 2
                if not script.is_punct(stop, "+") or stop + 1 >= len(script.tokens):
                    break
                stop += 1
                if script.tokens[stop].kind == "punct" and not script.is_punct(stop, "(", "["):
                    break
            stop = min(stop, len(script.tokens))
            parts = script.text_parts(index, stop)
            line = script.line(index)
            if parts is not None and len(parts) > 1:
                scan(re.sub(r"(?:\$\{…\})+", HOLE, "".join(HOLE if p is None else p for p in parts)), line, "assembled")
            scan(token.value, line, "string")
            if "\\" in token.value:
                scan(re.sub(r"\\(.)", r"\1", token.value), line, "pattern")
        elif token.kind in {"middle", "tail"}:
            scan(token.value, script.line(index), "string")
        elif token.kind == "regex":
            scan(re.sub(r"\\(.)", r"\1", token.text), script.line(index), "regex")
    for comment in script.comments:
        scan(comment.value, script.at(comment.start), "comment")
    # Second pass over the undivided text, in case the tokenizer lost its place.
    raw = re.sub(r"\\/", "/", script.text)
    for match in URL.finditer(raw):
        host = split_host(match.group("host")).strip(".,:").lower()
        if HOST.match(host) and host not in hosts:
            note(hosts, host, raw.count("\n", 0, match.start()) + 1, "raw", full=True)

    out = {"declared": [], "undeclared": [], "bare_undeclared": [], "unclear": []}
    for host, row in sorted(hosts.items()):
        entry = {"host": host, "lines": sorted(row["lines"]), "origins": sorted(row["origins"]), "full": row["full"]}
        if within(host, domains):
            out["declared"].append(entry)
        elif row["full"]:
            out["undeclared"].append(entry)
        else:
            out["bare_undeclared" if host.rsplit(".", 1)[-1] in TLDS else "unclear"].append(entry)
    out["dynamic"] = dynamic
    out["ip_literals"] = [{"value": ip, "lines": sorted(row["lines"]), "address": row["address"]}
                          for ip, row in sorted(ips.items())]
    out["schemes"] = {name: sorted(lines) for name, lines in sorted(schemes.items())}
    return out


def _template_end(script, index):
    while index < len(script.tokens) and script.tokens[index].kind in {"head", "middle"}:
        index = script.end(index)
    return index


def is_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    checker = getattr(path, "is_junction", None)
    return bool(checker and checker())


def is_network_path(path) -> bool:
    """True for UNC and //server/share paths. Checked before any filesystem query."""
    text = os.fspath(path)
    slashed = text.replace("/", "\\")
    if slashed.startswith("\\\\?\\UNC\\") or slashed.startswith("\\\\?\\unc\\"):
        return True
    if slashed.startswith("\\\\") and not slashed.startswith("\\\\?\\"):
        return True
    return text.startswith("//")


def reject_unsafe_spelling(path: Path) -> None:
    """Refuse parent segments and nonstandard device-path spellings before any mkdir."""
    text = os.fspath(path)
    slashed = text.replace("/", "\\")
    if (slashed.startswith("\\\\?\\") or slashed.startswith("\\\\.\\")
            or text.startswith("//?/") or text.startswith("//./")):
        raise ValueError("Refusing a nonstandard device path")
    parts = Path(text).parts
    if any(part in {".", ".."} for part in parts):
        raise ValueError("Refusing a path with a parent directory segment")
    if os.name == "nt":
        for part in parts:
            if part.endswith("\\") or part.endswith("/"):
                continue
            if part.endswith(".") or part.endswith(" "):
                raise ValueError("Refusing a nonstandard device path")


def canonical_location(path: Path) -> Path:
    """Resolve the nearest existing ancestor, then append the names that do not exist yet."""
    reject_unsafe_spelling(path)
    absolute = absolute_unresolved(path)
    reject_unsafe_spelling(absolute)
    existing = absolute
    missing = []
    while not existing.exists():
        if existing.parent == existing:
            break
        missing.append(existing.name)
        existing = existing.parent
    resolved = existing.resolve()
    for name in reversed(missing):
        if name in {".", ".."}:
            raise ValueError("Refusing a path with a parent directory segment")
        resolved = resolved / name
    return resolved


def absolute_unresolved(path: Path) -> Path:
    raw = Path(path)
    return raw if raw.is_absolute() else Path.cwd() / raw


def check_path_prefixes(path: Path) -> None:
    """Walk existing prefixes. Reject network paths, links, junctions and wrong case."""
    if is_network_path(path):
        raise ValueError("Refusing a network path")
    absolute = absolute_unresolved(path)
    if is_network_path(absolute):
        raise ValueError("Refusing a network path")
    current = Path(absolute.anchor) if absolute.anchor else Path()
    parts = absolute.parts[1:] if absolute.anchor else absolute.parts
    for part in parts:
        nxt = current / part
        if is_link(nxt):
            raise ValueError("Refusing a path that contains a link")
        if not nxt.exists():
            break
        if current.exists() and current.is_dir() and not is_link(current):
            names = {item.name for item in current.iterdir()}
            if part not in names:
                raise ValueError("Refusing a path with a different letter case")
        current = nxt


def is_under(path: Path, root: Path) -> bool:
    try:
        canonical_location(path).relative_to(canonical_location(root))
        return True
    except ValueError:
        return False


def prepare_output(path: Path, sources: Path) -> None:
    """Refuse an output that would land in the plugin directory or on a network path."""
    if is_network_path(path) or is_network_path(sources):
        raise ValueError("Refusing a network path")
    reject_unsafe_spelling(path)
    reject_unsafe_spelling(sources)
    check_path_prefixes(path)
    check_path_prefixes(path.parent)
    if is_under(path, sources) or is_under(path.parent, sources):
        raise ValueError("Refusing to write into the plugin directory")
    if path.exists() and is_link(path):
        raise ValueError("Refusing to write through a link")


def safe_label(value) -> str:
    """Keep summary names printable. Control characters are escaped, not dropped."""
    text = str(value)
    return "".join(char if char.isprintable() and char not in "\r\n\t" else f"\\x{ord(char):02x}" for char in text)


def line_count(data: bytes) -> int:
    if not data:
        return 0
    count = data.count(b"\n")
    return count if data.endswith(b"\n") else count + 1


def confined_file(directory: Path, name: str) -> Path:
    """Open only a plain file name that sits directly in a trusted directory."""
    if not isinstance(name, str) or not PLAIN_NAME.fullmatch(name):
        raise ValueError(f"File name is not a plain name: {safe_label(name)}")
    check_path_prefixes(directory)
    if is_link(directory) or not directory.is_dir():
        raise ValueError("Trusted directory is missing or is a link")
    names = {item.name for item in directory.iterdir()}
    if name not in names:
        raise ValueError(f"Missing file or wrong letter case: {safe_label(name)}")
    path = directory / name
    if is_link(path) or not path.is_file():
        raise ValueError(f"Refusing to read a link or a non-file: {safe_label(name)}")
    return path


def write_atomic(path: Path, text: str, sources: Path | None = None) -> None:
    """Create a random exclusive file beside the target, then replace the directory entry."""
    if is_network_path(path):
        raise ValueError("Refusing a network path")
    reject_unsafe_spelling(path)
    check_path_prefixes(path)
    if path.exists() and is_link(path):
        raise ValueError("Refusing to write through a link")
    parent = path.parent
    reject_unsafe_spelling(parent)
    check_path_prefixes(parent)
    if parent.exists() and is_link(parent):
        raise ValueError("Refusing to write into a linked directory")
    parent.mkdir(parents=True, exist_ok=True)
    check_path_prefixes(parent)
    reject_unsafe_spelling(parent)
    if is_link(parent):
        raise ValueError("Refusing to write into a linked directory")
    if sources is not None and (is_under(path, sources) or is_under(parent, sources)):
        raise ValueError("Refusing to write into the plugin directory")
    temporary = None
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        for _ in range(16):
            candidate = parent / (".audit-" + token_source.token_hex(8) + ".tmp")
            try:
                handle = os.open(candidate, flags, 0o600)
            except FileExistsError:
                continue
            temporary = candidate
            try:
                with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
                    stream.write(text)
                    stream.flush()
                    os.fsync(stream.fileno())
            except Exception:
                try:
                    os.close(handle)
                except OSError:
                    pass
                raise
            break
        if temporary is None:
            raise ValueError("Could not create a temporary output file")
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except OSError:
                pass


def fold_text(script: Script, start: int, stop: int):
    value = script.value(start, stop)
    return value if isinstance(value, str) else None


def next_property(script: Script, cursor: int):
    """Read .name, ?.name or ['name'] / ['con'+'structor'] after an object."""
    if script.is_punct(cursor, ".", "?."):
        if script.is_name(cursor + 1):
            return script.tokens[cursor + 1].text, cursor + 1, cursor + 2
        if script.is_punct(cursor, "?.") and script.is_punct(cursor + 1, "["):
            cursor += 1
        else:
            return None
    if script.is_punct(cursor, "["):
        return fold_text(script, cursor + 1, script.end(cursor)), cursor, script.end(cursor) + 1
    return None


def object_aliases(script: Script) -> dict:
    """Local names that stand for this.http, name.http, this.store or this.cookies."""
    found = {}
    tokens = script.tokens

    def take_property(local: str, owner_at: int) -> None:
        if not script.is_name(owner_at):
            return
        prop = next_property(script, owner_at + 1)
        if not prop or prop[0] not in HTTP_OBJECTS | STORE_OBJECTS:
            return
        after = prop[2]
        if after < len(tokens) and script.is_punct(after, ".", "?.", "[", "("):
            return
        found[local] = prop[0]

    def take_destructure(open_at: int, owner_at: int) -> None:
        if not script.is_name(owner_at):
            return
        close = script.end(open_at)
        for start, stop in script.split(open_at + 1, close):
            if not script.is_name(start):
                continue
            source = tokens[start].text
            local = tokens[start + 2].text if script.is_punct(start + 1, ":") and script.is_name(start + 2) else source
            if source in HTTP_OBJECTS | STORE_OBJECTS:
                found[local] = source

    for index, token in enumerate(tokens):
        if token.kind == "name" and token.text in {"const", "let", "var"}:
            if script.is_name(index + 1) and script.is_punct(index + 2, "="):
                take_property(tokens[index + 1].text, index + 3)
            elif script.is_punct(index + 1, "{"):
                close = script.end(index + 1)
                if script.is_punct(close + 1, "="):
                    take_destructure(index + 1, close + 2)
        elif token.kind == "name" and script.is_punct(index + 1, "=") and not script.is_punct(index - 1, ".", "?.", "["):
            take_property(token.text, index + 2)
    return found


def api_calls(script: Script) -> list:
    """HTTP, store and cookie calls, including aliases and bracket keys."""
    aliases = object_aliases(script)
    calls = []
    tokens = script.tokens
    for index, token in enumerate(tokens):
        base = None
        cursor = index
        if token.kind == "name" and token.text == "this":
            prop = next_property(script, index + 1)
            if prop and prop[0] in HTTP_OBJECTS | STORE_OBJECTS:
                base, cursor = prop[0], prop[2]
        elif token.kind == "name" and (token.text in HTTP_OBJECTS | STORE_OBJECTS or token.text in aliases):
            if script.is_punct(index - 1, ".", "?.", "["):
                continue
            base = aliases.get(token.text, token.text)
            cursor = index + 1
        if base is None:
            continue
        prop = next_property(script, cursor)
        if not prop or prop[0] is None:
            if prop is None and (script.is_punct(cursor, "[", ".") or script.is_punct(cursor, "?.") ):
                calls.append({"kind": "inspect", "object": base, "line": script.line(index), "at": index})
            continue
        verb, verb_at, after = prop
        if script.is_punct(after, "(") and (
                base in HTTP_OBJECTS and verb in HTTP_CALLS | {"ensureOk"}
                or base in STORE_OBJECTS and verb in STORE_CALLS):
            calls.append({"kind": "call", "object": base, "verb": verb, "line": script.line(index),
                          "at": index, "verb_at": verb_at, "paren": after})
        elif verb not in {None, "ensureOk"}:
            calls.append({"kind": "alias", "object": base, "line": script.line(index), "at": index})
    calls.extend(unknown_http_calls(script, calls))
    return calls


def unknown_http_calls(script: Script, known: list) -> list:
    """Named receivers other than this that call .http methods. The receiver is not proven."""
    seen = {item["at"] for item in known}
    found = []
    tokens = script.tokens
    for index, token in enumerate(tokens):
        if token.kind != "name" or token.text == "this" or index in seen:
            continue
        if script.is_punct(index - 1, ".", "?.", "["):
            continue
        http = next_property(script, index + 1)
        if not http or http[0] not in HTTP_OBJECTS:
            continue
        verb = next_property(script, http[2])
        if not verb or verb[0] not in HTTP_CALLS or not script.is_punct(verb[2], "("):
            continue
        found.append({"kind": "unknown_http", "object": http[0], "verb": verb[0], "receiver": token.text,
                      "line": script.line(index), "at": index, "verb_at": verb[1], "paren": verb[2]})
    return found


def sends(script) -> list:
    """Positions of HTTP calls, including aliases and bracket keys."""
    return [row["at"] for row in api_calls(script) if row["kind"] == "call" and row["object"] in HTTP_OBJECTS
            and row["verb"] in HTTP_CALLS]


def automatic(script) -> list:
    """Requests within reach of start-up, changed settings, a timer, or a subscription hook."""
    tokens, sent = script.tokens, sends(script)

    def reach(start, stop):
        todo, seen, lines = [(start, stop)], set(), set()
        while todo:
            begin, end = todo.pop()
            if (begin, end) in seen:
                continue
            seen.add((begin, end))
            lines |= {script.line(at) for at in sent if begin <= at < end}
            called = {tokens[i].text for i in range(begin + 1, end) if tokens[i].kind == "name" and script.is_punct(i + 1, "(")
                      and not (script.is_punct(i - 1, ".", "?.") and script.is_name(i - 2, "http", "chatHttp", "store", "cookies"))}
            todo += [(first, last + 1) for first, last, name in script.functions if name in called]
        return sorted(lines)

    out = [{"line": script.line(row["at"]), "hook": row["name"], "requests": reach(row["start"], row["stop"])}
           for row in script.props if row["name"] in {"init", "onSettingsChanged"}]
    for index, token in enumerate(tokens):
        if token.kind != "name" or token.text not in {"setTimeout", "setInterval", "setImmediate"} or not script.is_punct(index + 1, "("):
            continue
        args = script.split(index + 2, script.end(index + 1))
        if not args:
            continue
        start, stop = args[0]
        lines = set(reach(start, stop))
        if script.is_name(stop - 1):  # a function that is passed by name
            for first, last, name in script.functions:
                if name == tokens[stop - 1].text:
                    lines |= set(reach(first, last + 1))
        out.append({"line": script.line(index), "hook": token.text, "requests": sorted(lines)})
    updates = [script.line(i) for i in range(len(tokens)) if script.is_name(i, "enableUpdateSubscriptions")
               and script.is_punct(i - 1, ".") and script.is_punct(i + 1, "(")]
    if updates:
        scheduled = []
        for row in script.props:
            if row["name"] in {"feed", "search", "detail", "chapter"} and row["kind"] == "method":
                scheduled += reach(row["start"], row["stop"])
        out.append({"line": updates[0], "hook": "subscription", "requests": sorted(set(scheduled))})
    return [row for row in out if row["requests"] or row["hook"] == "subscription"]


def query_credentials(script) -> list:
    """Names that look like a credential in the query of an address. Addresses end up in logs and referrers."""
    out, tokens = [], script.tokens
    for index, token in enumerate(tokens):
        names = set()
        if script.is_name(index, "searchParams") and script.is_punct(index + 1, ".") and script.is_name(index + 2, "set", "append") \
                and script.is_punct(index + 3, "("):
            names = set(names_in(script, index + 4, script.end(index + 3)))
        elif script.is_name(index, "params") and script.is_punct(index + 1, ":") and script.is_punct(index + 2, "{"):
            names = {row["name"] for row in script.object(index + 2) if row["name"] and SENSITIVE.search(row["name"])}
        elif token.kind in {"str", "head", "middle"}:
            match = re.search(r"[?&]([\w-]+)=$", token.value)
            joined = token.kind != "str" or script.is_punct(index + 1, "+")
            if match and joined and (match.group(1) == "key" or SENSITIVE.search(match.group(1))):
                names = {match.group(1)}
        if names:
            out.append({"line": script.line(index), "in": script.inside(index), "names": sorted(names)})
    return out


def names_in(script, start, stop):
    """Sensitive names between two tokens, including quoted property names."""
    found = set()
    for index in range(start, min(stop, len(script.tokens))):
        token = script.tokens[index]
        text = token.text if token.kind == "name" else token.value if token.kind == "str" else None
        if text and len(text) <= 40 and SENSITIVE.search(text):
            found.add(text)
    return sorted(found)


def authority_proven(url: str) -> bool:
    """True only when the URL starts with a scheme and the whole host is known."""
    if not url or url.startswith(HOLE):
        return False
    match = URL.match(url)
    if not match or match.start() != 0:
        return False
    host = split_host(match.group("host") or "")
    return bool(host) and HOLE not in host


def grade_target(script: Script, row: dict) -> str:
    """Grade a request target. A URL prefix alone does not make the host fixed."""
    url, expression = row.get("url") or "", row.get("expression") or ""
    match = URL.match(url)
    if authority_proven(url):
        return "fixed_origin_variable_path" if HOLE in url else "fixed_origin"
    if match:
        host = split_host(match.group("host") or "")
        if host and HOLE in host and not host.startswith(HOLE) and "." in host:
            return "unknown"
    lowered = expression.replace(" ", "")
    if re.search(r"(?:this\.)?(?:store|cookies)(?:\.|\[)", expression) or re.search(r"\breq(?:uest)?\.", expression) \
            or "response" in lowered or re.search(r"\b(?:data|json|body|result)\.", expression):
        return "from_response_store_input"
    if script.is_name and expression:
        names = re.findall(r"\b([A-Za-z_]\w*)\b", expression)
        constants_with_url = []
        unknown_names = []
        for name in names:
            if name in {"this", "http", "chatHttp"}:
                continue
            if name in script.constants:
                value = script.value(*script.constants[name])
                if isinstance(value, list) and value and all(isinstance(item, str) and "://" in item for item in value):
                    constants_with_url.append(("finite_set", value))
                elif isinstance(value, str) and "://" in value:
                    constants_with_url.append(("url", value))
            else:
                unknown_names.append(name)
        if unknown_names:
            return "unknown"
        if len(constants_with_url) == 1 and constants_with_url[0][0] == "finite_set" and not unknown_names:
            return "finite_set"
        if constants_with_url and not unknown_names and authority_proven(url):
            return "fixed_origin_variable_path" if HOLE in url else "fixed_origin"
        if constants_with_url and unknown_names:
            return "unknown"
    if match and HOLE in (match.group("host") or ""):
        return "unknown"
    if row.get("place") == "dynamic" or HOLE in url or not authority_proven(url) and "://" in url:
        return "unknown" if not expression else "from_response_store_input" if "req" in expression else "unknown"
    return "fixed_origin" if row.get("place") in {"declared", "undeclared", "relative"} else "unknown"


def host_checked(script: Script, index: int) -> bool:
    place = script.inside(index)
    if not place:
        return False
    for start, stop, name in script.functions:
        if name != place:
            continue
        text = script.source(start, stop, limit=4000)
        if re.search(r"hostAllowed|hostname|domains|within\(|allowedHost", text):
            return True
    return False


def calls(script: Script, domains) -> dict:
    """Requests, store, cookie and log calls, with what can be read from their arguments."""
    out = {"requests": [], "through_helpers": [], "aliases": [], "store": [], "cookies": [], "logs": [], "errors": [],
           "inspect": []}
    tokens, sent = script.tokens, []
    found_calls = api_calls(script)
    handled = set()
    for item in found_calls:
        index = item["at"]
        handled.add(index)
        if script.is_name(index, "this"):
            prop = next_property(script, index + 1)
            if prop:
                handled.add(prop[1])
        if item["kind"] == "inspect":
            out["inspect"].append({"line": item["line"], "in": script.inside(index), "object": item["object"]})
            continue
        if item["kind"] == "alias":
            out["aliases"].append({"line": item["line"], "in": script.inside(index), "object": item["object"]})
            continue
        if item["kind"] == "unknown_http":
            row = request(script, index, domains, item["verb"], item["paren"])
            row["receiver"] = item["receiver"]
            row["receiver_unknown"] = True
            out["requests"].append(row)
            out["inspect"].append({"line": row["line"], "in": row["in"], "object": item["receiver"] + ".http",
                                   "method": row["method"], "call": row["call"],
                                   "body": bool(row.get("body")), "credentials": bool(row.get("names"))})
            sent.append(index)
            continue
        if item["object"] in HTTP_OBJECTS:
            if item["verb"] in HTTP_CALLS:
                out["requests"].append(request(script, index, domains, item["verb"], item["paren"]))
                sent.append(index)
            continue
        verb, start = item["verb"], item["paren"] + 1
        stop = script.end(item["paren"])
        args = script.split(start, stop)
        row = {"line": item["line"], "in": script.inside(index), "call": verb}
        first = script.value(*args[0]) if args else None
        if item["object"] == "store":
            row["key"] = first if isinstance(first, str) else None
            if verb == "set" and len(args) > 1:
                row["names"] = names_in(script, *args[1])
                row["clears"] = script.source(*args[1]) in {"null", "undefined"}
        else:
            row["url"] = script.pattern(*args[0]) if args else ""
            row.update(classify(row["url"], domains))
            if verb == "set" and len(args) > 1 and script.is_punct(args[1][0], "{"):
                row["names"] = [r["name"] for r in script.object(args[1][0]) if r["name"]]
        out[item["object"]].append(row)
    aliases = object_aliases(script)
    for index, token in enumerate(tokens):
        if token.kind != "name":
            continue
        member = script.is_punct(index - 1, ".", "?.")
        if token.text in HTTP_OBJECTS | STORE_OBJECTS or token.text in aliases:
            if index not in handled and not script.is_punct(index + 1, ":") and not (
                    member and script.is_name(index - 2, "this")) and (
                    member or token.text in aliases or next_property(script, index + 1)):
                out["aliases"].append({"line": script.line(index), "in": script.inside(index),
                                       "object": aliases.get(token.text, token.text)})
        elif (token.text == "log" and member or script.is_name(index - 2, "console") and member) \
                and script.is_punct(index + 1, "("):
            if script.is_name(index - 2, "Math"):
                continue
            stop = script.end(index + 1)
            literal = script.is_punct(index + 2, "{") and script.end(index + 2) == stop - 1
            out["logs"].append({"line": script.line(index), "in": script.inside(index), "free_text": not literal,
                                "fields": [r["name"] for r in script.object(index + 2)] if literal else [],
                                "names": names_in(script, index + 2, stop)})
        elif token.text == "error" and member and script.is_name(index - 2, "Park") and script.is_punct(index + 1, "("):
            names = names_in(script, index + 2, script.end(index + 1))
            if names:
                out["errors"].append({"line": script.line(index), "in": script.inside(index), "names": names})
    resolve_helper_targets(script, out["requests"], domains)
    helpers, declared = script.senders(sent), {start for start, _, _ in script.functions}
    for index, token in enumerate(tokens):
        if token.kind == "name" and token.text in helpers and index not in declared and script.is_punct(index + 1, "("):
            stop = script.end(index + 1)
            names, upload = names_in(script, index + 2, stop), carries_file(script, index + 2, stop)
            if names or upload:
                out["through_helpers"].append({"line": script.line(index), "in": script.inside(index), "helper": token.text,
                                               "names": names, "file": upload})
    return out


def carries_file(script, start, stop):
    """Whether file data is named between two tokens, for example base64 text inside a JSON body."""
    return any(script.tokens[index].kind in {"name", "str"}
               and re.fullmatch(r"(?:image_?)?base64|blob|file(?:_?name|_?data)?|mime_?type",
                                (script.tokens[index].value or script.tokens[index].text), re.I)
               for index in range(start, min(stop, len(script.tokens))))


def wrapped_names(script, start, stop):
    """Sensitive names in a local object that a request later sends."""
    names = set(names_in(script, start, stop))
    if stop - start == 1 and script.is_name(start):
        local = script.local_object(start, stop)
        if local:
            names.update(names_in(script, *local))
            if script.is_punct(local[0], "{"):
                for row in script.object(local[0]):
                    names.update(names_in(script, row["start"], row["stop"]))
    elif script.is_punct(start, "{"):
        for row in script.object(start):
            names.update(wrapped_names(script, row["start"], row["stop"]))
    return sorted(names)


def request(script, index, domains, verb=None, paren=None):
    if verb is None or paren is None:
        verb, paren = script.tokens[index + 2].text, index + 3
    start, stop = paren + 1, script.end(paren)
    args = script.split(start, stop)
    row = {"line": script.line(index), "in": script.inside(index), "call": verb, "method": "GET",
           "names": wrapped_names(script, start, stop), "file": carries_file(script, start, stop)}
    options, url = None, args[0] if args else None
    if verb == "request":
        options, url = url, None
    elif len(args) > 1:
        options = args[1]
    if verb == "post":
        row["method"] = "POST"
    if options:
        options = script.local_object(*options) or options
        if script.is_punct(options[0], "{"):
            rows = script.object(options[0])
            row["options"] = sorted({r["name"] for r in rows if r["name"]})
            row["opaque"] = any(r["kind"] == "spread" for r in rows)
            target = script.prop("url", rows)
            if verb == "request" and target:
                url = (target["start"], target["stop"])
            method = script.prop("method", rows)
            if method:
                value = script.value(method["start"], method["stop"])
                row["method"] = value.upper() if isinstance(value, str) else "dynamic"
            headers = script.prop("headers", rows)
            if headers:
                literal = script.is_punct(headers["start"], "{")
                named = script.object(headers["start"]) if literal else []
                row["headers"] = [r["name"] for r in named if r["name"]]
                row["headers_opaque"] = not literal or any(r["kind"] == "spread" for r in named)
                if not literal and script.is_name(headers["start"]):
                    local = script.local_object(headers["start"], headers["stop"])
                    if local:
                        row["names"] = sorted(set(row["names"]) | set(names_in(script, *local)))
            row["body"] = [key for key in BODY_KEYS if script.prop(key, rows)]
            for key in BODY_KEYS:
                prop = script.prop(key, rows)
                if prop:
                    row["names"] = sorted(set(row["names"]) | set(wrapped_names(script, prop["start"], prop["stop"])))
            for key in ("followRedirects", "connectAddress", "mode", "readOnly", "origin", "responseType"):
                found = script.prop(key, rows)
                if found:
                    value = script.value(found["start"], found["stop"])
                    row[key] = value if isinstance(value, (bool, str)) else "dynamic"
            if row.get("readOnly") is True and not script.marked(rows, "readOnly"):
                row["readOnly"] = "dynamic"
        else:
            row["opaque"] = True
            if options[1] - options[0] == 1 and script.is_name(options[0]):
                local = script.local_object(*options)
                if local:
                    row["names"] = sorted(set(row["names"]) | set(names_in(script, *local)))
    row["url"] = script.pattern(*url) if url else HOLE
    row["expression"] = script.source(*url) if url else ""
    row.update(classify(row["url"], domains))
    row["target"] = grade_target(script, row)
    if host_checked(script, index) and row["target"] in {"from_response_store_input", "unknown", "fixed_origin_variable_path"}:
        row["host_check"] = "possible"
        if row["place"] == "declared":
            row["target"] = "checked_declared"
    else:
        row["host_check"] = "not seen"
    row["priority"] = row["target"] == "unknown" or (
        row["target"] == "from_response_store_input" and bool(
            row.get("body") or row["names"] or row["method"] not in {"GET", "HEAD"}))
    return row


def function_params(script: Script, name: str) -> list:
    found = []
    for start, stop, fname in script.functions:
        if fname != name:
            continue
        cursor = start + 1
        if script.is_name(start, "function"):
            cursor = start + 1 + script.is_punct(start + 1, "*")
            if script.is_name(cursor):
                cursor += 1
        if not script.is_punct(cursor, "("):
            continue
        for begin, end in script.split(cursor + 1, script.end(cursor)):
            if script.is_name(begin):
                found.append(script.tokens[begin].text)
            elif script.is_punct(begin, ".") and script.is_name(begin + 1):
                found.append(script.tokens[begin + 1].text)
    return found


def helper_call_sites(script: Script, name: str) -> list:
    sites = []
    declared = {start for start, _, fname in script.functions if fname == name}
    for index, token in enumerate(script.tokens):
        if token.kind != "name" or token.text != name or not script.is_punct(index + 1, "("):
            continue
        if index in declared:
            continue
        if script.is_punct(index - 1, ".", "?.") and not script.is_name(index - 2, "this"):
            continue
        sites.append(index)
    return sites


def resolve_helper_targets(script: Script, rows: list, domains) -> None:
    """If a request URL is a helper parameter, fold every call site that passes a literal."""
    for row in rows:
        expression = (row.get("expression") or "").strip()
        if not re.fullmatch(r"[A-Za-z_]\w*", expression):
            continue
        place = row.get("in") or ""
        params = function_params(script, place)
        if expression not in params:
            continue
        position = params.index(expression)
        sites = []
        unresolved = False
        for index in helper_call_sites(script, place):
            args = script.split(index + 2, script.end(index + 1))
            if position >= len(args):
                unresolved = True
                continue
            pattern = script.pattern(*args[position])
            graded = grade_target(script, {"url": pattern, "expression": script.source(*args[position]),
                                           "place": classify(pattern, domains)["place"]})
            sites.append({"line": script.line(index), "url": pattern, "target": graded})
            if graded not in {"fixed_origin", "fixed_origin_variable_path", "finite_set"}:
                unresolved = True
        row["call_sites"] = sites
        if sites and not unresolved:
            row["target"] = "fixed_origin_variable_path" if any(
                site["target"] == "fixed_origin_variable_path" for site in sites) else "fixed_origin"
            row["priority"] = False
            row["helper_resolved"] = True


def writes(script: Script, found: dict) -> list:
    """Places that name a request method other than GET or HEAD, and whether they carry readOnly: true.

    Searches for the method name itself, so a helper that receives it as an option or an argument is
    found as well. A method that only exists at run time is not."""
    out = [{"line": row["line"], "in": row["in"], "method": "POST", "read_only": row.get("readOnly") is True}
           for row in found["requests"] if row["call"] == "post"]
    for index, token in enumerate(script.tokens):
        if token.kind != "str" or token.value not in WRITE_METHODS:
            continue
        if script.is_punct(index - 1, "==", "===", "!=", "!==") or script.is_punct(index + 1, "==", "===", "!=", "!==", ":") \
                and not script.is_punct(index - 1, "?"):
            continue
        holder = script.parent[index]
        rows = script.object(holder) if holder is not None and script.is_punct(holder, "{") else []
        out.append({"line": script.line(index), "in": script.inside(index), "method": token.value,
                    "read_only": script.marked(rows, "readOnly")})
    return sorted(out, key=lambda row: row["line"])


def exit_lookups(script: Script) -> list:
    """Literals that ask a service which address or country the user connects from."""
    return [{"line": script.line(index), "in": script.inside(index)} for index, token in enumerate(script.tokens)
            if isinstance(token.value, str) and EXIT_LOOKUP.search(token.value)]


def _lines(regex, text):
    """Lines with a hit. Escapes are valid inside identifiers, so the search runs on decoded text."""
    decoded = re.sub(ESCAPED_NAME + r"|\\x[0-9a-fA-F]{2}", lambda m: re.sub(r"\s", " ", unescape(m.group())), text)
    starts = [0] + [m.end() for m in re.finditer("\n", decoded)]
    return sorted({bisect.bisect_right(starts, m.start()) for m in regex.finditer(decoded)})


def dynamic_code(script: Script) -> dict:
    """Ways to turn text into code or to reach around the plugin interface."""
    # Code and comments are searched apart, by position and not by line: a bundle keeps
    # its licence comments on the same line as its code. Comment hits stay in the report.
    code, remarks, cursor = [], [], 0
    for comment in script.comments:
        end = comment.start + len(comment.text)
        before, inside = script.text[cursor:comment.start], script.text[comment.start:end]
        code += [before, re.sub(r"[^\n]", " ", inside)]
        remarks += [re.sub(r"[^\n]", " ", before), inside]
        cursor = end
    code.append(script.text[cursor:])
    out = {}
    for name, regex in DYNAMIC_RAW.items():
        out[name] = [{"line": line, "comment": comment} for comment, text in ((False, "".join(code)), (True, "".join(remarks)))
                     for line in _lines(regex, text)]
    out.update(timers=[], computed_global=[], computed_call=[], internals=[], tampering=[], markup=[], frame_messages=[])
    tokens = script.tokens
    for index, token in enumerate(tokens):
        what = re.match(r"(?:[\w#.-]+ )*(script|iframe)(?![\w-])", token.value) if token.kind == "str" else None
        if what and script.is_punct(index - 1, "("):
            out["markup"].append({"line": script.line(index), "what": what.group(1) + " lookup"})
        if token.kind != "name":
            continue
        line, member = script.line(index), script.is_punct(index - 1, ".", "?.")
        if token.text in {"setTimeout", "setInterval", "setImmediate"} and script.is_punct(index + 1, "("):
            first = tokens[index + 2] if index + 2 < len(tokens) else None
            stop = script.end(index + 1)
            args = script.split(index + 2, stop)
            callback = args and (script.is_name(args[0][0], "function", "async")
                                 or any(script.is_punct(i, "=>") for i in range(*args[0])))
            kind = "text" if first and first.kind in {"str", "head"} else "function" if callback else "reference"
            out["timers"].append({"line": line, "argument": kind})
        elif token.text in GLOBALS and not member and not script.is_punct(index + 1, ":"):
            if script.is_punct(index + 1, "[", "?.") and (script.is_punct(index + 1, "[") or script.is_punct(index + 2, "[")):
                out["computed_global"].append({"line": line, "object": token.text})
            elif token.text == "Park" and script.is_punct(index + 1, ".") and script.is_name(index + 2) \
                    and tokens[index + 2].text.startswith("__") and tokens[index + 2].text != "__pending":
                out["internals"].append({"line": line, "what": tokens[index + 2].text})
            if script.is_punct(index + 1, ".") and script.is_name(index + 2) and script.is_punct(index + 3, "="):
                out["tampering"].append({"line": line, "what": token.text + "." + tokens[index + 2].text})
        elif token.text in {"Reflect", "Proxy"} and not member:
            out["computed_global"].append({"line": line, "object": token.text})
        elif token.text == "with" and script.is_punct(index + 1, "(") and not member:
            out["computed_global"].append({"line": line, "object": "with"})
        elif token.text in {"prototype", "__proto__"} and member:
            out["tampering"].append({"line": line, "what": token.text})
        elif token.text == "this" and script.is_punct(index + 1, "[") and script.is_punct(script.end(index + 1) + 1, "("):
            out["computed_call"].append({"line": line})
        elif token.text in {"innerHTML", "outerHTML", "insertAdjacentHTML", "createElement"} and member:
            out["markup"].append({"line": line, "what": token.text})
        elif token.text in {"postMessage", "onmessage", "addEventListener"}:
            out["frame_messages"].append({"line": line, "what": token.text})
    for index, token in enumerate(tokens):
        if not script.is_punct(index, "["):
            continue
        key = fold_text(script, index + 1, script.end(index))
        line = script.line(index)
        if key == "constructor":
            out["constructor"].append({"line": line, "comment": False})
        elif key in {"Function", "eval", "AsyncFunction"}:
            out["function_constructor" if key != "eval" else "eval"].append({"line": line, "comment": False})
        elif key is None and script.is_punct(script.end(index) + 1, "(", "["):
            out.setdefault("inspect", []).append({"line": line, "what": "computed key"})
    return out


def encoding(script: Script) -> dict:
    out = {"base64_decode": [], "base64_encode": [], "char_codes": [], "decrypt": [], "long_literals": [], "number_arrays": []}
    blank = list(script.text)
    for token in script.tokens + script.comments:
        if token.kind in {"str", "comment", "head", "middle", "tail"}:
            for index in range(token.start + 1, token.start + len(token.text) - 1):
                if blank[index] != "\n":
                    blank[index] = ""
    code_lines = [len(line) for line in "".join(blank).split("\n")]
    for index, token in enumerate(script.tokens):
        line = script.line(index)
        if token.kind == "name":
            if token.text == "atob" or token.text == "Buffer":
                out["base64_decode"].append(line)
            elif token.text == "btoa":
                out["base64_encode"].append(line)
            elif token.text in {"fromCharCode", "fromCodePoint", "charCodeAt", "codePointAt", "TextDecoder", "unescape"} \
                    and not (token.text == "unescape" and script.is_name(index - 2, "html")):
                out["char_codes"].append(line)
            elif re.match(r"aes\w*Decrypt$", token.text):
                out["decrypt"].append(line)
        elif token.kind in {"str", "head", "middle", "tail"}:
            for regex, kind in ((HEXADECIMAL, "hex"), (ENCODED, "base64")):
                match = regex.search(token.value)
                if match:
                    out["long_literals"].append({"line": line, "length": len(match.group()), "kind": kind})
                    break
        elif script.is_punct(index, "[") and index in script.match:
            inner = script.tokens[index + 1:script.match[index]]
            if len(inner) >= 63 and sum(t.kind == "num" for t in inner) * 2 >= len(inner):
                out["number_arrays"].append({"line": line, "length": sum(t.kind == "num" for t in inner)})
    names = [token.text for token in script.tokens if token.kind == "name" and token.text != "$"]
    escapes = len(ESCAPE.findall(script.text))
    longest = max(code_lines, default=0)
    short = sum(len(name) <= 2 for name in names) / len(names) if names else 0.0
    out["hidden_characters"] = [{"line": script.at(m.start()), "code": f"U+{ord(m.group()):04X}"} for m in HIDDEN.finditer(script.text)]
    out.update(
        longest_line=max((len(line) for line in script.text.split("\n")), default=0), longest_code_line=longest,
        escapes=escapes, escape_density=round(escapes * 1000 / max(1, len(script.text)), 2),
        short_name_ratio=round(short, 3), mangled_names=sum(re.match(r"_0x[0-9a-f]+$", name) is not None for name in names),
        compressed=longest >= 1500)
    return out


KEY_IN_QUERY = re.compile(r"[?&](\w*(?:key|token|secret|auth|sign|password)\w*)=([\w%+/.~-]{12,})", re.I)
HASHING = re.compile(r"^(?:md5Hex|sha256Hex|hmacSha256Hex|digestBytes|aes\w*crypt|imul|charCodeAt)$")


def secrets(script: Script) -> list:
    """Positions of literals that look like a key. The value is never recorded.

    Either the literal is stored under a key-like name, or it is mixed into text inside a
    function that hashes: joined with a plus sign, or passed straight to a hash or cipher.
    A key written into the query of an address counts as well.
    """
    found = [{"line": script.at(token.start), "name": "(in an address) " + match.group(1), "length": len(match.group(2))}
             for token in script.tokens if token.kind in {"str", "head", "middle", "tail"} for match in KEY_IN_QUERY.finditer(token.value)]
    hashing = [span for span in script.functions
               if any(script.tokens[i].kind == "name" and HASHING.match(script.tokens[i].text) for i in range(span[0], span[1] + 1))]
    for index, token in enumerate(script.tokens):
        if token.kind != "str" or len(token.value) < 12 or re.search(r"\s|[\u3000-\uffff]", token.value):
            continue
        opener = script.parent.get(index)
        direct = opener is not None and script.is_punct(opener, "(") and script.is_name(opener - 1) \
            and HASHING.match(script.tokens[opener - 1].text)
        joined = script.is_punct(index + 1, "+") or script.is_punct(index - 1, "+")
        if re.fullmatch(r"(?=.*[A-Za-z])(?=.*\d)[\w+=-]{16,}", token.value) and not HOST.match(token.value) \
                and (direct or joined and any(start <= index <= stop for start, stop, _ in hashing)):
            found.append({"line": script.line(index), "name": "(mixed into a hash)", "length": len(token.value)})
            continue
        if not script.is_punct(index - 1, ":", "="):
            continue
        name = script.tokens[index - 2]
        label = name.value if name.kind == "str" else name.text if name.kind == "name" else ""
        if label == "key":
            opener = script.parent.get(index)
            around = {r["name"] for r in script.object(opener)} if opener is not None and script.is_punct(opener, "{") else set()
            if opener == script.register or around & {"label", "title", "values", "options", "default"}:
                continue
        if SECRET_NAME.search(label or "") and not URL.match(token.value) and not label.endswith("Url"):
            found.append({"line": script.line(index), "name": label, "length": len(token.value)})
    return found


def registrable(host: str) -> str:
    """The name a site registers, judged by its shape only. There is no public suffix list here."""
    labels = host.lower().lstrip("*.").rstrip(".").split(".")
    short = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in {"co", "com", "net", "org", "ne", "or", "ac", "gov", "edu"}
    return ".".join(labels[-3 if short else -2:])


def declarations(script: Script) -> dict:
    out = {"resolved": script.register is not None, "unresolved": [], "methods": [], "extra_methods": []}
    for name in FIELDS:
        row = script.prop(name)
        if row is None:
            continue
        value = script.value(row["start"], row["stop"])
        out[name] = value
        if "$expr" in json.dumps(value, ensure_ascii=False) or "$spread" in json.dumps(value, ensure_ascii=False):
            out["unresolved"].append(name)
    if any(row["kind"] == "spread" for row in script.props):
        out["unresolved"].append("spread")
        out["spread"] = [script.source(r["start"], r["stop"], 80) for r in script.props if r["kind"] == "spread"]
    for row in script.props:
        callable_ = row["kind"] == "method" or row["kind"] == "shorthand" or (
            row["kind"] == "value" and (script.is_name(row["start"], "function", "async")
                                        or any(script.is_punct(i, "=>") for i in range(row["start"], min(row["stop"], row["start"] + 40)))))
        if row["name"] in METHODS and callable_:
            out["methods"].append(row["name"])
        elif callable_ and row["kind"] == "method":
            out["extra_methods"].append(row["name"])
    account = script.prop("account")
    if account:
        value = script.value(account["start"], account["stop"])
        rows = script.object(account["start"]) if script.is_punct(account["start"], "{") else []
        get = value.get if isinstance(value, dict) else lambda name, default=None: default
        fields = get("fields") or []
        out["account"] = {
            "type": get("type"), "required": get("required") is True, "managed": script.prop("managedAccount", rows) is not None,
            "fields": [{"key": f.get("key"), "secret": f.get("secret") is True} for f in fields if isinstance(f, dict)],
            "loginUrl": get("loginUrl"), "cookieUrl": get("cookieUrl"), "loginDomains": get("loginDomains") or [],
            "localStorageKeys": get("localStorageKeys") or [], "requiredCookies": get("requiredCookies") or [],
            "methods": [row["name"] for row in rows if row["kind"] == "method"], "line": script.line(account["at"])}
    domains = [d for d in out.get("domains") or [] if isinstance(d, str)] if isinstance(out.get("domains"), list) else []
    out["domains_derived"] = not domains
    if not domains:
        # Without a declaration the runtime derives the site from these addresses.
        network = out.get("network") if isinstance(out.get("network"), dict) else {}
        login = out.get("account", {})
        for address in (out.get("homepage"), network.get("origin"), login.get("cookieUrl"), login.get("loginUrl")):
            match = URL.match(address) if isinstance(address, str) else None
            if match and HOLE not in match.group("host"):
                domains.append(split_host(match.group("host")).lower())
    out["effective_domains"] = list(dict.fromkeys(domains))
    # Declaring a domain lets the site's cookies and private headers go there, so every name that is
    # not the homepage's own needs a reason. Two labels, or three under a short second level such as co.jp.
    home = URL.match(out["homepage"]) if isinstance(out.get("homepage"), str) else None
    own = registrable(split_host(home.group("host"))) if home else ""
    out["other_sites"] = sorted({registrable(d) for d in out["effective_domains"]} - {own}) if own else []
    settings = out.get("settings")
    out["setting_keys"] = [{"key": s.get("key"), "type": s.get("type"), "default": s.get("default"), "secret": s.get("secret") is True}
                           for s in settings if isinstance(s, dict)] if isinstance(settings, list) else []
    out.pop("settings", None)
    if isinstance(out.get("imageDecrypt"), dict):
        # The key itself stays out of the report. The plugin interface publishes these fields by name.
        out["imageDecrypt"] = {k: v if k == "type" else {"length": len(v) if isinstance(v, str) else None}
                               for k, v in out["imageDecrypt"].items()}
    return out


def egress(script: Script, found: dict) -> dict:
    """Data that leaves the device, identifiers the script makes up, and credential names inside calls."""
    out = {"uploads": [], "bodies": [], "identifiers": []}
    for row in found["requests"]:
        body = row.get("body", [])
        if {"multipart", "bodyBase64"} & set(body) or body and row["file"]:
            out["uploads"].append({"line": row["line"], "in": row["in"], "place": row["place"], "host": row["host"]})
        if body or row["method"] not in {"GET", "HEAD"}:
            out["bodies"].append({"line": row["line"], "in": row["in"], "method": row["method"], "body": body,
                                  "place": row["place"], "host": row["host"]})
    out["uploads"] += [{"line": row["line"], "in": row["in"], "place": "through a helper", "host": ""}
                       for row in found["through_helpers"] if row["file"]]
    writers = {row["in"] for row in found["store"] if row["call"] == "set" and not row.get("clears")}
    for index, token in enumerate(script.tokens):
        if token.kind != "name":
            continue
        name = token.text
        if name in {"uuid", "randomBytes", "getRandomValues", "randomUUID"} and script.is_punct(index + 1, "(") \
                or name == "random" and script.is_name(index - 2, "Math"):
            place = script.inside(index)
            out["identifiers"].append({"line": script.line(index), "what": name, "in": place, "stored_nearby": place in writers})
        elif name in {"uploadUrl", "multipart", "bodyBase64"} and script.is_punct(index + 1, ":") \
                and not any(u["line"] <= script.line(index) <= u["line"] + 12 for u in out["uploads"]):
            out["uploads"].append({"line": script.line(index), "in": script.inside(index), "place": "declared form" if
                                   name == "uploadUrl" else "dynamic", "host": ""})
    headers = defaultdict(set)
    for index, token in enumerate(script.tokens):
        label = token.value if token.kind == "str" else token.text if token.kind == "name" else ""
        if label and CREDENTIAL_HEADER.search(label) and (
                script.is_punct(index + 1, ":") or script.is_punct(index + 1, "]") and script.is_punct(index + 2, "=")
                or script.is_punct(index + 1, "=") and script.is_punct(index - 1, ".")
                or script.is_punct(index + 1, ",") and script.is_name(index - 1, "headers")):
            headers[label].add(script.line(index))
    out["credential_headers"] = [{"name": name, "lines": sorted(lines)} for name, lines in sorted(headers.items())]
    flow = defaultdict(lambda: defaultdict(set))
    for sink, rows in (("request", found["requests"] + found["through_helpers"]), ("store", [r for r in found["store"] if r["call"] == "set"]),
                       ("log", found["logs"]), ("error", found["errors"])):
        for row in rows:
            for name in row.get("names", []):
                flow[name][sink].add(row["line"])
            if sink == "store" and row.get("key") and SENSITIVE.search(row["key"]) and not row.get("clears"):
                flow[row["key"]][sink].add(row["line"])
    out["credential_flow"] = {name: {sink: sorted(lines) for sink, lines in sorted(sinks.items())}
                              for name, sinks in sorted(flow.items())}
    stored = {}
    for row in found["store"]:
        if row["call"] == "set" and row.get("key") and not row.get("clears"):
            stored[row["key"]] = row["line"]
    reads = defaultdict(list)
    for row in found["store"]:
        if row["call"] == "get" and row.get("key"):
            reads[row["key"]].append(row["line"])
    assigned = {}
    tokens = script.tokens
    for index, token in enumerate(tokens):
        if token.kind == "name" and script.is_punct(index + 1, "=") and script.is_name(index - 1, "const", "let", "var"):
            source = script.source(index + 2, script.expression(index + 2))
            for key in stored:
                if f"store.get('{key}')" in source.replace('"', "'") or f'store.get("{key}")' in source:
                    assigned[token.text] = key
    header_lines = []
    for index, token in enumerate(tokens):
        if token.kind == "name" and token.text in assigned and (
                script.is_name(index - 1, "headers") or script.is_punct(index - 1, "[", "=")):
            header_lines.append({"name": token.text, "key": assigned[token.text], "line": script.line(index)})
        if token.kind == "str" and CREDENTIAL_HEADER.search(token.value or ""):
            header_lines.append({"name": token.value, "key": "", "line": script.line(index)})
    out["stored_identifiers"] = [
        {"key": key, "saved": stored[key], "read": reads.get(key, []),
         "headers": [row["line"] for row in header_lines if row["key"] == key]}
        for key in stored if reads.get(key) and (
            re.search(r"id|uuid|client|device|session", key, re.I) or
            any(row["key"] == key for row in header_lines))]
    return out


def script_inspect(script: Script) -> list:
    rows = []
    for item in api_calls(script):
        if item["kind"] == "inspect":
            rows.append({"line": item["line"], "what": item["object"]})
    return rows


SERIAL_HOST = re.compile(r"\[0-9\]|\[\\d\]|\\d|\d\+|\[0-9\]\+|\[0-9\]\*")


def host_patterns(script: Script) -> list:
    """Literal hostPattern values that use a numeric serial."""
    found = []
    tokens = script.tokens
    for index, token in enumerate(tokens):
        label = token.value if token.kind == "str" else token.text if token.kind == "name" else ""
        if label != "hostPattern" or not script.is_punct(index + 1, ":"):
            continue
        value = script.tokens[index + 2] if index + 2 < len(tokens) else None
        text = value.value if value is not None and value.kind == "str" else ""
        if text and SERIAL_HOST.search(text):
            found.append({"line": script.line(index), "serial": True})
    return found


def self_allowed_hosts(script: Script, found: dict) -> list:
    """Host checks whose allow list is read from the checked address, so every public host passes.
    Each row names the requests of the same function whose host the script does not spell out."""
    rows = []
    for index in range(2, len(script.tokens) - 1):
        if not (script.is_name(index, "parse") and script.is_punct(index - 1, ".", "?.") and script.is_name(index - 2, "url")
                and script.is_punct(index + 1, "(")):
            continue
        args = script.split(index + 2, script.end(index + 1))
        if len(args) < 3 or not script.is_punct(args[2][0], "["):
            continue
        hosts = script.split(args[2][0] + 1, script.end(args[2][0]))
        if not any(script.is_name(stop - 1, "hostname", "host") and script.is_punct(stop - 2, ".", "?.") for _, stop in hosts):
            continue
        place = script.inside(index)
        same = [row["line"] for row in found["requests"] if place and row["in"] == place
                and not str(row.get("target", "")).startswith("fixed_origin")]
        other = [row["line"] for row in found["requests"] if row["in"] != place
                 and not str(row.get("target", "")).startswith("fixed_origin")]
        rows.append({"line": script.line(index), "in": place, "requests": same, "other_requests": other})
    return rows


def cursor_read_at(script: Script, index: int) -> bool:
    """Whether tokens at index read req.cursor, options.cursor or a bare cursor name."""
    if script.is_name(index, "cursor") and not script.is_punct(index - 1, ".", "?."):
        return True
    if script.is_name(index, "req", "options") and script.is_punct(index + 1, ".", "?.") and script.is_name(index + 2, "cursor"):
        return True
    return False


def names_tied_to_cursor(script: Script) -> set:
    """Locals assigned from a cursor read, or from that local's href."""
    bound = set()
    tokens = script.tokens
    changed = True
    while changed:
        changed = False
        for index, token in enumerate(tokens):
            local = None
            start = None
            if token.kind == "name" and token.text in {"const", "let", "var"} and script.is_name(index + 1) and script.is_punct(index + 2, "="):
                local, start = tokens[index + 1].text, index + 3
            elif token.kind == "name" and script.is_punct(index + 1, "=") and not script.is_punct(index - 1, ".", "?.", "["):
                local, start = token.text, index + 2
            if not local or local in bound or start is None or start >= len(tokens):
                continue
            if cursor_read_at(script, start) or (script.is_name(start) and tokens[start].text in bound):
                bound.add(local)
                changed = True
                continue
            if script.is_name(start) and script.is_punct(start + 1, ".", "?.") and script.is_name(start + 2, "href") \
                    and (cursor_read_at(script, start) or tokens[start].text in bound):
                bound.add(local)
                changed = True
    return bound


def expression_uses_cursor(script: Script, start: int, stop: int, bound: set) -> bool:
    for index in range(start, min(stop, len(script.tokens))):
        if cursor_read_at(script, index):
            return True
        if script.is_name(index) and script.tokens[index].text in bound and not script.is_punct(index - 1, ".", "?."):
            return True
    return False


def cursor_urls(script: Script, found: dict) -> list:
    """Response URLs stored as a cursor and later requested."""
    tokens = script.tokens
    stored = []
    for index, token in enumerate(tokens):
        if token.kind == "name" and token.text == "cursor" and script.is_punct(index + 1, "=") \
                and not script.is_punct(index - 1, ".", "?."):
            piece = script.source(index + 2, min(index + 16, len(tokens)))
            if ".href" in piece or "nextUrl" in piece or "new URL" in piece:
                stored.append(script.line(index))
    if not stored and not any(cursor_read_at(script, index) for index in range(len(tokens))):
        return []
    bound = names_tied_to_cursor(script)
    requested = []
    for row in found["requests"]:
        expression = row.get("expression") or ""
        if not expression:
            continue
        if any(expression == name or expression == name + ".href" or expression.startswith(name + "?.")
               or expression.startswith(name + ".") for name in bound | {"cursor"}):
            if not str(row.get("target", "")).startswith("fixed_origin"):
                requested.append(row["line"])
        elif "cursor" in expression and not str(row.get("target", "")).startswith("fixed_origin") \
                and ("req.cursor" in expression or "options.cursor" in expression or expression.strip() == "cursor"):
            requested.append(row["line"])
    request_indexes = [index for index, token in enumerate(tokens)
                       if token.kind == "name" and token.text in {"get", "post", "text", "json", "request"}
                       and script.is_punct(index - 1, ".", "?.")]
    helpers = script.senders(request_indexes)
    for index, token in enumerate(tokens):
        if token.kind != "name" or token.text not in helpers or not script.is_punct(index + 1, "("):
            continue
        if index > 0 and tokens[index - 1].kind == "name" and tokens[index - 1].text in {"function", "async"}:
            continue
        args = script.split(index + 2, script.end(index + 1))
        if any(expression_uses_cursor(script, start, stop, bound) for start, stop in args):
            requested.append(script.line(index))
    if stored and requested:
        return [{"stored": stored, "requests": sorted(set(requested))}]
    if requested and any(cursor_read_at(script, index) for index in range(len(tokens))):
        return [{"stored": stored, "requests": sorted(set(requested))}]
    return []


def variable_subdomains(script: Script) -> list:
    """Hosts assembled as a variable subdomain plus a fixed suffix."""
    rows = []
    patterns = (
        re.compile(r"""['"]https://['"]\s*\+\s*[A-Za-z_$][\w$.]*\s*\+\s*['"]\.[^'"]+['"]"""),
        re.compile(r"""`https://\$\{[^}]+\}[^`]*\.[^`]+`"""),
    )
    for index, line in enumerate(script.text.splitlines(), 1):
        if any(pattern.search(line) for pattern in patterns):
            rows.append({"line": index})
    return rows


def analyse(text: str) -> dict:
    script = Script(text)
    manifest = declarations(script)
    domains = manifest["effective_domains"]
    found = calls(script, domains)
    facts = {"manifest": manifest, "addresses": addresses(script, domains), "dynamic_code": dynamic_code(script),
             "encoding": encoding(script), "calls": found, "egress": egress(script, found), "hardcoded": secrets(script),
             "writes": writes(script, found), "exit_lookups": exit_lookups(script),
             "automatic": automatic(script), "query_credentials": query_credentials(script),
             "update_checks": [script.line(i) for i in range(len(script.tokens)) if script.is_name(i, "enableUpdateSubscriptions")
                               and script.is_punct(i - 1, ".") and script.is_punct(i + 1, "(")],
             "inspect": found.get("inspect", []) + script_inspect(script),
             "priority_targets": [row["line"] for row in found["requests"] if row.get("priority")],
             "host_patterns": host_patterns(script),
             "self_allowed_hosts": self_allowed_hosts(script, found),
             "cursor_urls": cursor_urls(script, found),
             "variable_subdomains": variable_subdomains(script),
             "tokenizer": {"balanced": script.balanced, "tokens": len(script.tokens)}}
    facts["text_review"] = "not possible" if facts["encoding"]["compressed"] else "possible"
    return facts


# --- summary categories ---------------------------------------------------------

def _request(test):
    return lambda f: any(test(row) for row in f["calls"]["requests"])


def _dynamic(name):
    return lambda f: any(not row["comment"] for row in f["dynamic_code"][name])


CATEGORIES = {
    # declarations
    "宣告未能完全解析": lambda f: not f["manifest"]["resolved"] or bool(f["manifest"]["unresolved"]),
    "未宣告網域": lambda f: f["manifest"]["domains_derived"],
    "宣告首頁以外的註冊網域": lambda f: bool(f["manifest"]["other_sites"]),
    "宣告帳號": lambda f: "account" in f["manifest"],
    "宣告密碼欄位": lambda f: any(x["key"] == "password" for x in f["manifest"].get("account", {}).get("fields", [])),
    "宣告自動維護帳號": lambda f: f["manifest"].get("account", {}).get("managed", False),
    "宣告網頁登入": lambda f: bool(f["manifest"].get("account", {}).get("loginUrl")),
    "宣告第三方登入網域": lambda f: bool(f["manifest"].get("account", {}).get("loginDomains")),
    "宣告讀取網頁本地儲存": lambda f: bool(f["manifest"].get("account", {}).get("localStorageKeys")),
    "宣告機密設定": lambda f: any(s["secret"] or s["type"] == "password" for s in f["manifest"]["setting_keys"]),
    "宣告瀏覽器網路": lambda f: isinstance(f["manifest"].get("network"), dict) and f["manifest"]["network"].get("mode") == "browser",
    "宣告年齡門": lambda f: isinstance(f["manifest"].get("network"), dict) and bool(f["manifest"]["network"].get("confirmation")),
    "宣告媒體": lambda f: bool(f["manifest"].get("media")),
    "宣告圖片網路": lambda f: bool(f["manifest"].get("imageNetwork")),
    "宣告圖片標頭": lambda f: bool(f["manifest"].get("imageHeaders")),
    "宣告聊天連線": lambda f: bool(f["manifest"].get("chat")),
    "啟動時執行": lambda f: "init" in f["manifest"]["methods"],
    "設定變更時執行": lambda f: "onSettingsChanged" in f["manifest"]["methods"],
    "啟動或設定變更時連線": lambda f: any(row["hook"] in {"init", "onSettingsChanged"} for row in f["automatic"]),
    "計時器回呼裡連線": lambda f: any(row["hook"].startswith("set") for row in f["automatic"]),
    "開啟訂閱更新檢查": lambda f: bool(f["update_checks"]),
    "開啟網頁內容": lambda f: bool({"webVideo", "onlineGame"} & set(f["manifest"]["methods"])),
    # addresses
    "位址在宣告網域外": lambda f: any(set(h["origins"]) - {"comment"} for h in f["addresses"]["undeclared"]),
    "裸網域在宣告網域外": lambda f: any(set(h["origins"]) - {"comment"} for h in f["addresses"]["bare_undeclared"]),
    "主機在執行時組出": lambda f: any(d["origin"] != "comment" for d in f["addresses"]["dynamic"]),
    "寫死位址字面值": lambda f: any(ip["address"] for ip in f["addresses"]["ip_literals"]),
    "連線位址提示": _request(lambda r: "connectAddress" in r),
    "不跟隨重新導向": _request(lambda r: r.get("followRedirects") is False),
    "明文協定": lambda f: bool({"http", "ws", "http?", "https?", "ws?", "wss?", "ftp"} & set(f["addresses"]["schemes"])),
    "其他協定": lambda f: bool(set(f["addresses"]["schemes"]) - {"http", "ws", "http?", "https?", "ws?", "wss?", "ftp", HOLE}),
    # dynamic code and obfuscation
    "eval": _dynamic("eval"),
    "Function 建構式": _dynamic("function_constructor"),
    "constructor 取用": _dynamic("constructor"),
    "字串計時器": lambda f: any(t["argument"] == "text" for t in f["dynamic_code"]["timers"]),
    "計時器引數不明": lambda f: any(t["argument"] == "reference" for t in f["dynamic_code"]["timers"]),
    "動態載入模組": _dynamic("dynamic_import"),
    "WebAssembly": _dynamic("webassembly"),
    "背景工作執行緒": _dynamic("worker"),
    "動態程式碼字樣在註解裡": lambda f: any(row["comment"] for name in DYNAMIC_RAW for row in f["dynamic_code"][name]),
    "計算鍵存取全域物件": lambda f: bool(f["dynamic_code"]["computed_global"]),
    "計算鍵呼叫自身方法": lambda f: bool(f["dynamic_code"]["computed_call"]),
    "尋找網頁裡的腳本": lambda f: any(row["what"] == "script lookup" for row in f["dynamic_code"]["markup"]),
    "取用執行環境內部": lambda f: bool(f["dynamic_code"]["internals"]),
    "改寫全域或原型": lambda f: bool(f["dynamic_code"]["tampering"]),
    "Base64 解碼": lambda f: bool(f["encoding"]["base64_decode"]),
    "字元碼組字": lambda f: bool(f["encoding"]["char_codes"]),
    "解密": lambda f: bool(f["encoding"]["decrypt"]),
    "長編碼字面值": lambda f: bool(f["encoding"]["long_literals"]),
    "長數字陣列": lambda f: bool(f["encoding"]["number_arrays"]),
    "跳脫序列密集": lambda f: f["encoding"]["escape_density"] >= 5 and f["encoding"]["escapes"] >= 20,
    "隱藏控制字元": lambda f: bool(f["encoding"]["hidden_characters"]),
    "變形識別字": lambda f: f["encoding"]["mangled_names"] > 0,
    "壓縮產物": lambda f: f["encoding"]["compressed"],
    "括號不成對": lambda f: not f["tokenizer"]["balanced"],
    # credentials
    "讀取 Cookie": lambda f: any(c["call"] == "get" for c in f["calls"]["cookies"]),
    "寫入或清除 Cookie": lambda f: any(c["call"] in {"set", "clear"} for c in f["calls"]["cookies"]),
    "讀取持久化儲存": lambda f: any(c["call"] in {"get", "all"} for c in f["calls"]["store"]),
    "寫入持久化儲存": lambda f: any(c["call"] == "set" for c in f["calls"]["store"]),
    "儲存鍵在執行時決定": lambda f: any(c["call"] in {"get", "set"} and c.get("key") is None for c in f["calls"]["store"]),
    "自設憑證類標頭": lambda f: bool(f["egress"]["credential_headers"]),
    "憑證名稱進入請求": lambda f: any("request" in s for s in f["egress"]["credential_flow"].values()),
    "憑證名稱放進網址參數": lambda f: bool(f["query_credentials"]),
    "憑證名稱進入儲存": lambda f: any("store" in s for s in f["egress"]["credential_flow"].values()),
    "憑證名稱進入日誌或錯誤": lambda f: any({"log", "error"} & set(s) for s in f["egress"]["credential_flow"].values()),
    "疑似寫死金鑰": lambda f: bool(f["hardcoded"]) or bool(f["manifest"].get("imageDecrypt")),
    # data leaving the device
    "請求宣告網域外": _request(lambda r: r["place"] == "undeclared"),
    "請求目標在執行時決定": _request(lambda r: r["place"] == "dynamic"),
    "檔案或二進位上傳": lambda f: bool(f["egress"]["uploads"]),
    "送出請求內容": lambda f: bool(f["egress"]["bodies"]),
    "寫入方法未標唯讀": lambda f: any(not row["read_only"] for row in f["writes"]),
    "寫入方法標為唯讀": lambda f: any(row["read_only"] for row in f["writes"]),
    "查詢自己的出口位址": lambda f: bool(f["exit_lookups"]),
    "圖片反搜": lambda f: "reverseSearch" in f["manifest"]["methods"],
    "產生識別碼或亂數": lambda f: bool(f["egress"]["identifiers"]),
    "識別碼可能被保存": lambda f: any(i["stored_nearby"] for i in f["egress"]["identifiers"]),
    "日誌呼叫": lambda f: bool(f["calls"]["logs"]),
    "日誌帶自由文字": lambda f: any(row["free_text"] for row in f["calls"]["logs"]),
    "網路或儲存物件另有別名": lambda f: bool(f["calls"]["aliases"]),
    "接收者不明的 HTTP 呼叫": lambda f: any(row.get("receiver_unknown") for row in f["calls"]["requests"]),
    "數字序號主機樣式": lambda f: bool(f.get("host_patterns")),
    "核對清單取自網址自己而且同函式送出請求": lambda f: any(row["requests"] for row in f.get("self_allowed_hosts", [])),
    "核對清單取自網址自己而且其他函式送出請求": lambda f: any(row.get("other_requests") for row in f.get("self_allowed_hosts", [])),
    "分頁代碼裡的網址後來被請求": lambda f: bool(f.get("cursor_urls")),
    "主機的子網域由變數組出": lambda f: bool(f.get("variable_subdomains")),
}


# --- families -------------------------------------------------------------------

PLACEHOLDER = re.compile(r"__[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*__")
BLOCK_MARK = re.compile(r"^// (BEGIN|END) (\w+)\n", re.M)


def template_parts(template: str):
    """Split a template into fixed text, slots and replaceable blocks."""
    parts, cursor = [], 0
    for match in BLOCK_MARK.finditer(template):
        if match.start() > cursor:
            parts.extend(slot_parts(template[cursor:match.start()]))
        if match.group(1) == "BEGIN":
            end = re.search(rf"^// END {match.group(2)}\n", template[match.end():], re.M)
            if not end:
                parts.extend(slot_parts(template[match.start():]))
                return parts
            inner = template[match.end():match.end() + end.start()]
            parts.append(("block", match.group(2), inner))
            cursor = match.end() + end.end()
        else:
            cursor = match.end()
    if cursor < len(template):
        parts.extend(slot_parts(template[cursor:]))
    return parts


def slot_parts(text: str):
    parts, cursor = [], 0
    for match in PLACEHOLDER.finditer(text):
        if match.group() in LITERAL_MARKERS:
            continue
        if match.start() > cursor:
            parts.append(("text", text[cursor:match.start()]))
        parts.append(("slot", match.group()))
        cursor = match.end()
    if cursor < len(text):
        parts.append(("text", text[cursor:]))
    return parts


def next_fixed(parts, index):
    for item in parts[index + 1:]:
        if item[0] == "text" and item[1]:
            return item[1]
        if item[0] == "block":
            inner = slot_parts(item[2])
            for piece in inner:
                if piece[0] == "text" and piece[1]:
                    return piece[1]
    return ""


def consume_parts(parts, text: str, cursor: int, slots: dict):
    """Read fixed text and slots from cursor. Return the new cursor, or None."""
    for index, part in enumerate(parts):
        if part[0] == "text":
            if not text.startswith(part[1], cursor):
                return None
            cursor += len(part[1])
            continue
        name = part[1]
        if name in slots:
            value = slots[name]
            if not text.startswith(value, cursor):
                return None
        else:
            marker = next_fixed(parts, index)
            if marker:
                found = text.find(marker, cursor)
                if found < 0:
                    return None
                value = text[cursor:found]
            else:
                value = text[cursor:]
            slots[name] = value
        cursor += len(slots[name])
    return cursor


def rebuild_template(template: str, slots: dict, replaced: dict) -> str:
    generated = template
    for name, inner in replaced.items():
        generated = re.sub(
            rf"// BEGIN {name}\n.*?// END {name}\n",
            lambda _match, body=inner: body,
            generated,
            count=1,
            flags=re.S)
    generated = BLOCK_MARK.sub("", generated)
    for name, value in slots.items():
        generated = generated.replace(name, value)
    return generated


def match_against(template: str, candidate: str):
    parts = template_parts(template)
    slots, replaced, spans, replaced_spans, cursor = {}, {}, [], [], 0
    for index, part in enumerate(parts):
        if part[0] != "block":
            if part[0] == "text":
                if not candidate.startswith(part[1], cursor):
                    return None
                cursor += len(part[1])
                continue
            name = part[1]
            start = cursor
            if name in slots:
                value = slots[name]
                if not candidate.startswith(value, cursor):
                    return None
            else:
                marker = next_fixed(parts, index)
                if marker:
                    found = candidate.find(marker, cursor)
                    if found < 0:
                        return None
                    value = candidate[cursor:found]
                else:
                    value = candidate[cursor:]
                slots[name] = value
            cursor += len(slots[name])
            spans.append((start, cursor))
            continue
        trial = dict(slots)
        inner_end = consume_parts(slot_parts(part[2]), candidate, cursor, trial)
        if inner_end is not None:
            inner_cursor = cursor
            for inner in slot_parts(part[2]):
                if inner[0] == "text":
                    inner_cursor += len(inner[1])
                else:
                    value = trial.get(inner[1], "")
                    spans.append((inner_cursor, inner_cursor + len(value)))
                    inner_cursor += len(value)
            slots = trial
            cursor = inner_end
            continue
        marker = next_fixed(parts, index)
        start = cursor
        if marker:
            found = candidate.find(marker, cursor)
            if found < 0:
                return None
            replaced[part[1]] = candidate[cursor:found]
            cursor = found
        else:
            replaced[part[1]] = candidate[cursor:]
            cursor = len(candidate)
        replaced_spans.append((part[1], start, cursor))
    if cursor != len(candidate):
        return None
    generated = rebuild_template(template, slots, replaced)
    if generated != candidate:
        return None
    return {"fixed": sum(len(part[1]) for part in parts if part[0] == "text"),
            "replaced": list(replaced), "spans": spans, "replaced_spans": replaced_spans,
            "slots": {name: len(value) for name, value in slots.items()},
            "identical": True}


def catalog_block(template: str, text: str):
    if "__CATALOG_START__" not in template or "__CATALOG_END__" not in template:
        return None
    start = text.find("// __CATALOG_START__")
    end = text.find("// __CATALOG_END__")
    if start < 0 or end < 0:
        return None
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    return text[line_start:] if line_end < 0 else text[line_start:line_end + 1]


def match_template(template: str, text: str):
    """Prove that substituting slots rebuilds the corresponding block byte for byte.

    Extra prefix or suffix is not a whole-file match. Catalog members are compared
    on the marked block only. A BEGIN/END block may be replaced as a whole when the
    surrounding fixed text still matches exactly. Short pieces are not skipped.
    """
    found = match_against(template, text)
    if found:
        found["block"] = False
        found["offset"] = 0
        return found
    block = catalog_block(template, text)
    if block is None:
        return None
    found = match_against(template, block)
    if found:
        found["block"] = True
        found["offset"] = text.find(block)
        return found
    return None


def shingles(script: Script, size=20):
    """Token runs with literal values removed. The translation table is skipped."""
    skip = script.prop("i18n")
    low, high = (skip["at"], skip["stop"]) if skip else (0, 0)
    flat = []
    for index, token in enumerate(script.tokens):
        if low <= index < high:
            continue
        flat.append("S" if token.kind in {"str", "head", "middle", "tail"} else "N" if token.kind == "num" else
                    "R" if token.kind == "regex" else token.text)
    return {tuple(flat[i:i + size]) for i in range(len(flat) - size + 1)}


def families(scripts: dict, templates: dict, limit=0.5) -> dict:
    """Group scripts by shared template files and by similar code."""
    out = {"templates": {}, "similar": [], "related_pairs": []}
    for name, template in sorted(templates.items()):
        members = {}
        for key, script in scripts.items():
            found = match_template(template, script.text)
            if found:
                base = found.get("offset") or 0
                own = [(script.at(base + a), script.at(base + b), b - a) for a, b in found["spans"] if b - a > 0]
                members[key] = {"template_characters": found["fixed"], "characters": len(script.text),
                                "block": found["block"], "replaced_blocks": found["replaced"],
                                "replaced_spans": [{"name": name, "from": script.at(base + a),
                                                    "to": script.at(base + b), "characters": b - a}
                                                   for name, a, b in found.get("replaced_spans", [])],
                                "slots": found["slots"],
                                "own_spans": [{"from": a, "to": b, "characters": c} for a, b, c in own]}
        if members:
            out["templates"][name] = members
    sets = {key: shingles(script) for key, script in scripts.items()}
    parent = {key: key for key in scripts}

    def root(key):
        while parent[key] != key:
            key = parent[key]
        return key

    keys = sorted(scripts)
    for position, left in enumerate(keys):
        for right in keys[position + 1:]:
            small = min(len(sets[left]), len(sets[right]))
            if small < 50:
                continue
            share = len(sets[left] & sets[right]) / small
            if share >= 0.15:
                out["related_pairs"].append({"pair": [left, right], "share": round(share, 3)})
            if share >= limit:
                parent[root(right)] = root(left)
    groups = defaultdict(list)
    for key in keys:
        groups[root(key)].append(key)
    for members in groups.values():
        if len(members) < 2:
            continue
        common = set.intersection(*(sets[key] for key in members))
        out["similar"].append({"members": members, "common_share": {
            key: round(len(common) / max(1, len(sets[key])), 3) for key in members}})
    out["related_pairs"].sort(key=lambda row: -row["share"])
    out["similar"].sort(key=lambda row: (-len(row["members"]), row["members"]))
    return out


# --- whole directory ------------------------------------------------------------

def read_script(path: Path) -> tuple:
    data = path.read_bytes()
    if len(data) > MAX_SCRIPT_BYTES:
        return data, None, "over size limit"
    try:
        return data, data.decode("utf-8"), None
    except UnicodeDecodeError:
        return data, None, "not utf-8"


def unread_facts(reason: str) -> dict:
    return {"manifest": {"resolved": False, "unresolved": [reason], "domains_derived": False, "other_sites": [],
                         "methods": [], "setting_keys": [], "effective_domains": []},
            "addresses": {"declared": [], "undeclared": [], "bare_undeclared": [], "unclear": [], "dynamic": [],
                          "ip_literals": [], "schemes": {}},
            "dynamic_code": {name: [] for name in list(DYNAMIC_RAW) + ["timers", "computed_global", "computed_call",
                             "internals", "tampering", "markup", "frame_messages", "inspect"]},
            "encoding": {"base64_decode": [], "base64_encode": [], "char_codes": [], "decrypt": [],
                         "long_literals": [], "number_arrays": [], "hidden_characters": [],
                         "escape_density": 0, "escapes": 0, "mangled_names": 0, "compressed": False},
            "calls": {"requests": [], "through_helpers": [], "aliases": [], "store": [], "cookies": [],
                      "logs": [], "errors": [], "inspect": []},
            "egress": {"uploads": [], "bodies": [], "identifiers": [], "credential_headers": [],
                       "credential_flow": {}, "stored_identifiers": []},
            "hardcoded": [], "writes": [], "exit_lookups": [], "automatic": [], "query_credentials": [],
            "update_checks": [], "inspect": [], "priority_targets": [], "host_patterns": [], "self_allowed_hosts": [],
            "cursor_urls": [], "variable_subdomains": [],
            "tokenizer": {"balanced": True, "tokens": 0}, "text_review": "not possible", "unread_reason": reason}


def audit(directory: Path, ledger: Path, templates_dir: Path) -> dict:
    if is_network_path(directory) or is_network_path(ledger) or is_network_path(templates_dir):
        raise ValueError("Refusing a network path")
    check_path_prefixes(directory)
    check_path_prefixes(ledger)
    check_path_prefixes(templates_dir)
    if is_link(ledger) or not ledger.is_file():
        raise ValueError("Ledger is missing or is a link")
    index_path = confined_file(directory, "index.json")
    index = json.loads(index_path.read_bytes())["sources"]
    with ledger.open(encoding="utf-8-sig", newline="") as stream:
        records = {row["key"]: row for row in csv.DictReader(stream)}
    result = {"schema": SCHEMA, "sources": [], "companions": []}
    scripts, listed = {}, set()
    for entry in index:
        path = confined_file(directory, entry["file"])
        data, text, reason = read_script(path)
        listed.add(path.name)
        facts = analyse(text) if text is not None else unread_facts(reason)
        digest = hashlib.sha256(data).hexdigest()
        record, manifest = records.get(entry["key"], {}), facts["manifest"]
        differences = [name for name in ("key", "version", "type", "category") if manifest.get(name) != entry.get(name)]
        differences += [name for name, ok in (("ledger version", record.get("version") == entry["version"]),
                                              ("ledger sha256", record.get("sha256") == digest)) if not ok]
        companion_name = path.stem + "_entry.mjs"
        companion_present = companion_name in {item.name for item in directory.iterdir()}
        result["sources"].append({
            "key": entry["key"], "file": path.name, "bytes": len(data), "lines": line_count(data), "sha256": digest,
            "version": entry["version"], "status": record.get("status"), "differences": differences,
            "readable_counterpart": companion_name if companion_present else None, **facts})
        if facts["text_review"] == "possible" and text is not None:
            scripts[entry["key"]] = Script(text)
    for item in sorted(directory.iterdir(), key=lambda path: path.name):
        if item.suffix in {".js", ".mjs", ".cjs"} and item.name not in listed:
            path = confined_file(directory, item.name)
            data, text, reason = read_script(path)
            facts = analyse(text) if text is not None else unread_facts(reason)
            result["companions"].append({"key": path.stem, "file": path.name, "bytes": len(data),
                                         "sha256": hashlib.sha256(data).hexdigest(), **facts})
    template_root = templates_dir / "source-templates"
    check_path_prefixes(template_root)
    if is_link(templates_dir) or is_link(template_root) or not template_root.is_dir():
        raise ValueError("Template directory is missing or is a link")
    templates = {}
    for item in sorted(template_root.iterdir(), key=lambda path: path.name):
        if item.suffix == ".js":
            path = confined_file(template_root, item.name)
            templates[path.name] = path.read_bytes().decode("utf-8")
    result["families"] = families(scripts, templates)
    result["summary"] = summarise(result)
    return result


def summarise(result: dict) -> dict:
    rows = result["sources"] + result["companions"]
    out = {name: sorted(safe_label(row["file"]) for row in rows if test(row)) for name, test in CATEGORIES.items()}
    out["與清單或審查表不一致"] = sorted(safe_label(row["file"]) for row in result["sources"] if row["differences"])
    out["無法當成文字審查"] = sorted(safe_label(row["file"]) for row in rows if row.get("text_review") != "possible")
    return out


def print_summary(result: dict) -> None:
    print(f"外掛 {len(result['sources'])} 個，另有未列入清單的腳本 {len(result['companions'])} 個。")
    for name, files in result["summary"].items():
        print(f"{name}：{len(files)}" + (f"　{' '.join(safe_label(item) for item in files)}" if files else ""))
    for name, members in result["families"]["templates"].items():
        print(f"模板 {safe_label(name)}：{len(members)}　{' '.join(safe_label(item) for item in sorted(members))}")
    for group in result["families"]["similar"]:
        print(f"程式碼相似的一群：{len(group['members'])}　{' '.join(safe_label(item) for item in group['members'])}")
    unreadable = [safe_label(row["file"]) for row in result["sources"] if row["text_review"] != "possible"]
    print(f"無法以文字分析審查：{len(unreadable)}" + (f"　{' '.join(unreadable)}" if unreadable else ""))


# --- self-test ------------------------------------------------------------------

def plugin(body="", extra="", before=""):
    return (before + "\nPark.register({ key: 'demo', name: 'Demo', version: '0.0.1', type: 'comic', category: 'other',\n"
            "  homepage: 'https://example.com', domains: ['example.com'], " + extra + "\n"
            "  async feed(key, req) {\n    " + body + "\n  },\n});\n")


def cases():
    """Synthetic scripts per category: the first must be reported, the second must not."""
    account = "account: { type: 'password', %s async login(values) { return {}; } },"
    call = "await this.http.%s;"
    return {
        "宣告未能完全解析": (plugin(extra="media: makeMedia(),"), plugin(extra="media: MEDIA,", before="const MEDIA = {mode: 'native'};")),
        "未宣告網域": ("Park.register({key: 'demo', homepage: 'https://example.com/'});", plugin()),
        "宣告首頁以外的註冊網域": (plugin().replace("domains: ['example.com']", "domains: ['example.com', 'api.example.net']"),
                            plugin().replace("domains: ['example.com']", "domains: ['example.com', 'img.example.com']")),
        "宣告帳號": (plugin(extra=account % ""), plugin("const account = {type: 'password'};")),
        "宣告密碼欄位": (plugin(extra=account % "fields: [{key: 'password', label: 'x', secret: true}],"),
                   plugin(extra=account % "fields: [{key: 'email', label: 'x'}],")),
        "宣告自動維護帳號": (plugin(extra=account % "managedAccount: true,"), plugin(extra=account % "")),
        "宣告網頁登入": (plugin(extra=account % "loginUrl: 'https://example.com/login',"), plugin(extra=account % "")),
        "宣告第三方登入網域": (plugin(extra=account % "loginDomains: ['accounts.example.org'],"), plugin(extra=account % "loginDomains: [],")),
        "宣告讀取網頁本地儲存": (plugin(extra=account % "localStorageKeys: ['demo_key'],"), plugin(extra=account % "")),
        "宣告機密設定": (plugin(extra="settings: [{key: 'k', type: 'password'}],"), plugin(extra="settings: [{key: 'k', type: 'switch'}],")),
        "宣告瀏覽器網路": (plugin(extra="network: {mode: 'browser'},"), plugin(extra="network: {mode: 'native'},")),
        "宣告年齡門": (plugin(extra="network: {confirmation: {selector: '#gate'}},"), plugin(extra="network: {mode: 'auto'},")),
        "宣告媒體": (plugin(extra="media: {mode: 'native'},"), plugin("const media = {mode: 'native'};")),
        "宣告圖片網路": (plugin(extra="imageNetwork: {mode: 'browser'},"), plugin()),
        "宣告圖片標頭": (plugin(extra="imageHeaders: {Referer: 'https://example.com/'},"), plugin(extra="imageHeaders: {},")),
        "宣告聊天連線": (plugin(extra="chat: {domains: ['chat.example.com']},"), plugin("const chat = {};")),
        "啟動時執行": (plugin(extra="async init() {},"), plugin("this.init();")),
        "設定變更時執行": (plugin(extra="onSettingsChanged() {},"), plugin()),
        "啟動或設定變更時連線": (plugin(extra="async load() { await this.http.text('https://example.com/a'); }, async init() { await this.load(); },"),
                       plugin("await this.http.text('https://example.com/a');", "init() { this.cache = new Map(); this.cache.get('a'); },")),
        "計時器回呼裡連線": (plugin("setInterval(() => this.ping(), 5);", "ping() { this.http.get('https://example.com/'); },"),
                     plugin("await new Promise((done) => setTimeout(done, 5)); await this.http.get('https://example.com/');")),
        "開啟訂閱更新檢查": (plugin("Park.enableUpdateSubscriptions(Park.__pending, {});"), plugin("const a = 'enableUpdateSubscriptions';")),
        "開啟網頁內容": (plugin(extra="async webVideo(id) {},"), plugin(extra="async videos(id) {},")),
        "位址在宣告網域外": (plugin(r"const a = 'https:\/\/cdn.example.net\/x';"), plugin("const a = 'https://img.example.com/x'; // https://example.net/")),
        "裸網域在宣告網域外": (plugin("const a = ['cdn.example.net'];"), plugin("const a = ['img.example.com', 'index.html', 'this.http'];")),
        "主機在執行時組出": (plugin("const a = 'https://' + req.host + '/x';"), plugin("const a = 'https://example.com/' + req.path;")),
        "寫死位址字面值": (plugin("const a = ['192.0.2.7'];"), plugin("const a = 'Chrome/120.0.0.0'; const b = '2.2.1.3.3.4';")),
        "連線位址提示": (plugin(call % "get('https://example.com/', {connectAddress: req.ip})"), plugin(call % "get('https://example.com/')")),
        "不跟隨重新導向": (plugin(call % "get('https://example.com/', {followRedirects: false})"),
                    plugin(call % "get('https://example.com/', {followRedirects: true})")),
        "明文協定": (plugin(r"const a = 'http:\/\/example.com/';"), plugin("const a = 'https://example.com/'; const xhttp = {x: 1};")),
        "其他協定": (plugin("const a = 'magnet:?xt=urn:btih:' + req.hash;"), plugin("const a = 'https://example.com/';")),
        "eval": (plugin(r"\u0065val(req.code);"), plugin("const evaluate = 1; // eval is not used")),
        "Function 建構式": (plugin("new Function('return 1')();"), plugin("function Functional() {}")),
        "constructor 取用": (plugin("[]['constructor']['constructor']('return 1')();"), plugin("const constructors = 1;")),
        "字串計時器": (plugin("setTimeout('run()', 5);"), plugin("setTimeout(() => {}, 5);")),
        "計時器引數不明": (plugin("setTimeout(req.callback, 5);"), plugin("setTimeout(function () {}, 5);")),
        "動態載入模組": (plugin("await import(req.url);"), plugin("const important = (1);")),
        "WebAssembly": (plugin("await WebAssembly.instantiate(req.bytes);"), plugin("const assembly = 1;")),
        "背景工作執行緒": (plugin("new Worker(req.url);"), plugin("const networkers = 1;")),
        "動態程式碼字樣在註解裡": (plugin("/* eval(x) */ const a = 1;"), plugin("eval(req.code);")),
        "計算鍵存取全域物件": (plugin("globalThis[req.name]();"), plugin("const table = {}; table[req.name] = 1;")),
        "尋找網頁裡的腳本": (plugin("doc.querySelectorAll('head script[src]');"), plugin("doc.querySelectorAll('.description'); const a = 'script';")),
        "計算鍵呼叫自身方法": (plugin("this[req.name](1);"), plugin("const a = this[req.name];")),
        "取用執行環境內部": (plugin("Park.__native.request({});"), plugin("Park.enableUpdateSubscriptions(Park.__pending, {});")),
        "改寫全域或原型": (plugin("Array.prototype.map = null;"), plugin("const a = {}; a.map = null;")),
        "Base64 解碼": (plugin("atob(req.text);"), plugin("btoa(req.text);")),
        "字元碼組字": (plugin("String.fromCharCode(104, 105);"), plugin("Park.html.unescape(req.text);")),
        "解密": (plugin("Park.crypto.aesEcbDecrypt(req.a, req.b);"), plugin("Park.crypto.md5Hex(req.a);")),
        "長編碼字面值": (plugin("const a = '" + "QUJD" * 24 + "';"), plugin("const a = '" + "word " * 24 + "';")),
        "長數字陣列": (plugin("const a = [" + "1, " * 64 + "2];"), plugin("const a = [1, 2, 3];")),
        "跳脫序列密集": (plugin("const a = '" + r"\x41" * 40 + "';"), plugin(r"const a = '\u0041';")),
        "隱藏控制字元": (plugin("const a = 'x\u202ey';"), plugin("const a = '\u0645\u4e2d';")),
        "變形識別字": (plugin("const _0x1a2b = 1;"), plugin("const value = 0x1a2b;")),
        "壓縮產物": (plugin("a=b;" * 500), plugin("\n    ".join(["a = b;"] * 500) + "\n    const t = '" + "word " * 800 + "';")),
        "括號不成對": (plugin("const a = (1;"), plugin("const a = `x${[1].map((v) => `${v}`)}y`; const r = /[(]/;")),
        "讀取 Cookie": (plugin("await this.cookies.get('https://example.com/');"), plugin("await this.store.get('cookies');")),
        "寫入或清除 Cookie": (plugin("await this.cookies.set('https://example.com/', {a: '1'});"), plugin("await this.cookies.get('https://example.com/');")),
        "讀取持久化儲存": (plugin("this.store.get('route');"), plugin("new Map().get('route');")),
        "寫入持久化儲存": (plugin("this.store.set('route', 1);"), plugin("this.store.get('route');")),
        "儲存鍵在執行時決定": (plugin("this.store.set(req.key, 1);"), plugin("this.store.set('route', 1);")),
        "自設憑證類標頭": (plugin("headers.authorization = req.value;"), plugin(call % "get('https://example.com/', {headers: {Accept: '*/*'}})")),
        "憑證名稱進入請求": (plugin(call % "post('https://example.com/', {json: {password: values.password}})"),
                     plugin(call % "post('https://example.com/', {json: {author: values.author}})")),
        "憑證名稱放進網址參數": (plugin("url.searchParams.set('auth', value);"), plugin("url.searchParams.set('page', 2); const a = '?page=' + req.page;")),
        "憑證名稱進入儲存": (plugin("this.store.set('account', {token});"), plugin("this.store.set('token', null);")),
        "憑證名稱進入日誌或錯誤": (plugin("this.log({code: values.password});"), plugin("this.log({code: 'X'}); Park.error('HTTP', 'failed');")),
        "疑似寫死金鑰": (plugin(extra="API_KEY: 'demo-value-000000',"), plugin(extra="API_URL: 'https://example.com/a',")),
        "請求宣告網域外": (plugin(call % "text(`https://api.example.net/${req.id}`)"), plugin(call % "text(this.BASE + req.id)", "BASE: 'https://api.example.com/',")),
        "請求目標在執行時決定": (plugin(call % "text(req.url)"), plugin(call % "text(`https://${req.node}.example.com/`)")),
        "檔案或二進位上傳": (plugin(call % "post('https://example.com/', {multipart: {file: {}}})"), plugin(call % "post('https://example.com/', {form: {a: 1}})")),
        "送出請求內容": (plugin(call % "request({url: 'https://example.com/', method: 'POST', form: {a: 1}})"), plugin(call % "request({url: 'https://example.com/'})")),
        "寫入方法未標唯讀": (plugin("await this.send(req.url, {method: 'POST', form: {a: 1}});"),
                     plugin("await this.send(req.url, {method: 'POST', readOnly: true, form: {a: 1}}); if (req.method === 'POST') return;")),
        "寫入方法標為唯讀": (plugin(call % "post('https://example.com/', {readOnly: true, form: {a: 1}})"),
                     plugin(call % "post('https://example.com/', {form: {a: 1}})")),
        "查詢自己的出口位址": (plugin("await this.read(req.base + '/cdn-cgi/trace');"), plugin("const a = '/cdn-cgi/image/x.png'; // /cdn-cgi/trace")),
        "圖片反搜": (plugin(extra="async reverseSearch(image) {},"), plugin("this.reverseSearch();")),
        "產生識別碼或亂數": (plugin("await Park.crypto.uuid();"), plugin("const uuid = 1;")),
        "識別碼可能被保存": (plugin("this.store.set('id', await Park.crypto.uuid());"), plugin("await Park.crypto.uuid(); this.store.set('id', null);")),
        "日誌呼叫": (plugin("this.log({code: 'X'});"), plugin("Math.log(2);")),
        "日誌帶自由文字": (plugin("this.log('text ' + req.id);"), plugin("this.log({code: 'X'});")),
        "網路或儲存物件另有別名": (plugin("const http = this.http; await http.get('https://example.com/');"), plugin(call % "get('https://example.com/')")),
        "接收者不明的 HTTP 呼叫": (plugin("await source.http.post(url, {json: {password: req.password}});"),
                            plugin(call % "get('https://example.com/')")),
        "數字序號主機樣式": (plugin(before="const SITE = {hostPattern: '^(?:www\\\\.)?demo[0-9]+\\\\.com$'};"),
                      plugin(before="const SITE = {hostPattern: '^www\\\\.example\\\\.com$'};")),
        "核對清單取自網址自己而且同函式送出請求": (
            plugin("const u = new URL(req.url); if (Park.url.parse(u.href, this.BASE, [u.hostname])) await this.http.get(u.href);"),
            plugin("const u = new URL(req.url); if (Park.url.parse(u.href, this.BASE, ['example.com'])) await this.http.get(u.href);")),
        "核對清單取自網址自己而且其他函式送出請求": (
            plugin("await this.load(req.url);",
                   "cover(value) { const u = new URL(value); return Park.url.parse(u.href, u, [u.hostname]); },"
                   " async load(url) { await this.http.get(url); },"),
            plugin("await this.http.get('https://example.com/a');",
                   "cover(value) { const u = new URL(value); return Park.url.parse(u.href, u, [u.hostname]); },")),
        "分頁代碼裡的網址後來被請求": (
            plugin("const cursor = req.cursor; await this.http.get(cursor);"),
            plugin("const cursor = req.cursor; await this.http.get('https://example.com/?page=' + cursor);")),
        "主機的子網域由變數組出": (
            plugin("const url = 'https://' + req.owner + '.example.com/' + req.slug;"),
            plugin("const url = 'https://example.com/' + req.slug;")),
    }


def selftest() -> int:
    failures, checked, table = [], 0, cases()
    for name in CATEGORIES.keys() | table.keys():
        if name not in CATEGORIES or name not in table:
            failures.append(f"{name}: category and example do not pair up")
            continue
        for text, expected in zip(table[name], (True, False)):
            checked += 1
            if bool(CATEGORIES[name](analyse(text))) is not expected:
                failures.append(f"{name}: {'missed' if expected else 'reported by mistake'}")

    def expect(label, condition):
        nonlocal checked
        checked += 1
        if not condition:
            failures.append(label)

    # Details the categories do not show.
    facts = analyse(plugin("await this.http.post('https://example.net/in', {json: {email: 'a', password: values.password}});",
                           "account: { type: 'password', fields: [{key: 'email'}, {key: 'password', secret: true}] },"))
    row = facts["calls"]["requests"][0]
    expect("request details", (row["method"], row["place"], row["body"], row["names"]) == ("POST", "undeclared", ["json"], ["password"]))
    expect("enclosing method", row["in"] == "feed")
    expect("account fields", [f["key"] for f in facts["manifest"]["account"]["fields"]] == ["email", "password"])
    facts = analyse(plugin("await this.signIn(req.user, req.password);",
                           "async send(body) { await this.http.post('https://example.com/', {json: body}); },"
                           " async signIn(a, b) { return this.send({a, b}); }, other(password) {},"))
    expect("credential through helpers", [(r["helper"], r["names"]) for r in facts["calls"]["through_helpers"]] == [("signIn", ["password"])])
    facts = analyse(plugin("this.other(req.password);", "other(password) { return password; },"))
    expect("a call that sends nothing", not facts["calls"]["through_helpers"])
    facts = analyse(plugin("await this.http.post('https://example.com/', {json: {base64: image.base64}});"))
    expect("file inside a JSON body", len(facts["egress"]["uploads"]) == 1)
    facts = analyse(plugin("const a = '//cdn.example.org/x.png';", "BASE: HOME + '/api/',", "const HOME = 'https://example.com';"))
    expect("protocol-relative address", [h["host"] for h in facts["addresses"]["undeclared"]] == ["cdn.example.org"])
    facts = analyse(plugin("await this.http.get(this.BASE + 'x');", "BASE: HOME + '/api/',", "const HOME = 'https://example.com';"))
    expect("constant folding", facts["calls"]["requests"][0]["url"] == "https://example.com/api/x")
    facts = analyse(plugin("const a = /x/.test('y'); const b = 4 / 2 / 1; const c = 'https://cdn.example.org/';"))
    expect("division after a name is no pattern", [h["host"] for h in facts["addresses"]["undeclared"]] == ["cdn.example.org"])
    facts = analyse(plugin(extra="SECRET: 'demo-value-000000',"))
    expect("keys are recorded without their value", "demo-value" not in json.dumps(facts, ensure_ascii=False))
    expect("key position", facts["hardcoded"] and facts["hardcoded"][0]["length"] == 17)

    mixed = "demovalue-" + "1" * 8
    facts = analyse(plugin("Park.crypto.md5Hex('" + mixed + "' + req.id);"))
    expect("key mixed into a hash", [row["length"] for row in facts["hardcoded"]] == [len(mixed)] and mixed not in json.dumps(facts["hardcoded"]))
    expect("key passed to a hash", analyse(plugin("const a = 1;", before="Park.crypto.hmacSha256Hex('" + mixed + "', text);"))["hardcoded"])
    expect("joined text without a hash", not analyse(plugin("const a = '" + mixed + "' + req.id;"))["hardcoded"])
    expect("site-specific session headers", [h["name"] for h in analyse(plugin("headers['demo-session-id'] = req.value;"))["egress"]["credential_headers"]]
           == ["demo-session-id"])
    expect("ordinary headers", not analyse(plugin("headers['demo-session-type'] = req.value;"))["egress"]["credential_headers"])
    facts = analyse(plugin("await this.http.post('https://example.com/', {form: {uh: me.modhash, ipb_pass_hash: 1}});"))
    expect("less usual credential names", facts["calls"]["requests"][0]["names"] == ["ipb_pass_hash", "modhash"])
    facts = analyse(plugin().replace("https://example.com", "https://www.example.co.jp").replace("['example.com']", "['example.co.jp', 'other.co.jp']"))
    expect("sites under a short second level", facts["manifest"]["other_sites"] == ["other.co.jp"])

    query = "const a = 'https://example.com/a.m3u8?pkey=" + "demo" * 4 + "';"
    facts = analyse(plugin(query))
    expect("key in an address", [row["length"] for row in facts["hardcoded"]] == [16] and "demodemo" not in json.dumps(facts["hardcoded"]))
    expect("short query value", not analyse(plugin("const a = 'https://example.com/?key=demo';"))["hardcoded"])
    def query_names(body):
        return [row["names"] for row in analyse(plugin(body))["query_credentials"]]
    expect("credential in a template address", query_names("const a = `https://example.com/?id=1&token=${value}`;") == [["token"]])
    expect("credential in request parameters", query_names("await this.http.get('https://example.com/', {params: {csrf: value}});") == [["csrf"]])
    expect("parameter named by its value", query_names("url.searchParams.set('aid', data.token);") == [["token"]])
    facts = analyse(plugin("const a = 1;", "load() { return this.http.get('https://example.com/'); }, onSettingsChanged() { setTimeout(this.load, 5); },"))
    expect("a timer that gets a function by name", [(row["hook"], row["requests"]) for row in facts["automatic"]] == [("setTimeout", [3])])

    expect("option names are no keys", not analyse(plugin(extra="feeds: [{key: 'popularRanking', label: 'x'}],"))["hardcoded"])
    expect("nested key", analyse(plugin("decrypt({key: 'popularRanking', iv: 1});"))["hardcoded"])
    facts = analyse("/* banner */ new Function(x); [].constructor;" + plugin())
    expect("code on the line of a comment", CATEGORIES["Function 建構式"](facts) and CATEGORIES["constructor 取用"](facts))
    expect("code before a comment", CATEGORIES["Function 建構式"](analyse("new Function(x); /* note */" + plugin())))
    facts = analyse(plugin("const a = 'https://cdn.' + 'example.org/' + req.id;"))
    expect("address from joined pieces", "cdn.example.org" in [h["host"] for h in facts["addresses"]["undeclared"]])
    facts = analyse(plugin(extra=r"linkPatterns: ['example\\.org/g/(\\d+)'],"))
    expect("address inside a pattern text", "example.org" in [h["host"] for h in facts["addresses"]["bare_undeclared"]])
    facts = analyse("Park.register({key: 'demo', homepage: 'https://example.com/', a: 'https://cdn.example.com/', b: 'https://example.net/'});")
    expect("derived site", [h["host"] for h in facts["addresses"]["undeclared"]] == ["example.net"])
    expect("character classes are no hosts", not analyse(plugin(r"const a = /https:\/\/[^\/]+/;"))["addresses"]["undeclared"])

    facts = analyse(plugin("return this.cover(await this.http.get(req.url));",
                           "cover(value) { const u = new URL(value); return Park.url.parse(u.href, u, [u.hostname]); },"))
    expect("a self-written allow list without a request", [(row["in"], row["requests"]) for row in facts["self_allowed_hosts"]] == [("cover", [])])
    facts = analyse(plugin("const u = new URL(req.url); if (!Park.url.parse(u.href, u, ['example.com', u.hostname])) return; await this.http.get(u.href);"))
    expect("a self-written host among fixed ones", [row["requests"] for row in facts["self_allowed_hosts"]] == [[facts["calls"]["requests"][0]["line"]]])
    facts = analyse(plugin("const u = new URL(req.url); Park.url.parse(u.href, u, [u.hostname]); await this.http.get('https://example.com/a');"))
    expect("a self-written allow list next to a fixed request", [row["requests"] for row in facts["self_allowed_hosts"]] == [[]])

    def marks(body):
        return [(row["method"], row["read_only"]) for row in analyse(plugin(body))["writes"]]
    expect("method given as an argument", marks("await this.call('DELETE', req.url);") == [("DELETE", False)])
    expect("method chosen at run time", marks("await this.http.request({url: req.url, method: req.on ? 'POST' : 'DELETE'});")
           == [("POST", False), ("DELETE", False)])
    expect("a post call is listed once", marks("await this.http.post('https://example.com/', {form: {a: 1}});") == [("POST", False)])
    expect("readOnly decided at run time", marks("await this.send({method: 'POST', readOnly: req.safe});") == [("POST", False)])
    expect("exit lookup behind a base address", analyse(plugin("await this.http.get(this.BASE + 'cdn-cgi/trace');"))["exit_lookups"])
    local = "const options = {...extra, readOnly: true}; await this.http.post('https://example.com/', options);"
    expect("readOnly in a local constant", marks(local) == [("POST", True)])
    expect("readOnly that a spread may replace", marks(local.replace("{...extra, readOnly: true}", "{readOnly: true, ...extra}")) == [("POST", False)])
    expect("a constant of another function", analyse(plugin("await this.http.post('https://example.com/', options);",
           "other() { const options = {readOnly: true}; },"))["writes"] == [{"line": 5, "in": "feed", "method": "POST", "read_only": False}])
    expect("nested readOnly does not count", marks("await this.send({method: 'POST', form: {readOnly: true}});") == [("POST", False)])

    # Families: a template with fixed pieces, a changed copy, and similar code.
    template = "const SITE = __SITE__;\n// BEGIN READS\nfunction read() { return 1; }\n// END READS\nrun(SITE);\n"
    matched = match_template(template, "const SITE = {a: 1};\nfunction read() { return 1; }\nrun(SITE);\n")
    expect("template match", matched is not None)
    expect("slot spans are listed", bool(matched and matched["spans"] and matched["block"] is False))
    swapped = match_template(template, "const SITE = {a: 1};\nfunction other() {}\nrun(SITE);\n")
    expect("replaced block", swapped is not None and swapped["replaced"] == ["READS"] and swapped["replaced_spans"])
    expect("changed template text", match_template(template, "const SITE = {a: 1};\nrun(OTHER);\n") is None)
    expect("missing short piece", match_template("start __X__);__Y__finish", "start A+Bfinish") is None)
    expect("extra prefix and suffix", match_template("first __X__second", "prefix first anything second suffix") is None)
    filled = match_template("first __X__second", "first anything second")
    expect("exact slot fill", filled is not None and filled["spans"] == [(6, 15)])
    expect("newline difference is not a match", match_template("A\r\n__X__.", "A\nB.") is None)
    expect("same newlines still match", match_template("A\n__X__.", "A\nB.") is not None)
    shared = "\n    ".join(f"const v{i} = await this.http.text('https://example.com/' + {i}); if (v{i}) this.use(v{i}, {i});" for i in range(12))
    other = "\n    ".join(f"for (let n{i} = 0; n{i} < {i}; n{i}++) {{ list.push(n{i} * 2, [n{i}]); }}" for i in range(12))
    groups = families({"a": Script(plugin(shared)), "b": Script(plugin(shared.replace("com/", "com/b/"))), "c": Script(plugin(other))}, {})
    expect("similar code", [group["members"] for group in groups["similar"]] == [["a", "b"]])

    facts = analyse(plugin("[]['filter']['con'+'structor'](x)();"))
    expect("concatenated constructor", CATEGORIES["constructor 取用"](facts))
    facts = analyse(plugin("const {http:h}=this; h.get(req.url);"))
    expect("destructured http rename", [row["place"] for row in facts["calls"]["requests"]] == ["dynamic"])
    facts = analyse(plugin("const h = source.http; await h.get(req.url);"))
    expect("stored named http then called", [row["place"] for row in facts["calls"]["requests"]] == ["dynamic"])
    facts = analyse(plugin("const {http:h}=source; await h.get(req.url);"))
    expect("destructured named http rename", [row["place"] for row in facts["calls"]["requests"]] == ["dynamic"])
    facts = analyse(plugin("this['http']['get'](req.url);"))
    expect("double bracket http", [row["place"] for row in facts["calls"]["requests"]] == ["dynamic"])
    facts = analyse(plugin("const q={password:req.password};this.http.post(req.url,{json:q});"))
    expect("credential wrapped in an object", any("request" in sinks for sinks in facts["egress"]["credential_flow"].values()))
    facts = analyse(plugin("this.store['set']('demo', 1);"))
    expect("bracket store call", any(row["call"] == "set" for row in facts["calls"]["store"]))
    facts = analyse(plugin("const id = this.store.get('clientId'); const headers = {}; headers['x-client-id'] = id;",
                           "async init() { this.store.set('clientId', req.id); },"))
    expect("stored identifier reused in a header", facts["egress"]["stored_identifiers"])
    facts = analyse(plugin("Park.enableUpdateSubscriptions(Park.__pending, {});"))
    expect("subscription is automatic", any(row["hook"] == "subscription" for row in facts["automatic"]))
    facts = analyse(plugin("await this.http.get('https://example.com/' + req.id);"))
    expect("fixed origin and variable path", facts["calls"]["requests"][0]["target"] == "fixed_origin_variable_path")
    facts = analyse(plugin("await this.http.get(req.url);"))
    expect("target from input", facts["calls"]["requests"][0]["target"] == "from_response_store_input")
    facts = analyse(plugin("const BASE = 'https://example.com'; await this.http.get(other + BASE);"))
    expect("unknown prefix before a fixed address", facts["calls"]["requests"][0]["target"] == "unknown"
           and facts["calls"]["requests"][0]["priority"] is True)
    facts = analyse(plugin("const r = this.http.ensureOk(await this.http.get('https://example.com/')); const data = r.json();"))
    expect("response json is not a request", [row["call"] for row in facts["calls"]["requests"]] == ["get"])
    facts = analyse(plugin("await source.http.post(url, {json: {password: req.password}});"))
    row = facts["calls"]["requests"][0]
    expect("named receiver http is listed", row.get("receiver_unknown") and row["method"] == "POST"
           and row.get("body") == ["json"] and "password" in row["names"])
    expect("named receiver inspect names body and credentials",
           facts["inspect"] and facts["inspect"][0]["body"] and facts["inspect"][0]["credentials"])
    facts = analyse(plugin(extra="chat: {domains: ['chat.example.com', ...Array.from({length: 2}, (_, i) => 'n' + (i + 1) + '.example.com')]},"))
    expect("Array.from of a short literal list", facts["manifest"].get("chat", {}).get("domains")
           == ["chat.example.com", "n1.example.com", "n2.example.com"] and "chat" not in facts["manifest"]["unresolved"])
    facts = analyse(plugin("await this.load('https://example.com/a');",
                           "async load(url) { await this.http.get(url); },"))
    expect("helper address from a literal call site", facts["calls"]["requests"][0].get("helper_resolved") is True
           and facts["calls"]["requests"][0]["call_sites"][0]["url"] == "https://example.com/a")
    expect("plain file name", PLAIN_NAME.fullmatch("demo.js") and not PLAIN_NAME.fullmatch("../demo.js"))
    expect("line count without newline", line_count(b"abc") == 1 and line_count(b"abc\n") == 1)
    expect("escaped summary name", "\\x00" in safe_label("a\x00b"))

    import tempfile
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        sources = root / "sources"
        sources.mkdir()
        (sources / "index.json").write_text('{"sources":[{"key":"demo","file":"../demo.js","version":"0.0.1"}]}', encoding="utf-8")
        (root / "demo.js").write_text(plugin(), encoding="utf-8")
        ledger = root / "sources.csv"
        ledger.write_text("key,version,sha256,status,evidence\n", encoding="utf-8")
        try:
            audit(sources, ledger, root)
            expect("reject parent path in index", False)
        except ValueError:
            expect("reject parent path in index", True)
        (sources / "index.json").write_text('{"sources":[{"key":"demo","file":"demo.js","version":"0.0.1"}]}', encoding="utf-8")
        (sources / "demo.js").write_bytes(b"\xff")
        (root / "source-templates").mkdir()
        result = audit(sources, ledger, root)
        expect("non utf-8 stays in the report", result["sources"][0]["text_review"] == "not possible"
               and result["sources"][0].get("unread_reason") == "not utf-8")
        (sources / "demo.js").write_bytes(b"Park.register({key:'demo'});")
        result = audit(sources, ledger, root)
        expect("line count without final newline", result["sources"][0]["lines"] == 1)
        target = root / "out.json"
        write_atomic(target, "{}\n")
        expect("atomic write", target.read_text(encoding="utf-8") == "{}\n")
        source = sources / "demo.js"
        source.write_bytes(b"demo")
        linked = root / "other.tmp"
        try:
            os.link(source, linked)
            write_atomic(root / "other", "new")
            expect("hard-linked temporary name is not used", source.read_bytes() == b"demo")
        except OSError:
            expect("hard-linked temporary name is not used", True)
        try:
            prepare_output(sources / "new" / "out.json", sources)
            expect("output under sources is refused", False)
        except ValueError:
            expect("output under sources is refused", True)
        assets = root / "assets"
        nested = assets / "sources"
        nested.mkdir(parents=True)
        sneaky = assets / "new" / ".." / "sources" / "file.json"
        try:
            prepare_output(sneaky, nested)
            expect("parent segment through a missing directory is refused", False)
        except ValueError:
            expect("parent segment through a missing directory is refused", True)
        expect("parent segment did not create a directory", not (assets / "new").exists())
        if os.name == "nt":
            extended = Path("\\\\?\\" + str(nested / "result2.json"))
            try:
                prepare_output(extended, nested)
                expect("extended local path is refused", False)
            except ValueError:
                expect("extended local path is refused", True)
            dotted = nested.parent / "sources." / "result3.json"
            try:
                prepare_output(dotted, nested)
                expect("trailing-dot directory is refused", False)
            except ValueError:
                expect("trailing-dot directory is refused", True)
        expect("refused outputs were not written", not any(nested.glob("result*")) and not (nested / "file.json").exists())
        facts = analyse(plugin("const current = req.cursor; await this.load(current); cursor = next.href;",
                               "async load(url) { await this.http.get(url); },"))
        expect("cursor url passed through a helper is listed", bool(facts["cursor_urls"]))
        facts = analyse(plugin("const cursor = 1; await this.http.get('https://example.com/?page=' + cursor);"))
        expect("numeric cursor on a fixed origin is not listed", not facts["cursor_urls"])
        facts = analyse(plugin("const url = `https://${req.owner}.example.com/` + req.slug;"))
        expect("template subdomain is listed", bool(facts["variable_subdomains"]))
        try:
            check_path_prefixes(Path("//localhost/share/out.json"))
            expect("network path is refused", False)
        except ValueError:
            expect("network path is refused", True)
        parent = root / "assets"
        try:
            if hasattr(os, "symlink"):
                pass
            import _winapi
            _winapi.CreateJunction(str(root), str(parent))
            try:
                audit(parent / "sources", ledger, root)
                expect("ancestor junction is refused", False)
            except ValueError:
                expect("ancestor junction is refused", True)
            finally:
                parent.rmdir()
        except (AttributeError, OSError):
            expect("ancestor junction is refused", True)
        template_dir = root / "source-templates"
        (template_dir / "demo.js").write_bytes(b"A\r\nSITE.")
        (sources / "demo.js").write_bytes(b"A\nSITE.")
        (sources / "index.json").write_text('{"sources":[{"key":"demo","file":"demo.js","version":"0.0.1"}]}', encoding="utf-8")
        result = audit(sources, ledger, root)
        members = result["families"]["templates"].get("demo.js", {})
        expect("template CRLF does not match LF member", "demo" not in members)

    if failures:
        print("Self-test failed:", file=sys.stderr)
        for failure in sorted(failures):
            print("  " + failure, file=sys.stderr)
        return 1
    print(f"Self-test passed: {checked} checks, {len(CATEGORIES)} categories with a hit and a miss each.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Offline inventory of plugin scripts. Nothing is executed.")
    parser.add_argument("--out", type=Path, help=f"output file (default {DEFAULT_OUT.relative_to(ROOT).as_posix()})")
    parser.add_argument("--summary", action="store_true", help="print counts and file names; writes a file only with --out")
    parser.add_argument("--selftest", action="store_true", help="check the searches against built-in synthetic scripts")
    options = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    if options.selftest:
        return selftest()
    out = options.out or (None if options.summary else DEFAULT_OUT)
    if out is not None:
        try:
            if is_network_path(out) or is_network_path(SOURCES) or is_network_path(LEDGER) or is_network_path(TOOLS):
                print("Refusing a network path.", file=sys.stderr)
                return 1
            prepare_output(out, SOURCES)
            check_path_prefixes(SOURCES)
            check_path_prefixes(LEDGER)
            check_path_prefixes(TOOLS)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 1
        except OSError:
            print("Refusing to write to an unresolved output path.", file=sys.stderr)
            return 1
    try:
        result = audit(SOURCES, LEDGER, TOOLS)
        if out is not None:
            write_atomic(out, json.dumps(result, ensure_ascii=False, indent=1) + "\n", SOURCES)
            prepare_output(out, SOURCES)
    except (OSError, ValueError, KeyError, csv.Error, UnicodeDecodeError) as exc:
        print(f"Audit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if options.summary:
        print_summary(result)
    else:
        unreadable = sum(row["text_review"] != "possible" for row in result["sources"])
        print(f"Scripts: {len(result['sources'])}, other scripts: {len(result['companions'])}, "
              f"not reviewable as text: {unreadable}.")
    if out is not None:
        print(f"Written: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
