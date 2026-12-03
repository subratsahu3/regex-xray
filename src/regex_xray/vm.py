"""Regex parser, bounded backtracking trace VM, and ReDoS complexity profiler."""

from __future__ import annotations

from dataclasses import asdict, dataclass


class RegexSyntaxError(ValueError):
    """Raised when a regex pattern cannot be parsed."""


@dataclass(frozen=True)
class TraceStep:
    step: int
    pos: int
    action: str
    node_label: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TraceResult:
    pattern: str
    text: str
    matched: bool
    match_span: tuple[int, int] | None
    steps_taken: int
    backtracks: int
    aborted: bool
    trace: list[TraceStep]

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern,
            "text": self.text,
            "matched": self.matched,
            "match_span": list(self.match_span) if self.match_span else None,
            "steps_taken": self.steps_taken,
            "backtracks": self.backtracks,
            "aborted": self.aborted,
            "trace": [t.to_dict() for t in self.trace],
        }


@dataclass
class ReDoSReport:
    pattern: str
    static_warnings: list[str]
    probe_char: str
    scaling_points: list[tuple[int, int, bool]]
    classification: str
    suggested_rewrite: str | None

    def to_dict(self) -> dict:
        return asdict(self)


# AST Node definitions
class _Node:
    pass


@dataclass
class _Seq(_Node):
    items: list[_Node]


@dataclass
class _Alt(_Node):
    branches: list[_Node]


@dataclass
class _Lit(_Node):
    ch: str


@dataclass
class _Any(_Node):
    pass


@dataclass
class _Anchor(_Node):
    kind: str  # '^' or '$'


@dataclass
class _CharClass(_Node):
    negated: bool
    ranges: list[tuple[str, str]]
    singles: set[str]
    presets: set[str]

    def matches(self, c: str) -> bool:
        hit = c in self.singles or any(lo <= c <= hi for lo, hi in self.ranges)
        if not hit:
            for p in self.presets:
                if p == "d" and c.isdigit():
                    hit = True
                elif p == "w" and (c.isalnum() or c == "_"):
                    hit = True
                elif p == "s" and c.isspace():
                    hit = True
        return (not hit) if self.negated else hit


@dataclass
class _Repeat(_Node):
    child: _Node
    min_rep: int
    max_rep: int | None
    label: str


@dataclass
class _Group(_Node):
    child: _Node


class _Parser:
    def __init__(self, pattern: str) -> None:
        self.p = pattern
        self.i = 0

    def parse(self) -> _Node:
        node = self._parse_alt()
        if self.i != len(self.p):
            raise RegexSyntaxError(f"Unexpected character '{self.p[self.i]}' at index {self.i}")
        return node

    def _parse_alt(self) -> _Node:
        branches = [self._parse_seq()]
        while self.i < len(self.p) and self.p[self.i] == "|":
            self.i += 1
            branches.append(self._parse_seq())
        return branches[0] if len(branches) == 1 else _Alt(branches)

    def _parse_seq(self) -> _Node:
        items: list[_Node] = []
        while self.i < len(self.p) and self.p[self.i] not in "|)":
            atom = self._parse_atom()
            atom = self._parse_quantifier(atom)
            items.append(atom)
        return _Seq(items)

    def _parse_atom(self) -> _Node:
        ch = self.p[self.i]
        if ch == "(":
            self.i += 1
            if self.p[self.i : self.i + 2] == "?:":
                self.i += 2
            inner = self._parse_alt()
            if self.i >= len(self.p) or self.p[self.i] != ")":
                raise RegexSyntaxError("Unclosed group '('")
            self.i += 1
            return _Group(inner)
        if ch == "[":
            return self._parse_class()
        if ch == ".":
            self.i += 1
            return _Any()
        if ch in "^$":
            self.i += 1
            return _Anchor(ch)
        if ch == "\\":
            self.i += 1
            if self.i >= len(self.p):
                raise RegexSyntaxError("Trailing backslash")
            esc = self.p[self.i]
            self.i += 1
            if esc in {"d", "w", "s"}:
                return _CharClass(False, [], set(), {esc})
            return _Lit(esc)
        if ch in "*+?{":
            raise RegexSyntaxError(f"Nothing to repeat before '{ch}' at index {self.i}")
        self.i += 1
        return _Lit(ch)

    def _parse_class(self) -> _CharClass:
        self.i += 1
        negated = False
        if self.i < len(self.p) and self.p[self.i] == "^":
            negated = True
            self.i += 1
        singles: set[str] = set()
        ranges: list[tuple[str, str]] = []
        presets: set[str] = set()
        while self.i < len(self.p) and self.p[self.i] != "]":
            c = self.p[self.i]
            self.i += 1
            if c == "\\" and self.i < len(self.p):
                esc = self.p[self.i]
                self.i += 1
                if esc in {"d", "w", "s"}:
                    presets.add(esc)
                else:
                    singles.add(esc)
                continue
            if self.i + 1 < len(self.p) and self.p[self.i] == "-" and self.p[self.i + 1] != "]":
                end_c = self.p[self.i + 1]
                self.i += 2
                ranges.append((c, end_c))
            else:
                singles.add(c)
        if self.i >= len(self.p) or self.p[self.i] != "]":
            raise RegexSyntaxError("Unclosed character class '['")
        self.i += 1
        return _CharClass(negated, ranges, singles, presets)

    def _parse_quantifier(self, atom: _Node) -> _Node:
        if self.i >= len(self.p):
            return atom
        q = self.p[self.i]
        if q == "*":
            self.i += 1
            return _Repeat(atom, 0, None, "*")
        if q == "+":
            self.i += 1
            return _Repeat(atom, 1, None, "+")
        if q == "?":
            self.i += 1
            return _Repeat(atom, 0, 1, "?")
        if q == "{":
            close = self.p.find("}", self.i + 1)
            if close == -1:
                raise RegexSyntaxError("Unclosed '{m,n}' quantifier")
            body = self.p[self.i + 1 : close]
            parts = body.split(",")
            try:
                if len(parts) == 1:
                    m = int(parts[0])
                    n: int | None = m
                elif len(parts) == 2:
                    m = int(parts[0])
                    n = int(parts[1]) if parts[1].strip() else None
                else:
                    raise ValueError
            except ValueError as exc:
                raise RegexSyntaxError(f"Invalid quantifier {{{body}}}") from exc
            self.i = close + 1
            return _Repeat(atom, m, n, f"{{{body}}}")
        return atom


class _BudgetExceeded(Exception):
    pass


def _describe_node(node: _Node) -> str:
    if isinstance(node, _Lit):
        return f"'{node.ch}'"
    if isinstance(node, _Any):
        return "."
    if isinstance(node, _Anchor):
        return node.kind
    if isinstance(node, _CharClass):
        return "[...]"
    if isinstance(node, _Repeat):
        return f"repeat({node.label})"
    if isinstance(node, _Alt):
        return "alt(|)"
    if isinstance(node, _Group):
        return "(...)"
    return "seq"


def trace_regex(
    pattern: str,
    text: str,
    *,
    max_steps: int = 5000,
    record_trace: bool = True,
) -> TraceResult:
    """Execute a bounded backtracking regex trace against text."""
    ast_root = _Parser(pattern).parse()
    trace: list[TraceStep] = []
    steps = 0
    backtracks = 0
    aborted = False

    def step(pos: int, action: str, label: str) -> None:
        nonlocal steps
        steps += 1
        if record_trace and len(trace) < 1500:
            trace.append(TraceStep(step=steps, pos=pos, action=action, node_label=label))
        if steps > max_steps:
            raise _BudgetExceeded()

    def match_node(node: _Node, pos: int, cont) -> int | None:
        nonlocal backtracks
        if isinstance(node, _Lit):
            if pos < len(text) and text[pos] == node.ch:
                step(pos, "MATCH", f"'{node.ch}'")
                return cont(pos + 1)
            step(pos, "FAIL", f"'{node.ch}'")
            return None

        if isinstance(node, _Any):
            if pos < len(text) and text[pos] != "\n":
                step(pos, "MATCH", ".")
                return cont(pos + 1)
            step(pos, "FAIL", ".")
            return None

        if isinstance(node, _Anchor):
            ok = (pos == 0) if node.kind == "^" else (pos == len(text))
            step(pos, "MATCH" if ok else "FAIL", node.kind)
            return cont(pos) if ok else None

        if isinstance(node, _CharClass):
            if pos < len(text) and node.matches(text[pos]):
                step(pos, "MATCH", "[...]")
                return cont(pos + 1)
            step(pos, "FAIL", "[...]")
            return None

        if isinstance(node, _Group):
            return match_node(node.child, pos, cont)

        if isinstance(node, _Seq):
            def run_seq(idx: int, cur_pos: int) -> int | None:
                if idx == len(node.items):
                    return cont(cur_pos)
                return match_node(node.items[idx], cur_pos, lambda np: run_seq(idx + 1, np))

            return run_seq(0, pos)

        if isinstance(node, _Alt):
            for bi, branch in enumerate(node.branches):
                step(pos, "TRY", f"branch#{bi + 1}")
                res = match_node(branch, pos, cont)
                if res is not None:
                    return res
                backtracks += 1
                step(pos, "BACKTRACK", f"branch#{bi + 1}")
            return None

        if isinstance(node, _Repeat):
            def run_rep(count: int, cur_pos: int) -> int | None:
                nonlocal backtracks
                if node.max_rep is None or count < node.max_rep:
                    step(cur_pos, "TRY", f"{_describe_node(node.child)}{node.label}#{count + 1}")
                    # Prevent infinite empty-match loops
                    res = match_node(
                        node.child,
                        cur_pos,
                        lambda np: (run_rep(count + 1, np) if np > cur_pos else (cont(np) if count + 1 >= node.min_rep else None)),
                    )
                    if res is not None:
                        return res
                    if count >= node.min_rep:
                        backtracks += 1
                        step(cur_pos, "BACKTRACK", f"exit {node.label}@{count}")
                if count >= node.min_rep:
                    return cont(cur_pos)
                return None

            return run_rep(0, pos)

        return cont(pos)

    matched_span: tuple[int, int] | None = None
    try:
        for start in range(len(text) + 1):
            end_pos = match_node(ast_root, start, lambda p: p)
            if end_pos is not None:
                step(end_pos, "ACCEPT", "DONE")
                matched_span = (start, end_pos)
                break
            if start < len(text):
                backtracks += 1
    except _BudgetExceeded:
        aborted = True

    return TraceResult(
        pattern=pattern,
        text=text,
        matched=matched_span is not None,
        match_span=matched_span,
        steps_taken=steps,
        backtracks=backtracks,
        aborted=aborted,
        trace=trace,
    )


def _detect_static_redos_warnings(node: _Node, inside_unbounded_repeat: bool = False) -> list[str]:
    warnings: list[str] = []
    if isinstance(node, _Repeat):
        unbounded = node.max_rep is None or (node.max_rep - node.min_rep) > 5
        if unbounded and inside_unbounded_repeat:
            warnings.append("Nested unbounded quantifier detected (classic exponential ReDoS pattern).")
        warnings.extend(_detect_static_redos_warnings(node.child, inside_unbounded_repeat or unbounded))
    elif isinstance(node, _Group):
        warnings.extend(_detect_static_redos_warnings(node.child, inside_unbounded_repeat))
    elif isinstance(node, _Seq):
        for item in node.items:
            warnings.extend(_detect_static_redos_warnings(item, inside_unbounded_repeat))
    elif isinstance(node, _Alt):
        if inside_unbounded_repeat and len(node.branches) >= 2:
            warnings.append("Alternation inside repeated group can cause overlapping backtracking paths.")
        for br in node.branches:
            warnings.extend(_detect_static_redos_warnings(br, inside_unbounded_repeat))
    return list(dict.fromkeys(warnings))


def _guess_probe_char(node: _Node) -> str:
    if isinstance(node, _Lit):
        return node.ch
    if isinstance(node, _CharClass):
        for cand in "a1_":
            if node.matches(cand):
                return cand
    if isinstance(node, _Group):
        return _guess_probe_char(node.child)
    if isinstance(node, _Repeat):
        return _guess_probe_char(node.child)
    if isinstance(node, _Seq) and node.items:
        return _guess_probe_char(node.items[0])
    if isinstance(node, _Alt) and node.branches:
        return _guess_probe_char(node.branches[0])
    return "a"


def analyze_redos(pattern: str, *, max_steps: int = 8000) -> ReDoSReport:
    """Profile backtracking scaling across increasing adversarial inputs to detect ReDoS."""
    ast_root = _Parser(pattern).parse()
    warnings = _detect_static_redos_warnings(ast_root)
    probe = _guess_probe_char(ast_root)
    suffix = "!" if probe != "!" else "~"

    points: list[tuple[int, int, bool]] = []
    for n in (4, 8, 12, 16, 20):
        sample = (probe * n) + suffix
        res = trace_regex(pattern, sample, max_steps=max_steps, record_trace=False)
        points.append((n, res.steps_taken, res.aborted))

    aborted_any = any(ab for _, _, ab in points)
    max_steps_seen = max(st for _, st, _ in points)
    tail_growth = (points[-1][1] / max(1, points[-2][1])) if len(points) >= 2 else 1.0
    if aborted_any or (tail_growth >= 2.5 and max_steps_seen > 300):
        classification = "EXPONENTIAL (ReDoS Vulnerable)"
    elif points[-1][1] > points[0][1] * 4 and max_steps_seen > 150:
        classification = "QUADRATIC / POLYNOMIAL"
    else:
        classification = "LINEAR / SAFE"

    rewrite: str | None = None
    if "(" in pattern and ("+)+" in pattern or "*)+" in pattern or "+)*" in pattern):
        rewrite = "Flatten nested quantifiers: replace '(x+)+' with 'x+' (or use an atomic/possessive group)."
    elif warnings and classification != "LINEAR / SAFE":
        rewrite = "Make repeated alternations mutually exclusive so at most one branch can match any prefix."
    elif classification == "QUADRATIC / POLYNOMIAL" and not pattern.startswith("^"):
        rewrite = "Anchor the pattern with '^' if matching from start of string to eliminate O(N^2) start-position retries."

    return ReDoSReport(
        pattern=pattern,
        static_warnings=warnings,
        probe_char=probe,
        scaling_points=points,
        classification=classification,
        suggested_rewrite=rewrite,
    )
