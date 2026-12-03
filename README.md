# Regex X-Ray

**Live Interactive Website (24/7):** [https://subratsahu3.github.io/regex-xray/](https://subratsahu3.github.io/regex-xray/)

Step-through backtracking regex debugger and ReDoS (Regular Expression Denial of Service) complexity profiler.

## Features
- **Bounded Backtracking Trace VM:** Records every `TRY`, `MATCH`, `FAIL`, `BACKTRACK`, and `ACCEPT` step with exact string cursor positions.
- **ReDoS Complexity Profiler:** Detects nested unbounded quantifiers statically and measures adversarial step scaling across `N = 4..20` to classify linear vs. exponential blowup.
- **Interactive Web Debugger:** Step forward/backward through regex execution in the browser and inspect the live scaling chart.

## Quick Start

```bash
pip install -e .
regex-xray trace "^(a|ab)+c$" "aabc"
regex-xray redos "(a+)+b"
```

## Run Tests

```bash
python -m pytest -v
```

## Author
Subrat Sahu ([@subratsahu3](https://github.com/subratsahu3)) — `subratsahu195@gmail.com`
