"""A small PowerShell lexer, enough to check that a script's (), [] and {} balance. There is no PowerShell on the machine that runs these tests, so
this is the nearest thing to 'does it parse' that can be done here. It understands what the regex-based stripping it replaces did not:
single-quoted strings with '' escapes, double-quoted strings with backtick escapes AND nested $( ... ) sub-expressions (which contain code,
quotes and braces of their own), here-strings, # comments and <# ... #> blocks. It does not evaluate anything and is not a full parser."""

CLOSERS = {")": "(", "]": "[", "}": "{"}


class Unbalanced(Exception):
    pass


def check_balance(text: str) -> list:
    """[] when every (), [] and {} outside strings and comments is matched in order; else a list of problems with line numbers."""
    problems, stack = [], []
    n, i, line = len(text), 0, 1

    def at_line_start(pos):
        j = pos - 1
        while j >= 0 and text[j] in " \t":
            j -= 1
        return j < 0 or text[j] == "\n"

    def skip_single(pos):                              # text[pos] == "'"
        pos += 1
        while pos < n:
            if text[pos] == "'":
                if pos + 1 < n and text[pos + 1] == "'":
                    pos += 2
                    continue
                return pos + 1
            pos += 1
        raise Unbalanced("unterminated single-quoted string")

    def skip_double(pos):                              # text[pos] == '"'
        pos += 1
        while pos < n:
            c = text[pos]
            if c == "`":
                pos += 2
            elif c == '"':
                if pos + 1 < n and text[pos + 1] == '"':
                    pos += 2
                    continue
                return pos + 1
            elif c == "$" and pos + 1 < n and text[pos + 1] == "(":
                pos = skip_subexpr(pos + 2)
            else:
                pos += 1
        raise Unbalanced("unterminated double-quoted string")

    def skip_subexpr(pos):                             # just after "$(": code until the matching ")"
        depth = 1
        while pos < n:
            c = text[pos]
            if c == "'":
                pos = skip_single(pos)
            elif c == '"':
                pos = skip_double(pos)
            elif c == "`":
                pos += 2
            elif c == "(":
                depth += 1
                pos += 1
            elif c == ")":
                depth -= 1
                pos += 1
                if depth == 0:
                    return pos
            else:
                pos += 1
        raise Unbalanced("unterminated $( ... )")

    try:
        while i < n:
            c = text[i]
            if c == "\n":
                line += 1
                i += 1
            elif c == "<" and text.startswith("<#", i):
                j = text.index("#>", i + 2)
                line += text.count("\n", i, j)
                i = j + 2
            elif c == "#":
                j = text.find("\n", i)
                i = n if j == -1 else j
            elif c == "@" and i + 1 < n and text[i + 1] in "'\"":
                q = text[i + 1]
                nl = text.find("\n", i)
                if nl != -1 and text[i + 2:nl].strip() == "":
                    j = nl + 1
                    while True:
                        end = text.find(q + "@", j)
                        if end == -1:
                            raise Unbalanced("unterminated here-string")
                        if at_line_start(end):
                            line += text.count("\n", i, end)
                            i = end + 2
                            break
                        j = end + 2
                    continue
                i += 1
            elif c == "'":
                j = skip_single(i)
                line += text.count("\n", i, j)
                i = j
            elif c == '"':
                j = skip_double(i)
                line += text.count("\n", i, j)
                i = j
            elif c == "`":
                i += 2
            elif c in "([{":
                stack.append((c, line))
                i += 1
            elif c in ")]}":
                if not stack or stack[-1][0] != CLOSERS[c]:
                    problems.append(f"line {line}: unexpected '{c}'" + (f" (open '{stack[-1][0]}' from line {stack[-1][1]})" if stack else ""))
                else:
                    stack.pop()
                i += 1
            else:
                i += 1
    except (Unbalanced, ValueError) as exc:
        problems.append(f"line {line}: {exc}")
    problems += [f"line {ln}: '{ch}' is never closed" for ch, ln in stack]
    return problems
