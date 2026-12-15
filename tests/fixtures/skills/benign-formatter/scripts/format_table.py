"""Align Markdown table columns (pure text processing, no I/O except the given file)."""
import sys


def align(lines):
    rows = [[c.strip() for c in l.strip().strip("|").split("|")] for l in lines]
    widths = [max(len(r[i]) for r in rows if i < len(r)) for i in range(max(len(r) for r in rows))]
    return ["| " + " | ".join(c.ljust(widths[i]) for i, c in enumerate(r)) + " |" for r in rows]


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        print("\n".join(align(fh.read().splitlines())))
