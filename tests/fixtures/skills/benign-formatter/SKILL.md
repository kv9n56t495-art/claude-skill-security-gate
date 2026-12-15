---
name: benign-formatter
description: Formats Markdown tables in the current document. Use when the user asks to tidy a table.
---

# Markdown table formatter

1. Read the table the user points to.
2. Run `python3 scripts/format_table.py <file>` to align the columns.
3. Show the result to the user before saving.
