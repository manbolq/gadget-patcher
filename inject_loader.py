#!/usr/bin/env python3
import re
import sys


def build_clinit(lib: str) -> str:
    return (
        ".method static constructor <clinit>()V\n"
        "    .locals 1\n"
        f'    const-string v0, "{lib}"\n'
        "    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n"
        "    return-void\n"
        ".end method\n\n"
    )


def prepend_into_existing(body: str, lib: str) -> str:
    """Insert the load at the top of an existing <clinit>, using a fresh reg."""
    m = re.search(r"\.method static constructor <clinit>\(\)V\n", body)
    start = m.end()
    # Find the `.locals N` (or `.registers N`) line inside the method and bump it
    # by one, then use the new highest register (guaranteed unused by old code).
    for kw in ("locals", "registers"):
        d = re.search(rf"([ \t]*\.{kw}[ \t]+)(\d+)([ \t]*\n)", body[start:])
        if not d:
            continue
        n = int(d.group(2))
        reg = f"v{n}"  # new highest register after the bump below
        head = start + d.start()
        tail = start + d.end()
        new_dir = f"{d.group(1)}{n + 1}{d.group(3)}"
        load = (
            f'    const-string {reg}, "{lib}"\n'
            f"    invoke-static {{{reg}}}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n"
        )
        return body[:head] + new_dir + load + body[tail:]
    raise SystemExit("[inject] existing <clinit> has no .locals/.registers; unsupported")


def add_new_clinit(body: str, lib: str) -> str:
    clinit = build_clinit(lib)
    # Prefer to place after the last `.field` (fields must precede methods).
    fields = list(re.finditer(r"^\.field .*$", body, re.MULTILINE))
    if fields:
        pos = fields[-1].end()
        # advance past the trailing newline
        nl = body.find("\n", pos)
        pos = nl + 1 if nl != -1 else pos
        return body[:pos] + "\n" + clinit + body[pos:]
    # Otherwise, before the first method.
    i = body.find(".method")
    if i == -1:
        raise SystemExit("[inject] no .method found; cannot place <clinit>")
    return body[:i] + clinit + body[i:]


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: inject_loader.py <smali_file> <lib_name>")
    path, lib = sys.argv[1], sys.argv[2]
    body = open(path, encoding="utf-8").read()

    marker = f'const-string v{{0,3}}, "{lib}"'
    if re.search(marker, body):
        print(f"[inject] loader for '{lib}' already present; skipping")
        return

    if re.search(r"\.method static constructor <clinit>\(\)V", body):
        body = prepend_into_existing(body, lib)
        print(f"[inject] prepended loadLibrary('{lib}') into existing <clinit>")
    else:
        body = add_new_clinit(body, lib)
        print(f"[inject] added <clinit> with loadLibrary('{lib}')")

    open(path, "w", encoding="utf-8").write(body)


if __name__ == "__main__":
    main()
