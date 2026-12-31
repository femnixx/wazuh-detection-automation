import sys
from pathlib import Path

SUFFIXES = {".yml", ".yaml", ".py"}


def find_trailing_spaces(path: Path) -> list[tuple[int, str]]:
    issues: list[tuple[int, str]] = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    except OSError:
        return issues
    for idx, line in enumerate(lines, start=1):
        stripped = line.rstrip("\n").rstrip("\r")
        if stripped != stripped.rstrip(" \t"):
            issues.append((idx, stripped))
    return issues


def main() -> int:
    files: list[Path] = []
    for root in ("rules", "scripts"):
        root_path = Path(root)
        if root_path.exists():
            files.extend(
                p for p in root_path.rglob("*")
                if p.is_file() and p.suffix in SUFFIXES
            )
    for name in (".yamllint.yml",):
        p = Path(name)
        if p.exists():
            files.append(p)

    files = sorted(set(files))
    found = False
    for path in files:
        issues = find_trailing_spaces(path)
        if issues:
            found = True
            print(f"{path}:")
            for line_no, content in issues:
                print(f"  {line_no}: {content!r}")

    if found:
        count = sum(1 for p in files if find_trailing_spaces(p))
        print(f"\n{count} file(s) have trailing spaces.", file=sys.stderr)
        return 1
    print("No trailing spaces found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
