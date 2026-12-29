#!/usr/bin/env python3
"""CI validator for The Airdash Book.

Checks:
  1. All SUMMARY.md links exist and contain no leftover scaffold/TODO markers.
  2. Heading hierarchy (single H1, no skipped levels) and labeled fenced code blocks.
  3. All embedded SVGs exist, are well-formed XML with ARIA title/desc, and have a
     collapsible <details> screen-reader text description.
  4. All fenced ```yaml blocks in book/src/ and all YAML files in book/examples/
     parse cleanly (when PyYAML is installed).
  5. When --airdash-server <bin> is supplied, runs `<bin> --check-config` against
     every YAML configuration in book/examples/ and examples/.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


def check_summary_and_markdown(book_src: pathlib.Path) -> list[str]:
    errors: list[str] = []
    summary = (book_src / "SUMMARY.md").read_text(encoding="utf-8")
    links = re.findall(r"\]\(([^)]+)\)", summary)
    for rel in links:
        target = book_src / rel
        if not target.exists():
            errors.append(f"SUMMARY.md references missing file: {rel}")

    svg_imgs = 0
    details_blocks = 0

    for md in sorted(book_src.rglob("*.md")):
        if md.name == "SUMMARY.md":
            continue
        rel_md = md.relative_to(book_src)
        text = md.read_text(encoding="utf-8")

        if "TODO: Author section" in text or "> **Status:** Scaffold" in text:
            errors.append(f"{rel_md}: contains leftover scaffold/TODO marker")

        if re.search(r"[┌┐└┘─│├┤┬┴┼▼▲►◄]", text):
            errors.append(f"{rel_md}: contains raw ASCII box-drawing characters (use Markdown tables or SVGs)")

        # Check heading hierarchy and labeled code fences
        in_code = False
        prev_h = 0
        h1_count = 0
        for idx, line in enumerate(text.splitlines(), 1):
            if line.startswith("```"):
                if not in_code:
                    if line.strip() == "```":
                        errors.append(f"{rel_md}:{idx}: unlabeled fenced code block")
                    in_code = True
                else:
                    in_code = False
                continue
            if in_code:
                continue
            m = re.match(r"^(#{1,6})\s+", line)
            if m:
                lvl = len(m.group(1))
                if lvl == 1:
                    h1_count += 1
                if prev_h and lvl > prev_h + 1:
                    errors.append(f"{rel_md}:{idx}: skipped heading level H{prev_h} -> H{lvl}")
                prev_h = lvl
        if h1_count != 1:
            errors.append(f"{rel_md}: expected exactly 1 H1 heading, found {h1_count}")

        # Check embedded images
        imgs = re.findall(r"!\[([^\]]*)\]\(([^)]+)\)", text)
        for alt, img_path in imgs:
            if not alt.strip():
                errors.append(f"{rel_md}: image {img_path} is missing alt text")
            resolved = (md.parent / img_path).resolve()
            if not resolved.exists():
                errors.append(f"{rel_md}: missing image target {img_path}")
            if img_path.endswith(".svg"):
                svg_imgs += 1

        details_blocks += text.count("<details>")

        # Check fenced YAML syntax if PyYAML is available
        try:
            import yaml  # type: ignore

            for i, block in enumerate(re.findall(r"```yaml\n(.*?)```", text, re.S), 1):
                try:
                    yaml.safe_load(block)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{rel_md}: invalid YAML in block #{i}: {exc}")
        except ImportError:
            pass

    if svg_imgs > details_blocks:
        errors.append(
            f"Found {svg_imgs} embedded SVG diagrams but only {details_blocks} <details> screen-reader descriptions"
        )

    return errors


def check_svgs(svg_dir: pathlib.Path) -> list[str]:
    errors: list[str] = []
    if not svg_dir.exists():
        return errors
    for svg in sorted(svg_dir.glob("*.svg")):
        text = svg.read_text(encoding="utf-8")
        try:
            ET.parse(svg)
        except ET.ParseError as exc:
            errors.append(f"{svg.name}: invalid XML: {exc}")
            continue
        if 'role="img"' not in text or 'aria-labelledby="title desc"' not in text:
            errors.append(f"{svg.name}: missing role=\"img\" aria-labelledby=\"title desc\"")
        for m in re.finditer(r'<path[^>]*class=[^>]*d="([^"]+)"', text):
            if m.group(1).count("L") >= 2:
                errors.append(f"{svg.name}: right-angle multi-segment arrow path found: {m.group(1)}")
    return errors


def check_configs(repo_root: pathlib.Path, server_bin: str | None) -> list[str]:
    errors: list[str] = []
    config_dirs = [repo_root / "book" / "examples", repo_root / "examples"]
    yaml_files: list[pathlib.Path] = []
    for d in config_dirs:
        if d.exists():
            yaml_files.extend(sorted(d.glob("*.yaml")))

    # Basic YAML parse check
    try:
        import yaml  # type: ignore

        for yf in yaml_files:
            try:
                yaml.safe_load(yf.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{yf.relative_to(repo_root)}: YAML parse error: {exc}")
    except ImportError:
        pass

    # Full semantic validation with airdash-server --check-config
    if server_bin:
        for yf in yaml_files:
            # Skip user-database fixture files (not top-level server configs)
            if yf.name.endswith("-users.yaml") or yf.name == "users.yaml":
                continue
            res = subprocess.run(
                [server_bin, "--check-config", str(yf)],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                detail = (res.stderr or res.stdout).strip()
                errors.append(
                    f"{yf.relative_to(repo_root)}: airdash-server --check-config failed:\n{detail}"
                )
            else:
                print(f"  OK --check-config: {yf.relative_to(repo_root)}")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate The Airdash Book structure, SVGs, accessibility, and configs.")
    parser.add_argument(
        "--airdash-server",
        default=None,
        help="Path to compiled airdash-server binary for running --check-config on book/examples/*.yaml and examples/*.yaml.",
    )
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    book_src = repo_root / "book" / "src"

    errors: list[str] = []
    errors.extend(check_summary_and_markdown(book_src))
    errors.extend(check_svgs(book_src / "images"))
    errors.extend(check_configs(repo_root, args.airdash_server))

    if errors:
        print("Book validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("Book validation PASSED (Markdown, SVGs, accessibility, and configs verified).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
