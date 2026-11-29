"""Print the GitHub release notes for a tag, taken from CHANGELOG.md.

Fails when the tag does not match the version in pyproject.toml or when the
changelog has no section for that version.
"""

import os
import re
import sys
import tomllib
from pathlib import Path

#: Lines that start a Markdown block and so are never joined to the line above.
BLOCK_START = re.compile(r'(#|[-*+] |\d+\. |>|\|)')


def changelog_section(changelog: str, version: str) -> list[str]:
    heading = f'## {version}'
    lines = changelog.splitlines()
    if heading not in lines:
        sys.exit(f'CHANGELOG.md has no "{heading}" section')
    section = []
    for line in lines[lines.index(heading) + 1 :]:
        if line.startswith('## '):
            break
        section.append(line)
    if not any(line.strip() for line in section):
        sys.exit(f'The "{heading}" section of CHANGELOG.md is empty')
    return section


def unwrap(lines: list[str]) -> str:
    """Join hard-wrapped lines: release pages show every newline as a break."""
    out: list[str] = []
    fenced = False
    for line in lines:
        text = line.strip()
        previous = out[-1].strip() if out else ''
        if text.startswith('```'):
            fenced = not fenced
            out.append(line)
        elif (
            fenced
            or not text
            or BLOCK_START.match(text)
            or not previous
            or previous.startswith(('#', '```'))
        ):
            out.append(line)
        else:
            out[-1] = f'{out[-1].rstrip()} {text}'
    return '\n'.join(out).strip()


def main() -> None:
    tag = sys.argv[1]
    project = tomllib.loads(Path('pyproject.toml').read_text())['project']
    name, version = project['name'], project['version']
    if tag != f'v{version}':
        sys.exit(f'Tag {tag} does not match version {version} in pyproject.toml')

    notes = unwrap(changelog_section(Path('CHANGELOG.md').read_text(), version))
    repository = os.environ.get('GITHUB_REPOSITORY', 'deagonzDad/carael-auth')
    source = f'git+https://github.com/{repository}.git@{tag}'
    print(f'{notes}\n\n## Install\n\n```bash\npip install "{name} @ {source}"\n```')


if __name__ == '__main__':
    main()
