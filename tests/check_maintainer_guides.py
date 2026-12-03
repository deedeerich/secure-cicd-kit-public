#!/usr/bin/env python3
"""The maintainer guides name only files and commands that exist, and the troubleshooting table is current.

WHY THIS EXISTS (owner, 2026-11-25): "adding" and "taking away" instructions, a troubleshooting table and a
maintainer hand-off were asked for as TESTED guides. A guide that names a file which was renamed, or a check that
was removed, sends a second maintainer to nothing; the kit's doc-currency check reads four claims and says so.
This check holds the four pages to the tree:

    G1  every repository path a guide names in backticks exists (a directory when it ends in `/`); paths a
        consumer repository or a placeholder holds (`.kit/`, `.security/`, `<...>`) are not the kit's and are skipped
    G2  every `python3 <file>.py` / `python <file>.py` command a guide names runs a file that exists
    G3  the guides link each other and the operations pages they rely on (none is orphaned)
    G4  docs/operations/TROUBLESHOOTING.md is exactly what scripts/troubleshooting_table.py renders
    N1  a guide naming a missing file fails G1 (negative control, in --self-test)
    N2  in an EXPORTED copy (the export watermark at the root) a path scripts/export_for_adoption.py withholds
        (`.context/`, the deny list) is excused only on a line labelled "private repository only"; unlabelled, or
        a missing path the export ships, still fails; the private repository excuses nothing (mirror run
        46708217629; tests/prove_guides_on_export.py runs it over a real export)

EXIT  0 all hold   1 a guide names something that does not exist, or the table drifted   2 a guide is missing
"""
import io
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUIDES = ('docs/maintainers/EXTENDING_THE_KIT.md', 'docs/maintainers/RETIRING_FROM_THE_KIT.md',
          'docs/maintainers/MAINTAINER_HANDOFF.md', 'docs/operations/SCANNER_OBLIGATIONS.md')
LINKS = {'docs/maintainers/MAINTAINER_HANDOFF.md': ('docs/maintainers/EXTENDING_THE_KIT.md',
                                                    'docs/maintainers/RETIRING_FROM_THE_KIT.md',
                                                    'docs/operations/TROUBLESHOOTING.md'),
         'docs/maintainers/EXTENDING_THE_KIT.md': ('docs/operations/SCANNER_OBLIGATIONS.md', 'CONTRIBUTING.md'),
         'docs/maintainers/RETIRING_FROM_THE_KIT.md': ('docs/operations/SCANNER_OBLIGATIONS.md',)}
TICK = re.compile(r'`([^`\n]+)`')
CMD = re.compile(r'\bpython3? ((?:scripts|tests|tools)/[A-Za-z0-9_./-]+\.py)')
PATHLIKE = re.compile(r'^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.*-]+)*/?$')
SKIP_PREFIX = ('.kit/', '.security/', 'http', 'refs/', 'origin/', 'lane/', 'release/', 'integ/', 'dev', 'main')
KNOWN_EXT = ('.py', '.md', '.json', '.yml', '.yaml', '.txt', '.csv', '.hcl', '.ps1', '.sh')


def candidate_paths(text):
    for m in TICK.finditer(text):
        tok = m.group(1).strip().split(' ')[0]
        if '<' in tok or tok.startswith(SKIP_PREFIX) or not PATHLIKE.match(tok):
            continue
        if '/' in tok or tok.endswith(KNOWN_EXT):
            if '/' not in tok and not os.path.exists(os.path.join(ROOT, tok)) and tok.count('.') != 1:
                continue
            yield tok


PRIVATE_LABEL = 'private repository only'
WATERMARK = '.neutral-export-watermark.json'   # scripts/export_for_adoption.py WATERMARK


def withheld_by_export(root):
    """-> a function path -> True when the neutral export withholds it, or None in the private repository.
    In an exported copy (the export's watermark at the root) a path the export withholds by design --
    `.context/`, `scripts/export-deny.txt` -- cannot exist there (mirror run 46708217629)."""
    if not os.path.isfile(os.path.join(root, WATERMARK)):
        return None
    sys.path.insert(0, os.path.join(root, 'scripts'))
    try:
        import export_for_adoption as X
    finally:
        sys.path.pop(0)
    return lambda tok: not X.exportable(tok.rstrip('/') + ('/x' if tok.endswith('/') else ''))


def problems(root, guides=GUIDES):
    out = []
    withheld = withheld_by_export(root)
    for g in guides:
        p = os.path.join(root, g)
        if not os.path.isfile(p):
            out.append((2, '%s is missing' % g))
            continue
        text = io.open(p, encoding='utf-8').read()
        seen = set()
        for line in text.splitlines():
            for tok in candidate_paths(line):
                if '*' in tok or (tok, line) in seen:
                    continue
                seen.add((tok, line))
                missing = (not os.path.isdir(os.path.join(root, tok)) if tok.endswith('/') else
                           tok.endswith(KNOWN_EXT) and '/' in tok and not os.path.exists(os.path.join(root, tok)))
                if not missing:
                    continue
                # In an exported copy: a path the export withholds, named on a line that says so, is not owed.
                if withheld and withheld(tok) and PRIVATE_LABEL in line.lower():
                    continue
                if tok.endswith('/'):
                    out.append((1, 'G1 %s names the directory %s, which does not exist' % (g, tok)))
                else:
                    out.append((1, 'G1 %s names %s, which does not exist' % (g, tok)))
        out = sorted(set(out), key=lambda x: x[1])
        for cmd in sorted(set(CMD.findall(text))):
            if not os.path.isfile(os.path.join(root, cmd)):
                out.append((1, 'G2 %s runs %s, which does not exist' % (g, cmd)))
        for want in LINKS.get(g, ()):
            if want not in text:
                out.append((1, 'G3 %s does not link %s' % (g, want)))
    return out


def self_test():
    import shutil
    import tempfile
    d = tempfile.mkdtemp(prefix='guides-')
    try:
        os.makedirs(os.path.join(d, 'docs', 'maintainers'))
        os.makedirs(os.path.join(d, 'scripts'))
        io.open(os.path.join(d, 'scripts', 'real.py'), 'w').write('')
        g = 'docs/maintainers/X.md'
        io.open(os.path.join(d, g), 'w').write('Run `python3 scripts/real.py check` and read `scripts/real.py`; '
                                               'skip `.kit/settings.json` and `overlays/<org>/x.json`.\n')
        if problems(d, (g,)):
            print('self-test FAILED: a guide naming only real files was refused: %s' % problems(d, (g,)))
            return 1
        io.open(os.path.join(d, g), 'a').write('Then `scripts/gone.py` and `python3 tests/absent.py`.\n')
        got = ' '.join(w for _c, w in problems(d, (g,)))
        if 'scripts/gone.py' not in got or 'tests/absent.py' not in got:
            print('self-test FAILED: N1 a missing file and a missing command were not refused: %s' % got)
            return 1
        # N2 THE EXPORT RULE. In an exported copy (the watermark), a path the export withholds passes only on
        # a line labelled "private repository only"; a missing path the export ships fails even labelled.
        io.open(os.path.join(d, g), 'w').write('Run `python3 scripts/real.py check`.\n')
        shutil.copyfile(os.path.join(ROOT, 'scripts', 'export_for_adoption.py'),
                        os.path.join(d, 'scripts', 'export_for_adoption.py'))
        io.open(os.path.join(d, WATERMARK), 'w').write('{}\n')
        cases = [('labelled withheld', 'Record it in `.context/products/k/decisions.md` (private repository only).\n', ''),
                 ('unlabelled withheld', 'Record it in `.context/products/k/decisions.md`.\n', '.context/products/k/decisions.md'),
                 ('labelled but shipped', 'Run `scripts/shipped_gone.py` (private repository only).\n',
                  'scripts/shipped_gone.py')]
        for label, line, want in cases:
            io.open(os.path.join(d, g), 'w').write(line)
            got = ' '.join(w for _c, w in problems(d, (g,)))
            if (want and want not in got) or (not want and got):
                print('self-test FAILED: N2 %s: %r' % (label, got))
                return 1
        os.remove(os.path.join(d, WATERMARK))
        io.open(os.path.join(d, g), 'w').write(cases[0][1])
        if not problems(d, (g,)):
            print('self-test FAILED: N2 the private repository accepted a missing labelled path')
            return 1
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print('self-test ok: real paths and commands pass; a missing file (G1) and a missing command (G2) are refused; '
          'N2 in an export only a withheld path labelled "private repository only" is excused')
    return 0


def main(argv):
    if argv[:1] == ['--self-test']:
        return self_test()
    probs = problems(ROOT)
    p = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'troubleshooting_table.py'), 'check'],
                       capture_output=True, text=True, cwd=ROOT)
    if p.returncode != 0:
        probs.append((1, 'G4 ' + (p.stdout + p.stderr).strip()[-400:]))
    for _c, why in probs:
        print('FAIL: ' + why)
    if probs:
        return max(c for c, _w in probs)
    print('PASS: the %d maintainer guides name only files and commands that exist, link each other, and the '
          'troubleshooting table is current.' % len(GUIDES))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
