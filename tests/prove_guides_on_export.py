#!/usr/bin/env python3
"""The maintainer guides hold in a neutral export too, and a withheld path is named as private.

WHY THIS EXISTS (hosted mirror run 46708217629, 2026-12-01)

    tests/check_maintainer_guides.py G1 held the guides to the PRIVATE tree only. The guides name
    `.context/products/secure-cicd-kit/` and `scripts/export-deny.txt`, which the neutral export
    withholds by design (scripts/export_for_adoption.py: `.context` is the workshop, the deny list
    names what it protects), so the first run of the check on an exported copy -- the public mirror's
    Self-test -- failed G1 three times. Nothing had ever run it there.

    The rule since: in an exported copy, a path the export withholds (export_for_adoption.exportable()
    is False) may be named only on a line that labels it "private repository only"; it is then not
    required to exist. In the private repository every path must exist, as before. A missing path
    the export does NOT withhold fails everywhere.

WHAT IT PROVES
    E1  a real `scripts/export_for_adoption.py --out` export of this tree passes check_maintainer_guides
        G1-G3 (the G4 table check included: it runs on the export as shipped); in an exported copy (its
        watermark at the root, where the export script refuses to run) the check runs over this tree
    E2  `check_maintainer_guides.py --self-test` covers the export rule (N2: a withheld path labelled
        passes, the same path unlabelled fails, a missing path the export ships fails even labelled)
    E3  every withheld path the guides name is on a line labelled "private repository only"

EXIT  0 proven   1 failed   2 UNKNOWN (the export could not be built)
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CHECK = os.path.join(HERE, 'check_maintainer_guides.py')
LABEL = 'private repository only'


def main():
    bad = []
    p = subprocess.run([sys.executable, CHECK, '--self-test'], capture_output=True, text=True, cwd=ROOT)
    print('  E2 self-test rc=%s %s' % (p.returncode, (p.stdout + p.stderr).strip()[-160:]))
    if p.returncode != 0 or 'N2' not in p.stdout:
        bad.append('E2 check_maintainer_guides --self-test does not prove the export rule (N2): %s'
                   % (p.stdout + p.stderr).strip()[-300:])

    sys.path.insert(0, os.path.join(ROOT, 'scripts'))
    sys.path.insert(0, HERE)
    import export_for_adoption as X
    import check_maintainer_guides as G
    for g in G.GUIDES:
        text = io.open(os.path.join(ROOT, g), encoding='utf-8').read()
        for line in text.splitlines():
            for tok in G.candidate_paths(line):
                if not X.exportable(tok.rstrip('/') + ('/x' if tok.endswith('/') else '')) \
                        and LABEL not in line.lower():
                    bad.append('E3 %s names %s, which the export withholds, on a line not labelled "%s"'
                               % (g, tok, LABEL))

    # IN AN EXPORTED COPY this tree IS the real export (its watermark at the root), and the export script
    # refuses to run there: the deny list never travels (public mirror run 46758185471 read UNKNOWN). So
    # E1 runs the check over this tree itself; in the private repository it builds a fresh export.
    if os.path.isfile(os.path.join(ROOT, G.WATERMARK)):
        r = subprocess.run([sys.executable, CHECK], capture_output=True, text=True, cwd=ROOT)
        print('  E1 check_maintainer_guides on this exported copy rc=%s' % r.returncode)
        if r.returncode != 0:
            bad.append('E1 the guides fail on this exported copy: %s' % (r.stdout + r.stderr).strip()[-500:])
        for b in bad:
            print('FAIL ' + b)
        if bad:
            return 1
        print('PASS: the maintainer guides hold on this neutral export; a withheld path is named only as private.')
        return 0

    work = tempfile.mkdtemp(prefix='guides-export-')
    try:
        out = os.path.join(work, 'export')
        e = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'export_for_adoption.py'), '--out', out, '--allow-dirty'],
                           capture_output=True, text=True, cwd=ROOT)
        if e.returncode != 0 or not os.path.isdir(out):
            print('UNKNOWN: the export could not be built: %s' % (e.stdout + e.stderr).strip()[-300:])
            return 2
        r = subprocess.run([sys.executable, os.path.join(out, 'tests', 'check_maintainer_guides.py')],
                           capture_output=True, text=True, cwd=out)
        print('  E1 check_maintainer_guides on a real export rc=%s' % r.returncode)
        if r.returncode != 0:
            bad.append('E1 the guides fail on a real export: %s' % (r.stdout + r.stderr).strip()[-500:])
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for b in bad:
        print('FAIL ' + b)
    if bad:
        return 1
    print('PASS: the maintainer guides hold on a real neutral export; a withheld path is named only as private.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
