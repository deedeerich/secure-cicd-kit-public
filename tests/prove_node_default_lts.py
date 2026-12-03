#!/usr/bin/env python3
"""The reusable security workflow's node_version default is a supported LTS the kit has MEASURED.

WHY (consumer adoption 2026-12-02, K8)
    reusable-security.yml defaulted node_version to "20": Node 20 is past its end of life
    (2026-04-30), so a consumer that did not set the input ran ESLint and npm on an unsupported
    runtime, and USAGE did not say to match the repository's own version. The default is now 24
    (the owner's choice for this round; Node 26 became the ACTIVE LTS on 2026-10-28 and 24 is in
    MAINTENANCE LTS until 2028-04-30 -- moving to 26 waits for a corpus family that measures it).

    THE DEFAULT MAY NOT OUTRUN THE MEASUREMENT: it must equal a Node line that the seeded corpus
    (tests/corpora/node_corpus.py) holds a family for, so a default bumped past what the version
    rows were measured on fails here instead of capping every consumer PARTIAL.

EXIT 0 holds   1 violated   2 UNKNOWN (PyYAML missing)
"""
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(HERE, 'corpora'))
import node_corpus as C  # noqa: E402

END_OF_LIFE = {'14', '16', '18', '20'}   # nodejs.org release schedule, read 2026-12-02


def main():
    try:
        import yaml
    except ImportError:
        print('UNKNOWN: PyYAML unavailable.')
        return 2
    wf = yaml.safe_load(io.open(os.path.join(ROOT, '.github', 'workflows', 'reusable-security.yml'),
                                encoding='utf-8'))
    on = wf.get('on', wf.get(True)) or {}
    default = str((((on.get('workflow_call') or {}).get('inputs') or {}).get('node_version') or {}).get('default'))
    bad = []
    if default.split('.')[0] in END_OF_LIFE:
        bad.append('node_version defaults to %s, a Node line past its end of life' % default)
    measured = {f[2] for f in C.FAMILIES}
    if default.split('.')[0] not in measured:
        bad.append('node_version defaults to %s, which no corpus family measures (measured lines: %s)'
                   % (default, ', '.join(sorted(measured, key=int))))
    for b in bad:
        print('FAIL: %s' % b)
    if bad:
        return 1
    print('PASS: node_version defaults to %s, a supported line the corpus measures.' % default)
    return 0


if __name__ == '__main__':
    sys.exit(main())
