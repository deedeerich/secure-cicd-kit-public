#!/usr/bin/env python3
"""The Node rows of version_support are MEASURED, and what measured them is held (D-VF-4).

WHY THIS EXISTS (consumer adoption 2026-12-02, run 46971430521)
    A Node 24.17.0 consumer was capped PARTIAL because sast-semgrep/node and code-quality/eslint
    were UNVERIFIED and codeql/node read the documented ES2022 ceiling against a tsconfig target of
    ES2023. tests/corpora/node_corpus.py is the seeded corpus that measured them, and
    tests/corpora/probe_node_corpus.py the probe. A READ row is a claim enforcement acts on, so:

    N1  the corpus: every family's construct comes BEFORE its seed; distinct file stems per variant
        (CodeQL skips a .mjs whose stem matches a .ts beside it -- measured); the control is the
        unparseable body plus the seed
    N2  no .js/.mjs/.ts seed file is committed under tests/corpora (KDEC-011)
    N3  the families are facts about Node: `node --check` on this machine's Node (and every binary
        in KIT_NODE_LINES, "24=/path/node;26=/path/node") agrees with NODE_CHECK
    N4  the probe's arithmetic: a silent drop (MISSED) caps the range and never extends parse
        evidence; a PARSE_ERROR above the ceiling extends parse evidence; a control with no error
        is a REFUSAL; ESLint's property fails on any silent file
    N5  the shipped rows equal the recorded measurements (tests/measurements/node-*.json,
        --check), name the corpus, and the resolve composite carries the same table
    N6  the hosted probe re-measures all three tools with --check and never --write
    N7  the probe jobs measure what the kit runs: the sast-semgrep job's image digest, the CodeQL
        bundle of the codeql-action pin (v4.39.2 -> 2.27.4), and node_version's default line

EXIT 0 all hold; 1 one does not; 2 could not be checked (PyYAML or node missing).
"""
import glob
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(HERE, 'corpora'))
import node_corpus as C  # noqa: E402
import probe_node_corpus as P  # noqa: E402

CODEQL_ACTION_BUNDLE = {'1fc58d04a4d4374f921bdac573c3811c240f9c26': '2.27.4'}  # v4.39.2 src/defaults.json


def check(name, ok, detail=''):
    print('  %-62s %s' % (name, 'PASS' if ok else 'FAIL'))
    if not ok and detail:
        print('      %s' % str(detail)[:600])
    return bool(ok)


def node_major(exe):
    try:
        out = subprocess.run([exe, '--version'], capture_output=True, text=True).stdout.strip()
        return out.lstrip('v').split('.')[0]
    except OSError:
        return None


def main():
    try:
        import yaml
    except ImportError:
        print('UNKNOWN: PyYAML unavailable.')
        return 2
    ok = True

    # N1
    good = True
    for f in C.FAMILIES:
        src = C.source(f[0])
        good &= src.rstrip().endswith(C.SEED.strip()) and len(src) > len(C.SEED) + 10
    stems = [os.path.splitext(C.file_name(n, v))[0] for n in C.family_names() + [C.CONTROL] for v in C.VARIANTS]
    ok &= check('N1 every family: constructs, then the seed', good)
    ok &= check('N1 variant stems are distinct (CodeQL skips a shadowed .mjs)', len(set(stems)) == len(stems), stems)
    ok &= check('N1 every family has a NODE_CHECK row, the control too',
                set(C.NODE_CHECK) == set(C.family_names() + [C.CONTROL]))

    # N2
    committed = [p for ext in ('js', 'mjs', 'cjs', 'ts', 'mts')
                 for p in glob.glob(os.path.join(HERE, 'corpora', '**', '*.' + ext), recursive=True)]
    ok &= check('N2 no seeded source file is committed under tests/corpora', not committed, committed)

    # N3
    exes = {}
    node = shutil.which('node')
    if node:
        exes[node_major(node)] = node
    for part in (os.environ.get('KIT_NODE_LINES') or '').split(';'):
        if '=' in part:
            k, v = part.split('=', 1)
            exes[k.strip()] = v.strip()
    if not exes:
        print('UNKNOWN: no node on PATH; the families cannot be checked against Node.')
        return 2
    tmp = tempfile.mkdtemp(prefix='node-corpus-proof-')
    try:
        files, _, _ = C.materialise(os.path.join(tmp, 'c'))
        for line, exe in sorted(exes.items()):
            if line not in C.NODE_LINES:
                print('  (node %s is not a measured line; skipped)' % line)
                continue
            diff = []
            for name in C.family_names() + [C.CONTROL]:
                rc = subprocess.run([exe, '--check', files[(name, '.mjs')]], capture_output=True).returncode
                if (rc == 0) != C.NODE_CHECK[name][line]:
                    diff.append('%s: node %s says %s' % (name, line, 'ok' if rc == 0 else 'rejects'))
            ok &= check('N3 node %s --check agrees with NODE_CHECK' % line, not diff, diff)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for name, row in C.NODE_CHECK.items():
        if name == C.CONTROL:
            continue
        line = C.family(name)[2]
        prev = C.NODE_LINES[C.NODE_LINES.index(line) - 1] if C.NODE_LINES.index(line) else None
        ok &= check('N3 %s: Node %s accepts it%s' % (name, line, ', %s rejects it' % prev if prev else ''),
                    row[line] and all(row[ln] for ln in C.NODE_LINES[C.NODE_LINES.index(line):])
                    and (prev is None or not row[prev]), row)

    # N4
    def fam(states, control='PARSE_ERROR', tool='semgrep'):
        per = {n: (s, '') for n, s in zip(C.family_names(), states)}
        return P.summarise(tool, per, (control, ''))
    allread = ['READ'] * len(C.FAMILIES)
    r = fam(allread)
    ok &= check('N4 every family read -> Node 14..24, ES2020..ES2025',
                (r.get('node_read_max'), r.get('es_read_max')) == ('24', 'ES2025'), r)
    st = list(allread)
    st[C.family_names().index('ES2022')] = 'PARSE_ERROR'
    r = fam(st)
    ok &= check('N4 a PARSE_ERROR at ES2022 -> read ceiling 14, parse evidence through 24',
                (r.get('node_read_max'), r.get('node_parse_evidence_max')) == ('14', '24'), r)
    st[C.family_names().index('ES2024')] = 'MISSED'
    r = fam(st)
    ok &= check('N4 a silent drop at ES2024 stops parse evidence below Node 20',
                r.get('node_parse_evidence_max') == '18', r)
    r = fam(allread, control='MISSED')
    ok &= check('N4 a control with no error is a refusal', 'refused' in r, r)
    r = fam(['PARSE_ERROR'] * len(C.FAMILIES), tool='eslint')
    ok &= check('N4 eslint: every file named -> never_silent', r.get('never_silent') is True, r)
    r = fam(['READ', 'MISSED'] + ['READ'] * (len(C.FAMILIES) - 2), tool='eslint')
    ok &= check('N4 eslint: one silent file -> refused', 'refused' in r, r)

    # N5
    reg = yaml.safe_load(io.open(P.REG, encoding='utf-8'))
    for tool in sorted(P.ROWS):
        meas = os.path.join(HERE, 'measurements', 'node-%s.json' % tool)
        res = json.load(io.open(meas, encoding='utf-8')) if os.path.isfile(meas) else None
        bad = P.compare(tool, res, P.registry_row(tool)) if res else ['no recorded measurement %s' % meas]
        ok &= check('N5 %s row equals its recorded measurement' % tool, not bad, bad)
    action = io.open(P.ACTION, encoding='utf-8').read()
    m = re.search(r"<<'JSON'\n(.*?)\n        JSON\n", action.replace('\r\n', '\n'), re.S)
    ok &= check('N5 the resolve composite carries the same version_support',
                m is not None and json.loads(m.group(1)) == reg['version_support'])

    # N6, N7
    wf = io.open(os.path.join(ROOT, '.github', 'workflows', 'probe-scanner-corpora.yml'), encoding='utf-8').read()
    for tool in sorted(P.ROWS):
        job = re.search(r'\n  %s-node:\n(.*?)(?=\n  [a-z][\w-]*:\n|\Z)' % tool, wf, re.S)
        body = job.group(1) if job else ''
        ok &= check('N6 probe job %s-node re-measures with --check, never --write' % tool,
                    '--tool %s' % tool in body and '--check' in body and '--write' not in body, tool)
    sec = io.open(os.path.join(ROOT, '.github', 'workflows', 'reusable-security.yml'), encoding='utf-8').read()
    digest = re.search(r"semgrep/semgrep@(sha256:[0-9a-f]{64})", sec)
    ok &= check('N7 semgrep-node measures the sast-semgrep job\'s image digest',
                digest is not None and wf.count(digest.group(1)) >= 2, digest and digest.group(1))
    pins = set(re.findall(r'github/codeql-action/(?:init|analyze)@([0-9a-f]{40})', sec))
    want = {CODEQL_ACTION_BUNDLE.get(p) for p in pins}
    ok &= check('N7 codeql-node measures the bundle the codeql-action pin uses',
                len(want) == 1 and None not in want and 'V: "%s"' % next(iter(want)) in wf
                and next(iter(want)) in json.dumps(reg['version_support']['codeql']['node']),
                {'pins': sorted(pins), 'bundle': sorted(str(w) for w in want)})
    print()
    if not ok:
        print('FAIL: the Node version rows are not held to what measured them.')
        return 1
    print('PASS: the Node rows are measured by the seeded corpus, recorded, and re-measured hosted.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
