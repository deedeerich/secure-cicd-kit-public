#!/usr/bin/env python3
"""The depcheck probe scans a seed Dependency-Check can read, and detects THE seeded advisory.

WHY THIS EXISTS (risks.md R-48; KDEC-076 M1; owner 2026-12-01: "renew 30 days, fix soon")

    validate-scanners.yml's depcheck probe scanned fixture/java, whose only dependency manifest is a
    standalone pom.xml. Dependency-Check's CLI reads no dependencies from a standalone pom.xml (lane
    L-NV, 2026-10-21, 12.1.0 and 12.2.2 against a complete NVD database): zero results, so the probe
    executed and detected nothing, carried as a dated acceptance. A code-free JAR carrying log4j-core
    2.14.1's Maven coordinates yields CVE-2021-44228 there. This proves the seed and its wiring.

WHAT IT PROVES
    J1  `tests/make_fixture.py --depcheck-seed DIR` writes DIR/log4j-core-2.14.1.jar: a zip whose
        only entries are META-INF/MANIFEST.MF and the Maven coordinates (pom.properties, pom.xml) of
        org.apache.logging.log4j:log4j-core 2.14.1 -- no class file, nothing executable -- and the
        same bytes on every run (a reviewed seed, not a moving one)
    J2  the negative-test manifest registers it (runtime-generated, dependency, that package and
        version, CVE-2021-44228 among its advisories, dependency-check among its tools), and
        `scripts/fixture_seeds.py check` holds
    J3  the depcheck probe writes the seed into fixture/java BEFORE its scan, scans fixture/java, and
        DETECT=ok requires CVE-2021-44228 in the SARIF -- not merely a result (any result once
        passed as detection)
    MUTANTS (each must be caught): M1 a class file in the seed; M2 DETECT on any result again

EXIT  0 proven   1 a check failed or a mutant survived   2 UNKNOWN (PyYAML unavailable)
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GEN = os.path.join(HERE, 'make_fixture.py')
VALIDATE = os.path.join(ROOT, '.github', 'workflows', 'validate-scanners.yml')
MANIFEST = os.path.join(HERE, 'negative-test-manifest.json')
JAR = 'log4j-core-2.14.1.jar'
COORD = 'META-INF/maven/org.apache.logging.log4j/log4j-core/'
ALLOWED = {'META-INF/MANIFEST.MF', COORD + 'pom.properties', COORD + 'pom.xml'}


def jar_problems(path):
    """-> [problems] of one seed JAR."""
    bad = []
    if not os.path.isfile(path):
        return ['no %s written' % JAR]
    with zipfile.ZipFile(path) as z:
        names = set(n for n in z.namelist() if not n.endswith('/'))
        extra = sorted(names - ALLOWED)
        if extra:
            bad.append('the seed carries more than coordinates: %s' % extra)
        if any(n.endswith('.class') for n in names):
            bad.append('the seed carries a class file')
        missing = sorted(ALLOWED - names)
        if missing:
            bad.append('the seed lacks %s' % missing)
        if COORD + 'pom.properties' in names:
            props = z.read(COORD + 'pom.properties').decode('utf-8', 'replace')
            for need in ('groupId=org.apache.logging.log4j', 'artifactId=log4j-core', 'version=2.14.1'):
                if need not in props:
                    bad.append('pom.properties lacks %s' % need)
    return bad


def depcheck_branch(text):
    m = re.search(r'\n\s*depcheck\)\n(.*?)\n\s*;;', text, re.S)
    return m.group(1) if m else ''


def branch_problems(branch):
    bad = []
    code = '\n'.join(ln for ln in branch.splitlines() if not ln.strip().startswith('#'))
    gen = re.search(r'make_fixture\.py --depcheck-seed fixture/java/lib', code)
    scan = re.search(r'dependency-check\.sh [^\n]*--scan fixture/java', code)
    if not gen:
        bad.append('J3 the depcheck probe does not write the seed (make_fixture.py --depcheck-seed fixture/java/lib)')
    if not scan:
        bad.append('J3 the depcheck probe does not scan fixture/java')
    if gen and scan and gen.start() > scan.start():
        bad.append('J3 the seed is written after the scan')
    det = [ln for ln in code.splitlines() if 'DETECT=ok' in ln]
    counted = re.search(r"seeded=\$\(grep -c 'CVE-2021-44228' out\.json", code)
    if not counted or not det or not all('"${seeded:-0}" -gt 0' in ln for ln in det):
        bad.append('J3 DETECT=ok does not require CVE-2021-44228 in the SARIF: %r' % det)
    return bad


def main():
    try:
        import yaml  # noqa: F401
    except ImportError:
        print('UNKNOWN: PyYAML unavailable.')
        return 2
    bad = []
    work = tempfile.mkdtemp(prefix='dc-seed-')
    try:
        digests = []
        for i in (1, 2):
            out = os.path.join(work, 'run%d' % i)
            p = subprocess.run([sys.executable, GEN, '--depcheck-seed', out], capture_output=True, text=True)
            if p.returncode != 0:
                bad.append('J1 make_fixture.py --depcheck-seed exited %s: %s' % (p.returncode, (p.stdout + p.stderr)[-300:]))
                break
            jp = os.path.join(out, JAR)
            bad.extend('J1 ' + b for b in jar_problems(jp))
            if os.path.isfile(jp):
                digests.append(hashlib.sha256(open(jp, 'rb').read()).hexdigest())
        print('  J1 seed digests %s' % digests)
        if len(digests) == 2 and digests[0] != digests[1]:
            bad.append('J1 the seed is not the same bytes on every run')

        # M1: a seed with a class file must be refused by the same check.
        mut = os.path.join(work, 'mut.jar')
        with zipfile.ZipFile(mut, 'w') as z:
            for n in ALLOWED:
                z.writestr(n, 'groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n')
            z.writestr('org/apache/logging/log4j/core/Logger.class', b'\xca\xfe\xba\xbe')
        caught = bool(jar_problems(mut))
        print('  M1 class file in the seed     %s' % ('caught' if caught else 'SURVIVED'))
        if not caught:
            bad.append('M1 survived: a seed with a class file passed')
    finally:
        shutil.rmtree(work, ignore_errors=True)

    man = json.load(io.open(MANIFEST, encoding='utf-8'))
    seed = [s for s in man.get('seeds') or [] if str(s.get('path', '')).endswith(JAR)]
    print('  J2 manifest seeds for %s: %d' % (JAR, len(seed)))
    if len(seed) != 1:
        bad.append('J2 the negative-test manifest does not register %s exactly once' % JAR)
    else:
        s = seed[0]
        adv = [a.get('id') for a in (s.get('expected') or {}).get('advisories') or []]
        tools = ' '.join((s.get('expected') or {}).get('scanners') or [])
        if not (s.get('runtime_generated') and s.get('kind') == 'dependency'
                and s.get('package') == 'org.apache.logging.log4j:log4j-core' and s.get('version') == '2.14.1'
                and 'CVE-2021-44228' in adv and 'dependency-check' in tools.lower()):
            bad.append('J2 the seed entry is not a runtime-generated log4j-core 2.14.1 dependency seed with '
                       'CVE-2021-44228 and dependency-check: %r' % s)
    p = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'fixture_seeds.py'), 'check'],
                       capture_output=True, text=True, cwd=ROOT)
    print('  J2 fixture_seeds.py check rc=%s' % p.returncode)
    if p.returncode != 0:
        bad.append('J2 fixture_seeds.py check failed: %s' % (p.stdout + p.stderr)[-400:])

    branch = depcheck_branch(io.open(VALIDATE, encoding='utf-8').read())
    probs = branch_problems(branch)
    print('  J3 depcheck branch found %s, problems %d' % (bool(branch), len(probs)))
    bad.extend(probs)
    # M2: DETECT on any result again must be refused.
    mutated = re.sub(r'if [^\n]*seeded[^\n]*DETECT=ok[^\n]*', 'if [ "${n:-0}" -gt 0 ]; then DETECT=ok; fi', branch)
    caught = mutated != branch and bool(branch_problems(mutated))
    print('  M2 DETECT on any result       %s' % ('caught' if caught else 'SURVIVED'))
    if not caught:
        bad.append('M2 survived: DETECT on any result passed the check')

    for b in bad:
        print('FAIL ' + b)
    if bad:
        return 1
    print('PASS: the depcheck probe writes a code-free log4j-core 2.14.1 seed into fixture/java before it scans,')
    print('      detection requires CVE-2021-44228, the seed is registered, and both mutants are caught.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
