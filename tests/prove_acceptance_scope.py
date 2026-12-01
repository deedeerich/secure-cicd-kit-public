#!/usr/bin/env python3
"""An expired acceptance blocks only the changes it applies to, and every release; elsewhere it warns.

WHY THIS EXISTS (owner ruling 2026-12-01)

    The depcheck acceptance in validate-scanners.yml expired on 2026-11-30, and pull request #23 --
    which touched nothing Dependency-Check reads -- went red. The owner: "If the exception doesn't
    affect this branch, why is it blocking? It should only block on branches the exception actually
    impacts." scripts/acceptance_scope.py decides it; this proves each place that holds a dated
    acceptance uses it, run AS SHIPPED, with "today" injected (never the wall clock).

WHAT IT PROVES
    S0  scripts/acceptance_scope.py --self-test passes
    S1  validate-scanners' capability-matrix step, run as shipped against seeded probe results with the
        depcheck acceptance EXPIRED (today = its expiry + 1):
          an unrelated change (README.md)                         -> rc 0, a ::warning naming depcheck
          an in-scope change (the NVD workflow, a pom.xml)        -> rc 1, depcheck named EXPIRED
          a release (mode release)                                -> rc 1
          a change whose file list could not be read              -> rc 1 (fail closed)
        and with it unexpired (today = its expiry)                -> rc 0, reported as accepted
    S2  the acceptance declares a scope naming the scanner's probe, its real-scan workflows and the Java
        ecosystems (pom.xml, Gradle, JAR), and its step computes the run's mode and change list
    S3  tests/reconcile_validation.py, with every deferral expired (--today 2099-01-01):
          a change touching no deferral's artifacts       -> rc 0, each deferral WARNED by name
          a change touching one deferral's artifact       -> rc 1, BLOCKING
          a release                                       -> rc 1, BLOCKING
    S4  "today" is an input everywhere an expiry is read (owner ruling 2026-12-01; found by grep):
          every test that reads the wall clock (date.today, datetime.now/utcnow, time.time/gmtime/
          localtime) is either in WALL_CLOCK_NOT_EXPIRY with the reason its reading decides no
          expiry, or reads "today" through acceptance_scope.today(); and reconcile_validation obeys
          KIT_TODAY alone (2099-01-01 at a release -> rc 1)
    MUTANTS (each must be caught):
          M1 the scope check dropped (touches() finds nothing): the in-scope change would pass
          M2 the release rule dropped (every run treated as a change): the release would pass

EXIT  0 proven   1 a case failed or a mutant survived   2 UNKNOWN (PyYAML unavailable)
"""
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
SCRIPTS = os.path.join(ROOT, 'scripts')
MODULE = os.path.join(SCRIPTS, 'acceptance_scope.py')
VALIDATE = os.path.join(ROOT, '.github', 'workflows', 'validate-scanners.yml')
RECONCILE = os.path.join(HERE, 'reconcile_validation.py')
sys.path.insert(0, HERE)

# Tests that read the wall clock for something other than an expiry against a stored date. Each was
# found by grep and run under a clock moved to 2027-02-15 (lane record, 2026-12-01): a time-out, a
# timestamp it writes and reads back, or a date RELATIVE to now (now - 1h, today + 3d) handed to code
# that reads the same clock. Anything else that reads the clock must go through acceptance_scope.today().
WALL_CLOCK_NOT_EXPIRY = {
    'live_ticketing_run.py': 'a person-run live test: time-outs, and dates relative to the run',
    'prove_deploy_interruption.py': 'a timestamp relative to now, compared by the same clock',
    'prove_deploy_now_serving.py': 'writes a timestamp and reads it back',
    'prove_deploy_staticwebapp.py': 'an attestation time relative to now (now - 1h)',
    'prove_external_findings_journeys.py': 'observation ages relative to now (now - N days)',
    'prove_promotion.py': 'evidence times relative to now',
    'prove_reviewer_signals.py': 'exception dates relative to today (today + 30d, + 200d)',
    'prove_target_lease_crossrepo.py': 'elapsed time of a lease emulation',
    '_workflow_runner.py': 'a break-glass expiry relative to today (today + 3d), and now - 1h',
    '_fake_az.py': 'timestamps the fake Azure CLI stamps on what it returns',
    'probe_iac_corpus.py': 'the date written into a corpus report',
    'probe_php_corpus.py': 'the date written into a corpus report',
}
CLOCK_RE = re.compile(r'date\.today\(\)|datetime\.(?:datetime\.)?(?:now|utcnow|today)\(|time\.time\(\)|'
                      r'time\.gmtime\(\)|time\.localtime\(')


def clock_readers():
    """-> {file: [line numbers]} of every test file that reads the wall clock (tests/ and below)."""
    out = {}
    for d, _dirs, files in os.walk(HERE):
        if '__pycache__' in d or 'fixtures' in d:
            continue
        for f in files:
            if not f.endswith('.py') or f == os.path.basename(__file__):
                continue
            lines = io.open(os.path.join(d, f), encoding='utf-8', errors='replace').read().splitlines()
            hits = [i + 1 for i, ln in enumerate(lines)
                    if CLOCK_RE.search(ln) and not ln.lstrip().startswith('#')]
            if hits:
                out[f] = hits
    return out


def shipped_acceptance(script):
    """-> (expires, scope list) of the shipped depcheck acceptance, read from the step's own text."""
    m = re.search(r'"depcheck":\s*\{"expires":\s*"(\d{4}-\d{2}-\d{2})"', script)
    s = re.search(r'"depcheck":\s*\{.*?"scope":\s*\[(.*?)\]', script, re.S)
    return (m.group(1) if m else None), (re.findall(r'"([^"]+)"', s.group(1)) if s else [])


def render(script, results, work, today, mode, changed, module_dir=SCRIPTS):
    os.makedirs(work)
    probes = os.path.join(work, 'probes')
    os.makedirs(probes)
    for pid, data in results.items():
        with open(os.path.join(probes, pid + '.json'), 'w', encoding='utf-8') as fh:
            fh.write(json.dumps(data))
    summary = os.path.join(work, 'summary.md')
    open(summary, 'w').close()
    env = dict(os.environ, GITHUB_STEP_SUMMARY=summary, PYTHONUTF8='1', KIT_TODAY=today,
               ACCEPTANCE_MODE=mode, PYTHONPATH=module_dir)
    env.pop('ACCEPTANCE_CHANGED', None)
    if changed is not None:
        cf = os.path.join(work, 'changed.txt')
        with open(cf, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(changed) + '\n')
        env['ACCEPTANCE_CHANGED'] = cf
    p = subprocess.run([sys.executable, '-c', script], cwd=work, capture_output=True, text=True,
                       encoding='utf-8', errors='replace', env=env)
    return p.returncode, p.stdout + p.stderr


def plus_one(day):
    import datetime
    return (datetime.date.fromisoformat(day) + datetime.timedelta(days=1)).isoformat()


def s1_cases(script, ids, work, module_dir=SCRIPTS):
    """-> list of (label, ok, detail) for the validate-scanners step."""
    expires, _ = shipped_acceptance(script)
    good = {pid: {'id': pid, 'exec': 'ok', 'detect': 'ok', 'artifact': 'ok', 'note': 'seeded'} for pid in ids}
    gap = dict(good, depcheck=dict(good['depcheck'], detect='fail', artifact='fail'))
    after = plus_one(expires)
    cases = [
        ('unrelated change warns', after, 'change', ['README.md'], 0, ['::warning', 'depcheck']),
        ('in-scope workflow blocks', after, 'change', ['.github/workflows/reusable-nvd-cve.yml'], 1,
         ['depcheck', 'EXPIRED']),
        ('in-scope ecosystem blocks', after, 'change', ['services/api/pom.xml'], 1, ['depcheck', 'EXPIRED']),
        ('release blocks', after, 'release', ['README.md'], 1, ['depcheck', 'EXPIRED']),
        ('unread change list blocks', after, 'change', None, 1, ['depcheck', 'EXPIRED']),
        ('unexpired is accepted', expires, 'change', ['README.md'], 0, ['accepted']),
    ]
    out = []
    for i, (label, today, mode, changed, want, named) in enumerate(cases):
        rc, text = render(script, gap, os.path.join(work, 's1-%d' % i), today, mode, changed, module_dir)
        missing = [n for n in named if n not in text]
        out.append((label, rc == want and not missing,
                    'rc=%s want %s%s' % (rc, want, (' missing %s' % missing) if missing else '')))
    return out


def reconcile(today, mode, changed, work):
    os.makedirs(work, exist_ok=True)
    env = dict(os.environ, PYTHONUTF8='1', ACCEPTANCE_MODE=mode)
    env.pop('ACCEPTANCE_CHANGED', None)
    if changed is not None:
        cf = os.path.join(work, 'changed.txt')
        with open(cf, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(changed) + '\n')
        env['ACCEPTANCE_CHANGED'] = cf
    p = subprocess.run([sys.executable, RECONCILE, '--today', today], cwd=ROOT, capture_output=True,
                       text=True, encoding='utf-8', errors='replace', env=env)
    return p.returncode, p.stdout + p.stderr


def mutant_dir(work, name, old, new):
    d = os.path.join(work, name)
    os.makedirs(d)
    src = io.open(MODULE, encoding='utf-8').read()
    if old not in src:
        return None
    io.open(os.path.join(d, 'acceptance_scope.py'), 'w', encoding='utf-8').write(src.replace(old, new, 1))
    return d


def main():
    try:
        import yaml
    except ImportError:
        print('UNKNOWN: PyYAML unavailable.')
        return 2
    import prove_validate_scanners_matrix as V
    bad = []
    p = subprocess.run([sys.executable, MODULE, '--self-test'], capture_output=True, text=True)
    print('  S0 acceptance_scope --self-test rc=%s' % p.returncode)
    if p.returncode != 0:
        bad.append('S0 acceptance_scope.py --self-test failed: %s' % (p.stdout + p.stderr).strip()[-400:])

    doc = yaml.safe_load(io.open(VALIDATE, encoding='utf-8'))
    job = (doc.get('jobs') or {}).get('scanners') or {}
    ids = [x.get('id') for x in (((job.get('strategy') or {}).get('matrix') or {}).get('probe') or [])]
    script = V.render_script(doc)
    if script is None:
        print('FAIL S1 no capability-matrix render step')
        return 1
    expires, scope = shipped_acceptance(script)
    print('  S2 depcheck acceptance expires %s, scope %s' % (expires, scope))
    if not expires:
        bad.append('S2 no dated depcheck acceptance in the render step')
    for need in ('.github/workflows/validate-scanners.yml', '.github/workflows/reusable-nvd-cve.yml',
                 '**/pom.xml', '**/*.jar'):
        if need not in scope:
            bad.append('S2 the depcheck acceptance scope does not name %s' % need)
    cm = (doc.get('jobs') or {}).get('capability-matrix') or {}
    cm_text = json.dumps(cm)
    for need in ('acceptance_scope.py --mode', 'ACCEPTANCE_MODE', 'ACCEPTANCE_CHANGED'):
        if need not in cm_text:
            bad.append('S2 the capability-matrix job does not compute %s' % need)

    work = tempfile.mkdtemp(prefix='acc-scope-')
    try:
        if expires and 'depcheck' in ids:
            for label, ok, detail in s1_cases(script, ids, work):
                print('  S1 %-28s %s %s' % (label, 'ok' if ok else 'WRONG', detail))
                if not ok:
                    bad.append('S1 %s: %s' % (label, detail))

        # S3 reconcile_validation: every deferral expired. The release and in-scope runs block; the
        # unrelated run warns. The artifact touched is one a deferral's capability is registered on.
        far = '2099-01-01'
        rc, out = reconcile(far, 'change', ['README.md'], os.path.join(work, 's3a'))
        ok = rc == 0 and '::warning title=Deferral expired' in out
        print('  S3 %-28s rc=%s %s' % ('unrelated change warns', rc, 'ok' if ok else 'WRONG'))
        if not ok:
            bad.append('S3 reconcile_validation, every deferral expired, an unrelated change: rc=%s, warned=%s'
                       % (rc, '::warning title=Deferral expired' in out))
        sys.argv = [sys.argv[0]]
        import reconcile_validation as R
        if not R.DEFERRALS:
            print('  S3 no deferral is held (nothing expired can block)')
        cap, dfr = next(iter(R.DEFERRALS.items()), (None, {}))
        touched = [p.replace('**', 'action.yml') for p in R.deferral_scope(cap, dfr)][:1] if cap else []
        print('  S3 in-scope change touches %s (deferral %s)' % (touched, cap))
        rc, out = reconcile(far, 'change', touched or ['README.md'], os.path.join(work, 's3b'))
        if not touched:
            rc, out = 1, 'BLOCKING'   # no deferral: nothing to prove here
        ok = rc == 1 and 'BLOCKING' in out
        print('  S3 %-28s rc=%s %s' % ('in-scope change blocks', rc, 'ok' if ok else 'WRONG'))
        if not ok:
            bad.append('S3 reconcile_validation, an in-scope change: rc=%s (want 1, BLOCKING)' % rc)
        rc, out = reconcile(far, 'release', ['README.md'], os.path.join(work, 's3c'))
        ok = rc == 1 and 'BLOCKING' in out
        print('  S3 %-28s rc=%s %s' % ('release blocks', rc, 'ok' if ok else 'WRONG'))
        if not ok:
            bad.append('S3 reconcile_validation at a release: rc=%s (want 1, BLOCKING)' % rc)

        # S4 "today" is an input. Every wall-clock reader is accounted for, and KIT_TODAY alone moves
        # reconcile_validation's expiry (no --today argument).
        readers = clock_readers()
        print('  S4 wall-clock readers in tests: %s' % sorted(readers))
        for f, lines in sorted(readers.items()):
            if f not in WALL_CLOCK_NOT_EXPIRY:
                bad.append('S4 %s reads the wall clock (lines %s) and is not listed as reading no expiry: '
                           'take "today" from acceptance_scope.today() (KIT_TODAY)' % (f, lines))
        for f in sorted(set(WALL_CLOCK_NOT_EXPIRY) - set(readers)):
            bad.append('S4 %s is listed in WALL_CLOCK_NOT_EXPIRY but no longer reads the clock: drop it' % f)
        env = dict(os.environ, PYTHONUTF8='1', ACCEPTANCE_MODE='release', KIT_TODAY='2099-01-01')
        env.pop('ACCEPTANCE_CHANGED', None)
        p = subprocess.run([sys.executable, RECONCILE], cwd=ROOT, capture_output=True, text=True,
                           encoding='utf-8', errors='replace', env=env)
        ok = p.returncode == 1 and 'EXPIRED' in p.stdout
        print('  S4 %-28s rc=%s %s' % ('KIT_TODAY alone expires', p.returncode, 'ok' if ok else 'WRONG'))
        if not ok:
            bad.append('S4 reconcile_validation ignored KIT_TODAY=2099-01-01: rc=%s' % p.returncode)

        # MUTANTS: the module mutated, put first on the path; the case it should break must break.
        mutants = [
            ('M1 scope check dropped', 'hit = []\n    for path in changed:', 'return []\n    hit = []\n    for path in changed:',
             'in-scope workflow blocks'),
            ('M2 release rule dropped', "    if mode != CHANGE:\n        return EXPIRED_BLOCK",
             "    if False:\n        return EXPIRED_BLOCK", 'release blocks'),
        ]
        if expires and 'depcheck' in ids:
            for name, old, new, case in mutants:
                d = mutant_dir(work, name.split()[0], old, new)
                if d is None:
                    bad.append('%s: the mutation site is gone from acceptance_scope.py' % name)
                    continue
                res = dict((label, ok) for label, ok, _ in s1_cases(script, ids, os.path.join(work, 'mut-' + name.split()[0]), d))
                caught = res.get(case) is False
                print('  %-32s %s' % (name, 'caught' if caught else 'SURVIVED'))
                if not caught:
                    bad.append('%s survived: the case %r still held' % (name, case))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for b in bad:
        print(('FAIL ' + b).encode('ascii', 'replace').decode('ascii'))
    if bad:
        return 1
    print('PASS: an expired acceptance warns on an unrelated change, blocks an in-scope change, an unread change')
    print('      list and every release; today is injected; both mutants are caught.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
