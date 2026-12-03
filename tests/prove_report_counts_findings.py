#!/usr/bin/env python3
"""Prove the reporter publishes the findings evidence the gate reads, and never invents a zero (C3).

The gate's assurance_state now follows `blocking_findings` and `jobs_with_findings`, which the
reporter writes to $GITHUB_OUTPUT in batch mode. This runs the real reporter over a sandboxed state
directory in three shapes:

    findings     one established row whose SARIF carries an error-level result -> 1, that job
    not_run      the same SARIF, but the job did not run                        -> 0, no job
                 (a row that established nothing contributes nothing; it is not a clean zero)
    two_jobs     findings in two jobs                                           -> 2, both jobs
    secret       a gitleaks finding in secret-scan -> 1, and secret_findings names its
                 fingerprint (scan_report.fingerprint) -- the key a policy-register secret
                 exception names (owner ruling 2026-10-22, lane L-S); no other row adds to it
    secret_medium / secret_high / secret_mixed  (consumer defect D-A, workbench runs 47006682164 and
                 47007563514) gitleaks SARIF carries no `level`, so the reporter grades its findings
                 MEDIUM; secret_findings must still name EVERY one, whatever the grade -- the gate
                 counts them all (secret_count), and an exception can only match a published
                 fingerprint. On c7547ed secret_findings was EMPTY for MEDIUM, so five correct register
                 exceptions still left the run BLOCKED. Mixed grades (none, warning, error, note) -> all.
    MUTANT       the reporter with secret_findings taken from the BLOCKING list again (the c7547ed
                 shape) must fail secret_medium; a surviving mutant fails this proof.

EXIT  0 counts are right   1 wrong   2 could not be checked
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
REPORTER = os.path.join(ROOT, 'scripts', 'scan_report.py')

SARIF = {
    'version': '2.1.0',
    'runs': [{
        'tool': {'driver': {'name': 'bandit', 'rules': [{'id': 'B602'}]}},
        'results': [{
            'ruleId': 'B602', 'level': 'error',
            'message': {'text': 'subprocess call with shell=True'},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': 'app/run.py'},
                'region': {'startLine': 12}}}],
        }],
    }],
}


def state(scanner, job, execution, sarif):
    return {'scanner': scanner, 'applicability': 'APPLICABLE', 'execution': execution,
            'scope': 'python', 'sarif': sarif, 'artifact': 'RETAINED', 'upload': 'COMPLETE',
            'gate': 'PASS', 'job': job}


GITLEAKS = {
    'version': '2.1.0',
    'runs': [{
        'tool': {'driver': {'name': 'gitleaks', 'rules': [{'id': 'generic-api-key'}]}},
        'results': [{
            'ruleId': 'generic-api-key', 'level': 'error',
            'message': {'text': 'generic-api-key has detected secret for file app/settings.py.'},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': 'app/settings.py'},
                'region': {'startLine': 3}}}],
        }],
    }],
}


def gitleaks_doc(levels):
    """A gitleaks-shaped SARIF, one result per entry of `levels` (None = no `level` key, which is what
    gitleaks actually writes). Each result a different rule and file, so each has its own fingerprint."""
    rules = ['github-pat', 'jwt', 'private-key', 'aws-access-token', 'generic-api-key']
    results = []
    for i, lvl in enumerate(levels):
        rid, uri = rules[i % len(rules)], 'fixtures/f%d.json' % i
        r = {'ruleId': rid, 'message': {'text': '%s has detected secret for file %s.' % (rid, uri)},
             'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri},
                                                 'region': {'startLine': 3 + i}}}]}
        if lvl is not None:
            r['level'] = lvl
        results.append(r)
    return {'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'gitleaks',
                                                             'rules': [{'id': x} for x in rules]}},
                                          'results': results}]}


def fingerprints_of(doc):
    sys.path.insert(0, os.path.join(ROOT, 'scripts'))
    import scan_report
    return ' '.join(sorted(scan_report.fingerprint(
        'gitleaks', r['ruleId'], r['locations'][0]['physicalLocation']['artifactLocation']['uri'],
        r['message']['text']) for r in doc['runs'][0]['results']))


SCRIPTS = os.path.join(ROOT, 'scripts')
# The c7547ed shape, put back: the secret fingerprints taken from the blocking list (CRITICAL/HIGH only).
MUTANT_FIXED = "secret_fps.extend(f['fp'] for f in findings)"
MUTANT_BROKEN = "secret_fps.extend(f['fp'] for f in blk)"


def run_case(states, docs=None, reporter=None):
    work = tempfile.mkdtemp(prefix='report-counts-')
    try:
        for name, st in states:
            doc = (docs or {}).get(name) or (GITLEAKS if st['scanner'] == 'gitleaks' else SARIF)
            io.open(os.path.join(work, st['sarif']), 'w', encoding='utf-8').write(json.dumps(doc))
            io.open(os.path.join(work, 'state-%s.json' % name), 'w', encoding='utf-8').write(
                json.dumps(st))
        out = os.path.join(work, 'gh_output')
        io.open(out, 'w').close()
        env = dict(os.environ, GITHUB_OUTPUT=out, GITHUB_STEP_SUMMARY='')
        if reporter:
            # A mutant copy beside the real modules: scripts/ on the path, the copy run as __main__.
            boot = ('import runpy, sys; sys.path.insert(0, %r); sys.argv = [%r, "--batch", %r, '
                    '"--max-detail", "1"]; runpy.run_path(%r, run_name="__main__")'
                    % (SCRIPTS, reporter, work, reporter))
            p = subprocess.run([sys.executable, '-E', '-s', '-c', boot], capture_output=True, text=True,
                               env=env)
        else:
            p = subprocess.run([sys.executable, '-E', '-s', REPORTER, '--batch', work,
                                '--max-detail', '1'], capture_output=True, text=True, env=env)
        got = {}
        for line in io.open(out, encoding='utf-8'):
            if '=' in line:
                k, v = line.rstrip('\n').split('=', 1)
                got[k] = v
        # Resolved while the sandbox still exists: the path is only meaningful here.
        got['findings_written'] = bool(got.get('findings')) and os.path.isfile(got['findings'])
        return p.returncode, got, (p.stdout or '')[-600:] + (p.stderr or '')[-600:]
    finally:
        shutil.rmtree(work, ignore_errors=True)


CASES = [
    ('findings', [('bandit', state('bandit', 'sast-bandit', 'COMPLETE', 'bandit.sarif'))],
     '1', 'sast-bandit'),
    ('not_run', [('bandit', state('bandit', 'sast-bandit', 'NOT_RUN', 'bandit.sarif'))],
     '0', ''),
    ('two_jobs', [('bandit', state('bandit', 'sast-bandit', 'COMPLETE', 'bandit.sarif')),
                  ('semgrep', state('semgrep', 'sast-semgrep', 'COMPLETE', 'semgrep.sarif'))],
     '2', 'sast-bandit sast-semgrep'),
    ('secret', [('gitleaks', state('gitleaks', 'secret-scan', 'COMPLETE', 'gitleaks.sarif')),
                ('bandit', state('bandit', 'sast-bandit', 'COMPLETE', 'bandit.sarif'))],
     '2', 'sast-bandit secret-scan'),
]


def main():
    bad = []
    for name, states, want_n, want_jobs in CASES:
        rc, got, log = run_case(states)
        n, jobs = got.get('blocking_findings'), got.get('jobs_with_findings')
        print('  %-10s exit=%d blocking_findings=%r jobs_with_findings=%r' % (name, rc, n, jobs))
        if n is None:
            bad.append('%s: no blocking_findings written to GITHUB_OUTPUT' % name)
            print(log)
            continue
        if n != want_n or (jobs or '') != want_jobs:
            bad.append('%s: got (%s, %r), expected (%s, %r)' % (name, n, jobs, want_n, want_jobs))
        # L52: the findings file is published on EVERY shape, including the one that established
        # nothing -- an empty list there is "nothing fingerprintable arrived", and its absence
        # would be "the reporter never got this far". Both are facts a consumer needs apart.
        if not got.get('findings_written'):
            bad.append('%s: no findings file was published beside the counts' % name)
        # THE SECRET FINDINGS BY FINGERPRINT (lane L-S): exactly the secret scan's, one per finding.
        sys.path.insert(0, os.path.join(ROOT, 'scripts'))
        import scan_report
        r0 = GITLEAKS['runs'][0]['results'][0]
        want_fp = scan_report.fingerprint('gitleaks', r0['ruleId'], 'app/settings.py',
                                          r0['message']['text']) if name == 'secret' else ''
        if 'secret_findings' not in got:
            bad.append('%s: no secret_findings written to GITHUB_OUTPUT' % name)
        elif got['secret_findings'] != want_fp:
            bad.append('%s: secret_findings=%r, expected %r' % (name, got['secret_findings'], want_fp))
    bad += check_secret_grades()
    if bad:
        for b in bad:
            print('FAIL: %s' % b)
        return 1
    print('PASS: the reporter counts blocking findings over established rows only, per job.')
    return 0


SECRET_GRADES = [
    # name, levels of the gitleaks results, expected blocking_findings, expected jobs_with_findings
    ('secret_medium', [None, None, None, None, None], '0', ''),
    ('secret_high', ['error', 'error'], '2', 'secret-scan'),
    ('secret_mixed', [None, 'warning', 'error', 'note'], '1', 'secret-scan'),
]


def check_secret_grades():
    """D-A: every secret finding publishes its fingerprint, whatever the reporter graded it."""
    bad = []
    st = [('gitleaks', state('gitleaks', 'secret-scan', 'COMPLETE', 'gitleaks.sarif'))]
    for name, levels, want_n, want_jobs in SECRET_GRADES:
        doc = gitleaks_doc(levels)
        want_fp = fingerprints_of(doc)
        rc, got, log = run_case(st, docs={'gitleaks': doc})
        print('  %-14s exit=%d blocking_findings=%r secret_findings=%r'
              % (name, rc, got.get('blocking_findings'), got.get('secret_findings')))
        if got.get('secret_findings') != want_fp:
            bad.append('%s: secret_findings=%r, expected every one of the %d secret(s) %r -- an exception '
                       'can only match a published fingerprint' % (name, got.get('secret_findings'),
                                                                    len(levels), want_fp))
        if got.get('blocking_findings') != want_n or (got.get('jobs_with_findings') or '') != want_jobs:
            bad.append('%s: blocking (%r, %r), expected (%s, %r) -- publishing a fingerprint does not '
                       'change the grade' % (name, got.get('blocking_findings'),
                                             got.get('jobs_with_findings'), want_n, want_jobs))
    # THE MUTANT: the c7547ed shape put back must be caught by the MEDIUM case.
    src = io.open(REPORTER, encoding='utf-8').read()
    if src.count(MUTANT_FIXED) != 1:
        bad.append('MUTANT: the secret_findings line %r is not in scan_report.py exactly once' % MUTANT_FIXED)
        return bad
    mdir = tempfile.mkdtemp(prefix='report-counts-mutant-')
    try:
        mpath = os.path.join(mdir, 'scan_report.py')
        io.open(mpath, 'w', encoding='utf-8').write(src.replace(MUTANT_FIXED, MUTANT_BROKEN))
        doc = gitleaks_doc([None, None, None])
        rc, got, log = run_case(st, docs={'gitleaks': doc}, reporter=mpath)
        caught = got.get('secret_findings') != fingerprints_of(doc)
        print('  %-14s exit=%d secret_findings=%r -> %s' % ('MUTANT blk', rc, got.get('secret_findings'),
                                                          'caught' if caught else 'SURVIVED'))
        if 'secret_findings' not in got:
            bad.append('MUTANT: the mutant reporter wrote no secret_findings (it did not run): %s' % log)
        elif not caught:
            bad.append('MUTANT: secret_findings from the blocking list survived the MEDIUM case')
    finally:
        shutil.rmtree(mdir, ignore_errors=True)
    return bad


if __name__ == '__main__':
    sys.exit(main())
