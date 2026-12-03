#!/usr/bin/env python3
"""A scan-only repository's one required check ENFORCES the kit's verdict (K3, K4, K14; KDEC-078 PROPOSED).

WHY (consumer adoption 2026-12-02)
    The security gate job passes DECISION_REQUIRED and every advisory; only a deploy refuses them. The
    workbench required that job as documented and would have merged "a person must decide". The kit now
    ships the aggregate (scripts/consumer_verdict.py, .github/actions/consumer-verdict) with the KDEC-076
    acceptance rule, so no consumer re-implements it.

    V1  the CLI, end to end, on toJSON(needs)-shaped input: PROCEED passes; DECISION_REQUIRED, BLOCKED,
        a missing verdict, a skipped/failed/missing job, an unaccepted advisory, an unnamed advisory
        cause and an untrusted acceptance file FAIL; a register-exception cause passes
    V2  acceptances follow KDEC-076 through scripts/acceptance_scope.py: in force passes; expired and
        in scope blocks; expired out of scope warns; expired at a release (pull request into the
        default branch) blocks; self-approval, a non-key ticket, more than 90 days refused
    V3  rung: below the required rung FAILS on a push to the default branch, WARNS on a pull request
    V4  mutants: the routing check removed, and the acceptance expiry removed, are each caught by V1/V2
    V5  the composite: inputs travel by env (no expression in run:), it runs the kit's script by
        action_path, and docs/adoption/CONSUMER_AGGREGATE.md names it and the one required check

EXIT 0 all hold; 1 one does not; 2 could not be checked.
"""
import io
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, 'scripts', 'consumer_verdict.py')
ACTION = os.path.join(ROOT, '.github', 'actions', 'consumer-verdict', 'action.yml')
DOC = os.path.join(ROOT, 'docs', 'adoption', 'CONSUMER_AGGREGATE.md')
FAILS = []


def check(cond, label, detail=''):
    print('  %s %s%s' % ('ok  ' if cond else 'FAIL', label, ('  -- ' + str(detail)[:400]) if detail and not cond else ''))
    if not cond:
        FAILS.append(label)


def sec(route, causes='', obl='SATISFIED', rung='run', unest=''):
    return {'result': 'success', 'outputs': {'routing_result': route, 'advisory_causes': causes,
                                             'scanner_obligations': obl, 'rung_effective': rung,
                                             'unestablished': unest}}


ACC = {'id': 'A1', 'cause': 'COVERAGE_PARTIAL', 'reason': 'D-10', 'requested_by': 'dev', 'approver': 'lead',
       'ticket': 'SEC-1', 'decided_on': '2026-11-01', 'expires': '2026-11-30', 'scope': ['src/**']}


def run(needs, script=SCRIPT, acc=None, changed=('src/a.ts',), event='pull_request', base='main',
        ref='refs/pull/7/merge', today='2026-12-02', extra=()):
    d = tempfile.mkdtemp(prefix='cverdict-')
    argv = [sys.executable, script, '--needs-json', json.dumps(needs), '--require-jobs', 'security',
            '--default-branch', 'main', '--require-rung', 'run'] + list(extra)
    if acc is not None:
        p = os.path.join(d, 'acc.json')
        io.open(p, 'w', encoding='utf-8').write(json.dumps({'schema': 'kit-consumer-acceptances/1', 'acceptances': acc}))
        argv += ['--acceptances', p]
    if changed is not None:
        p = os.path.join(d, 'changed.txt')
        io.open(p, 'w', encoding='utf-8').write('\n'.join(changed) + '\n')
        argv += ['--changed-files', p]
    env = dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF=ref, GITHUB_BASE_REF=base, KIT_TODAY=today)
    env.pop('GITHUB_STEP_SUMMARY', None)
    p = subprocess.run(argv, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout + p.stderr


def cases(script=SCRIPT):
    """-> list of (label, passed?) for V1-V3 against `script`."""
    out = []
    feature = dict(base='dev')       # a pull request into a non-default branch: a change, not a release
    adv = {'security': sec('PROCEED_WITH_ADVISORY', 'COVERAGE_PARTIAL', unest='codeql')}
    for label, needs, want, kw in [
        ('V1 PROCEED passes', {'security': sec('PROCEED')}, 0, {}),
        ('V1 DECISION_REQUIRED fails', {'security': sec('DECISION_REQUIRED')}, 1, {}),
        ('V1 BLOCKED fails', {'security': sec('BLOCKED')}, 1, {}),
        ('V1 no verdict fails', {'security': {'result': 'success', 'outputs': {}}}, 1, {}),
        ('V1 a skipped job fails', {'security': sec('PROCEED'), 'e2e': {'result': 'skipped'}}, 1, {}),
        ('V1 a failed job fails', {'security': dict(sec('PROCEED'), result='failure')}, 1, {}),
        ('V1 a required job missing fails', {'unit': {'result': 'success'}}, 1, {}),
        ('V1 an unaccepted advisory fails', adv, 1, {}),
        ('V1 an advisory with no named cause fails', {'security': sec('PROCEED_WITH_ADVISORY')}, 1, {}),
        ('V1 a register-exception cause passes', {'security': sec('PROCEED_WITH_ADVISORY', 'SECRET_EXCEPTION_ATTRIBUTED')}, 0, {}),
        ('V1 an untrusted acceptance file fails', {'security': sec('PROCEED')}, 1, {'acc': [dict(ACC, approver='dev')]}),
        ('V2 an in-force acceptance passes', adv, 0, {'acc': [dict(ACC, expires='2027-01-15')], **feature}),
        ('V2 expired, change in scope: blocks', adv, 1, {'acc': [ACC], **feature}),
        ('V2 expired, change out of scope: warns, passes', adv, 0, {'acc': [dict(ACC, scope=['docs/**'])], **feature}),
        ('V2 expired at a release (PR into main): blocks', adv, 1, {'acc': [dict(ACC, scope=['docs/**'])]}),
        ('V2 a ticket that is not a work-item key is refused', adv, 1, {'acc': [dict(ACC, ticket='see slack', expires='2027-01-15')], **feature}),
        ('V2 more than 90 days is refused', adv, 1, {'acc': [dict(ACC, expires='2027-06-01')], **feature}),
        ('V3 rung crawl on a pull request warns, passes', {'security': sec('PROCEED', rung='crawl')}, 0, {}),
        ('V3 rung crawl on a push to main fails', {'security': sec('PROCEED', rung='crawl')}, 1,
         {'event': 'push', 'ref': 'refs/heads/main', 'base': ''}),
    ]:
        rc, log = run(needs, script=script, **kw)
        out.append((label, rc == want, 'rc=%s want=%s\n%s' % (rc, want, log[-500:])))
    return out


def mutant(old, new):
    src = io.open(SCRIPT, encoding='utf-8').read()
    if old not in src:
        return None
    d = tempfile.mkdtemp(prefix='cverdict-mut-')
    p = os.path.join(d, 'consumer_verdict.py')
    io.open(p, 'w', encoding='utf-8').write(src.replace(old, new, 1).replace(
        "sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))",
        "sys.path.insert(0, %r)" % os.path.join(ROOT, 'scripts')))
    return p


def main():
    if not os.path.isfile(SCRIPT):
        check(False, 'V0 scripts/consumer_verdict.py exists (the kit ships the aggregate)')
        return 1
    print('Consumer verdict (scripts/consumer_verdict.py):')
    for label, good, detail in cases():
        check(good, label, detail)
    rc = subprocess.run([sys.executable, SCRIPT, '--self-test'], capture_output=True, text=True).returncode
    check(rc == 0, 'V1 the script\'s own --self-test passes')
    for label, old, new in [
        ('V4 mutant: DECISION_REQUIRED let through', "    else:\n        rows.append(('FAIL', 'routing_result',",
         "    else:\n        rows.append(('PASS', 'routing_result',"),
        ('V4 mutant: KDEC-076 expiry rule bypassed',
         "    st, why = A.verdict(a['expires'], ctx['today'], ctx['mode'], a['scope'], ctx['changed'])",
         "    st, why = A.ACCEPTED, 'mutant'"),
    ]:
        p = mutant(old, new)
        if p is None:
            check(False, label, 'the mutated line is not in the script')
            continue
        survived = all(g for _, g, _ in cases(p))
        check(not survived, label + ' is caught')
    try:
        import yaml
    except ImportError:
        print('UNKNOWN: PyYAML unavailable for V5.')
        return 2
    act = yaml.safe_load(io.open(ACTION, encoding='utf-8'))
    step = act['runs']['steps'][0]
    check(act['runs']['using'] == 'composite' and '${{' not in step['run'],
          'V5 the composite passes inputs by env, never an expression in run:')
    check('github.action_path' in str(step.get('env')) and 'scripts/consumer_verdict.py' in str(step.get('env')),
          'V5 it runs the kit\'s own script at the pinned commit (action_path)')
    doc = io.open(DOC, encoding='utf-8').read()
    check('.github/actions/consumer-verdict' in doc and 'Checks required' in doc and 'if: always()' in doc,
          'V5 CONSUMER_AGGREGATE.md ships the single-aggregate pattern with the composite')
    if FAILS:
        print('FAIL: %d claim(s)' % len(FAILS))
        return 1
    print('PASS: the consumer aggregate enforces the verdict, applies KDEC-076 to acceptances, and is shipped.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
