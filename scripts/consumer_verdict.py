#!/usr/bin/env python3
"""One required check that ENFORCES the kit's verdict, for a repository that deploys nothing (K3, K4, K14).

WHY THIS EXISTS (consumer adoption 2026-12-02; KDEC-078 PROPOSED)

    The security gate job (`security / Security gate`) passes DECISION_REQUIRED and every advisory:
    only a deploy refuses them (docs/adoption/POLICY_REGISTER.md, "What the gate emits"). A scan-only
    repository that requires that job therefore merges a change whose verdict is "a person must
    decide", as the branch-protection guide told it to. The landing zone and the workbench each wrote
    their own aggregate that reads routing_result; this is that aggregate, once, in the kit, so no
    consumer re-implements it (K14: with the KDEC-076 scoped, expiring acceptance rule).

WHAT PASSES (anything else fails; unknown is never a pass)

    every job in `needs` succeeded (skipped, cancelled, failed or missing = FAIL), and every job named
        in --require-jobs is present
    the security job's routing_result is PROCEED, or PROCEED_WITH_ADVISORY whose EVERY named cause is
        either a register exception the kit itself validated (SECRET_EXCEPTION_ATTRIBUTED,
        KNOWN_EXPLOITED_EXCEPTION_ATTRIBUTED) or an in-force acceptance in the consumer's acceptance
        file. DECISION_REQUIRED, BLOCKED, an empty verdict, or an advisory with no named cause FAIL.
    scanner_obligations is SATISFIED, or its state is accepted as cause OBLIGATION_<state>
    with --require-rung R: rung_effective at R or above; below it FAILS on a push to the default
        branch and WARNS elsewhere (the kit reads the register from the default branch only)
    with --policy-job J: J's routing_result is PROCEED
    with --dependabot-job J: J's state is OK or NOTHING_TO_CHECK

ACCEPTANCES (--acceptances FILE, schema kit-consumer-acceptances/1)

    {"schema": "kit-consumer-acceptances/1", "acceptances": [{"id", "cause", "match"?, "reason",
     "requested_by", "approver", "ticket", "decided_on", "expires", "scope": [globs]}]}
    The approver is never the requester; the ticket is a work-item key (ABC-123); expires is at most
    90 days after decided_on (the kit's weakening ceiling); scope names what the accepted gap covers.
    One bad entry makes the whole file untrusted: the check FAILS. An acceptance may not name a
    register-exception cause (the kit's policy register decides those).
    EXPIRY IS KDEC-076, through scripts/acceptance_scope.py: expired, it BLOCKS every release (a push
    to the default branch, a pull request into it, a schedule, a dispatch on it) and every change that
    touches its scope; on any other change it WARNS. Nothing renews by itself.

USAGE
    python3 scripts/consumer_verdict.py --needs-json "$NEEDS" [--require-jobs a,b] [--security-job security]
        [--policy-job policy] [--dependabot-job dependabot-config] [--require-rung run]
        [--acceptances .security/consumer-acceptances.json] [--changed-files FILE] [--out DIR]
    python3 scripts/consumer_verdict.py --self-test
    The run context comes from GITHUB_EVENT_NAME, GITHUB_REF, GITHUB_BASE_REF and --default-branch
    (else GITHUB_DEFAULT_BRANCH); today from KIT_TODAY, else the UTC date.

EXIT  0 every row passes (warnings allowed)   1 a row fails   2 could not decide (bad input)
"""
import argparse
import datetime
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import acceptance_scope as A  # noqa: E402

SCHEMA = 'kit-consumer-acceptances/1'
REGISTER_EXCEPTION_CAUSES = {'SECRET_EXCEPTION_ATTRIBUTED', 'KNOWN_EXPLOITED_EXCEPTION_ATTRIBUTED'}
MAX_DAYS = 90
FIELDS = {'id', 'cause', 'match', 'reason', 'requested_by', 'approver', 'ticket', 'decided_on', 'expires', 'scope'}
TICKET = re.compile(r'^[A-Z][A-Z0-9]+-\d+$')
RUNGS = ['crawl', 'walk', 'run']


def _date(v):
    try:
        return datetime.date.fromisoformat(str(v))
    except ValueError:
        return None


def validate(doc):
    """-> (acceptances, problems). Any problem: no acceptance is trusted."""
    if not isinstance(doc, dict):
        return [], ['the acceptance file is not a JSON object']
    problems = []
    if doc.get('schema') != SCHEMA:
        problems.append('schema must be "%s"' % SCHEMA)
    items = doc.get('acceptances')
    if not isinstance(items, list):
        return [], problems + ['"acceptances" must be a list']
    seen = set()
    for i, a in enumerate(items):
        w = 'acceptances[%d]' % i
        if not isinstance(a, dict):
            problems.append('%s is not an object' % w)
            continue
        problems += ['%s: unknown field "%s"' % (w, k) for k in sorted(set(a) - FIELDS)]
        for k in ('id', 'cause', 'reason', 'requested_by', 'approver', 'ticket'):
            if not isinstance(a.get(k), str) or not a[k].strip():
                problems.append('%s: "%s" is required' % (w, k))
        if 'match' in a and (not isinstance(a['match'], str) or not a['match'].strip()):
            problems.append('%s: "match", when present, must be a non-empty string' % w)
        if a.get('id') in seen:
            problems.append('%s: duplicate id "%s"' % (w, a.get('id')))
        seen.add(a.get('id'))
        if a.get('cause') in REGISTER_EXCEPTION_CAUSES:
            problems.append('%s: %s is decided by the kit\'s policy register, not here' % (w, a['cause']))
        if isinstance(a.get('ticket'), str) and not TICKET.match(a['ticket']):
            problems.append('%s: ticket "%s" is not a work-item key (PROJECT-123)' % (w, a['ticket']))
        if a.get('approver') and a.get('approver') == a.get('requested_by'):
            problems.append('%s: the approver may not be the requester' % w)
        d0, d1 = _date(a.get('decided_on')), _date(a.get('expires'))
        if not d0:
            problems.append('%s: decided_on must be YYYY-MM-DD' % w)
        if not d1:
            problems.append('%s: expires must be YYYY-MM-DD' % w)
        if d0 and d1 and not 0 <= (d1 - d0).days <= MAX_DAYS:
            problems.append('%s: expires must be 0..%d days after decided_on' % (w, MAX_DAYS))
        sc = a.get('scope')
        if not isinstance(sc, list) or not sc or not all(isinstance(s, str) and s.strip() for s in sc):
            problems.append('%s: scope must be a non-empty list of path globs' % w)
    return ([] if problems else items), problems


def judge(cause, evidence, accs, ctx, used):
    if cause in REGISTER_EXCEPTION_CAUSES:
        return ('PASS', 'cause %s' % cause, 'a register exception the kit validated (ticketed, approved, expiring)')
    cands = [a for a in accs if a['cause'] == cause and ('match' not in a or a['match'] in evidence)]
    if not cands:
        return ('FAIL', 'cause %s' % cause, 'no register exception and no acceptance covers it')
    live = [a for a in cands if _date(a['expires']) >= ctx['today']]
    a = live[0] if live else cands[0]
    used.add(a['id'])
    st, why = A.verdict(a['expires'], ctx['today'], ctx['mode'], a['scope'], ctx['changed'])
    detail = '%s %s (%s, approver %s): %s' % ('ACCEPTED by' if st == A.ACCEPTED else 'acceptance', a['id'],
                                               a['ticket'], a['approver'], why)
    return ({A.ACCEPTED: 'PASS', A.EXPIRED_WARN: 'WARN'}.get(st, 'FAIL'), 'cause %s' % cause, detail)


def aggregate(needs, accs, ctx, opts):
    rows, used = [], set()
    for job in sorted(set(needs) | set(opts['require_jobs'])):
        r = (needs.get(job) or {}).get('result')
        rows.append(('PASS' if r == 'success' else 'FAIL', 'job %s' % job,
                     'result %s' % r if r else 'missing from needs, or no result'))
    sec = (needs.get(opts['security_job']) or {}).get('outputs') or {}
    route = (sec.get('routing_result') or '').strip()
    if route == 'PROCEED':
        rows.append(('PASS', 'routing_result', 'PROCEED'))
    elif route == 'PROCEED_WITH_ADVISORY':
        causes = [c.strip() for c in (sec.get('advisory_causes') or '').split(',') if c.strip()]
        if not causes:
            rows.append(('FAIL', 'routing_result', 'PROCEED_WITH_ADVISORY with no named cause: unexplained is never a pass'))
        else:
            rows.append(('PASS', 'routing_result', 'PROCEED_WITH_ADVISORY; each cause judged below'))
            rows += [judge(c, sec.get('unestablished') or '', accs, ctx, used) for c in causes]
    else:
        rows.append(('FAIL', 'routing_result', '%s lets nothing merge here' % route if route else
                     'no verdict: the security job reported no routing_result'))
    obl = (sec.get('scanner_obligations') or '').split(';')[0].strip()
    if obl == 'SATISFIED':
        rows.append(('PASS', 'scanner_obligations', 'SATISFIED'))
    elif not obl:
        rows.append(('FAIL', 'scanner_obligations', 'not reported'))
    else:
        rows.append(judge('OBLIGATION_' + obl, sec.get('scanner_obligations') or '', accs, ctx, used))
    if opts['require_rung']:
        rung = (sec.get('rung_effective') or '').strip()
        ok = rung in RUNGS and RUNGS.index(rung) >= RUNGS.index(opts['require_rung'])
        push_default = ctx['event'] == 'push' and ctx['ref'] == 'refs/heads/' + ctx['default_branch']
        rows.append(('PASS' if ok else 'FAIL' if push_default else 'WARN', 'rung_effective',
                     '%s (required %s%s)' % (rung or 'unknown', opts['require_rung'], '' if ok else
                                             '; the register on the default branch sets it')))
    if opts['policy_job']:
        pol = (((needs.get(opts['policy_job']) or {}).get('outputs') or {}).get('routing_result') or '').strip()
        rows.append(('PASS' if pol == 'PROCEED' else 'FAIL', 'policy routing_result', pol or 'not reported'))
    if opts['dependabot_job']:
        dep = (((needs.get(opts['dependabot_job']) or {}).get('outputs') or {}).get('state') or '').strip()
        rows.append(('PASS' if dep in ('OK', 'NOTHING_TO_CHECK') else 'FAIL', 'dependabot-config state', dep or 'not reported'))
    rows += [('WARN', 'acceptance %s' % a['id'], 'not used by this run; remove it once the gap is closed')
             for a in accs if a['id'] not in used]
    return rows


def run(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--needs-json', default=os.environ.get('KIT_NEEDS_JSON', ''))
    ap.add_argument('--require-jobs', default='')
    ap.add_argument('--security-job', default='security')
    ap.add_argument('--policy-job', default='')
    ap.add_argument('--dependabot-job', default='')
    ap.add_argument('--require-rung', choices=[''] + RUNGS, default='')
    ap.add_argument('--acceptances', default='')
    ap.add_argument('--changed-files', default='')
    ap.add_argument('--default-branch', default=os.environ.get('GITHUB_DEFAULT_BRANCH', ''))
    ap.add_argument('--out', default='')
    a = ap.parse_args(argv)
    try:
        needs = json.loads(a.needs_json)
        assert isinstance(needs, dict)
    except (ValueError, AssertionError):
        print('UNKNOWN: --needs-json is not the JSON object toJSON(needs) gives')
        return 2
    accs, problems = [], []
    if a.acceptances:
        try:
            with open(a.acceptances, encoding='utf-8') as fh:
                accs, problems = validate(json.load(fh))
        except (OSError, ValueError) as e:
            problems = ['could not read %s: %s' % (a.acceptances, e)]
    changed = None
    if a.changed_files:
        try:
            with open(a.changed_files, encoding='utf-8') as fh:
                changed = [ln.strip() for ln in fh if ln.strip()]
        except OSError:
            changed = None
    ctx = {'event': os.environ.get('GITHUB_EVENT_NAME', ''), 'ref': os.environ.get('GITHUB_REF', ''),
           'default_branch': a.default_branch, 'changed': changed, 'today': A.today()}
    ctx['mode'] = A.run_mode(ctx['event'], ctx['ref'], os.environ.get('GITHUB_BASE_REF', ''), a.default_branch)
    opts = {'require_jobs': [j.strip() for j in a.require_jobs.split(',') if j.strip()],
            'security_job': a.security_job, 'policy_job': a.policy_job, 'dependabot_job': a.dependabot_job,
            'require_rung': a.require_rung}
    rows = [('FAIL', 'acceptance file', p) for p in problems] + aggregate(needs, accs, ctx, opts)
    ok = all(r[0] != 'FAIL' for r in rows)
    print('Consumer verdict (%s run, today %s): %s' % (ctx['mode'], ctx['today'], 'PASS' if ok else 'FAIL'))
    for st, check, detail in rows:
        print('  %-4s %-28s %s' % (st, check, detail))
        if st != 'PASS':
            print('::%s title=%s::%s' % ('error' if st == 'FAIL' else 'warning', check.replace(':', ' '),
                                         detail.replace('%', '%25').replace('\r', '').replace('\n', ' ')))
    summ = os.environ.get('GITHUB_STEP_SUMMARY')
    if summ:
        with open(summ, 'a', encoding='utf-8') as fh:
            fh.write('### Consumer verdict: %s\n\n| status | check | detail |\n|---|---|---|\n' % ('PASS' if ok else 'FAIL'))
            for st, check, detail in rows:
                fh.write('| %s | %s | %s |\n' % (st, check, detail.replace('|', '/').replace('\n', ' ')))
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, 'consumer-verdict.json'), 'w', encoding='utf-8') as fh:
            json.dump({'ok': ok, 'mode': ctx['mode'], 'today': str(ctx['today']),
                       'rows': [{'status': s, 'check': c, 'detail': d} for s, c, d in rows]}, fh, indent=1)
    return 0 if ok else 1


def self_test():
    ctx = {'event': 'pull_request', 'ref': 'refs/pull/1/merge', 'default_branch': 'main',
           'changed': ['src/a.ts'], 'today': datetime.date(2026, 12, 2), 'mode': A.CHANGE}
    good = {'security': {'result': 'success', 'outputs': {'routing_result': 'PROCEED', 'scanner_obligations': 'SATISFIED'}}}
    o = {'require_jobs': ['security'], 'security_job': 'security', 'policy_job': '', 'dependabot_job': '', 'require_rung': ''}
    acc = {'id': 'A1', 'cause': 'COVERAGE_PARTIAL', 'reason': 'r', 'requested_by': 'x', 'approver': 'y',
           'ticket': 'SEC-1', 'decided_on': '2026-11-01', 'expires': '2026-11-30', 'scope': ['src/**']}

    def ok(rows):
        return all(r[0] != 'FAIL' for r in rows)
    adv = {'security': {'result': 'success', 'outputs': {'routing_result': 'PROCEED_WITH_ADVISORY',
                                                         'advisory_causes': 'COVERAGE_PARTIAL', 'scanner_obligations': 'SATISFIED'}}}
    cases = [
        ('PROCEED passes', ok(aggregate(good, [], ctx, o))),
        ('DECISION_REQUIRED fails', not ok(aggregate({'security': {'result': 'success', 'outputs': {
            'routing_result': 'DECISION_REQUIRED', 'scanner_obligations': 'SATISFIED'}}}, [], ctx, o))),
        ('a skipped job fails', not ok(aggregate(dict(good, e2e={'result': 'skipped'}), [], ctx, o))),
        ('a required job missing fails', not ok(aggregate({}, [], ctx, o))),
        ('an unaccepted advisory fails', not ok(aggregate(adv, [], ctx, o))),
        ('an expired acceptance in scope blocks', not ok(aggregate(adv, [acc], ctx, o))),
        ('an expired acceptance out of scope warns', ok(aggregate(adv, [dict(acc, scope=['docs/**'])], ctx, o))),
        ('an expired acceptance blocks a release', not ok(aggregate(adv, [dict(acc, scope=['docs/**'])], dict(ctx, mode=A.RELEASE), o))),
        ('an in-force acceptance passes', ok(aggregate(adv, [dict(acc, expires='2027-01-15')], ctx, o))),
        ('self-approval is refused', bool(validate({'schema': SCHEMA, 'acceptances': [dict(acc, approver='x')]})[1])),
        ('over 90 days is refused', bool(validate({'schema': SCHEMA, 'acceptances': [dict(acc, expires='2027-03-01')]})[1])),
    ]
    bad = [n for n, r in cases if not r]
    for n, r in cases:
        print('  %s %s' % ('ok  ' if r else 'FAIL', n))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(self_test() if '--self-test' in sys.argv[1:] else run(sys.argv[1:]))
