#!/usr/bin/env python3
"""Run every test in a throwaway clone and fail if any of them changes a tracked file (N51).

WHY THIS EXISTS

    A test that rewrites a tracked file is a test that can leave the repository wrong. The kit had
    several: prove_ticket_idempotency.py replaced scripts/ticket_model.py with mutants in place and
    restored it only in a `finally` -- so a killed or concurrent run left a mutant in the tree, and a
    later commit could ship it. Three self-tests rewrote fixtures under tests/fixtures/. One proof
    deleted the shell's whole /tmp (WP0). "A test must never destroy what it did not create" is the
    rule; this makes it a check rather than a hope.

HOW
    A local clone of HEAD (plus the working tree's tracked changes, so the commit under test is what
    runs) in a temp directory. Each test runs there with its own timeout. After each, `git status
    --porcelain` must be empty. Anything else -- modified, deleted or new untracked files -- is named.
    The real working tree is never touched.

    A TEST THAT RAN AND FAILED FAILS THE SWEEP TOO (lane L-R3F, 2026-10-22). This sweep is the local
    battery's one place that runs every test, and it read only the tree: an exit of 1 printed as
    `exit=1` under a PASS. The Release 3 candidate went red hosted on a stage-register negative
    control that no local gate saw fail. Exit 1 (refused) and a timeout now fail the sweep; exit 2
    stays a report, because 2 is UNKNOWN -- a tool or credential this host lacks -- not a refusal.

    AN EXIT 2 IS NEVER A PASS, AND NEITHER IS AN EXIT NOBODY DEFINED (kit revision 2026-11-25). The sweep
    printed "PASS ... none failed" over tests that exited 2, and read 3, 5 or a signal as passing. Now
    each test that exited 2 is NAMED as UNKNOWN in the summary, whose first word is then not PASS, and
    an exit that is neither 0, 1 nor 2 fails the sweep. Its own exit stays 0 when only UNKNOWNs remain:
    its verdict is the tree's, and each test's own job (under "Self-test required") enforces the test.
    tests/prove_unknown_never_passes.py U4.

    AT A RELEASE, A HOSTED UNKNOWN BLOCKS (KDEC-074 M2, owner-approved 2026-11-30). Reporting an UNKNOWN
    and exiting 0 let "Self-test required" go green over a test nobody ran: the hosted baseline the step
    comment named (three) had silently grown to four (public run 45688674612: prove_kit_harness_pair.py,
    no harness checkout). With KIT_SWEEP_RELEASE=true -- self-test sets it on a push to the default branch
    and on a pull request into it -- a test that exited 2 fails the sweep with exit 2
    (RELEASE_BLOCKED_UNKNOWN, each named), unless UNKNOWN_DECIDED_ELSEWHERE below says where its verdict is
    decided: a job "Self-test required" needs that runs it with its tool, or a person (a test CI never
    runs). The table is closed and held true by tests/prove_unknown_never_passes.py U5. A pull request
    into any other branch (the dev trunk) still reports UNKNOWN without failing.

    ONE DATED, SCOPED, EXPIRING ACCEPTANCE (KDEC-079, owner kit-owner, ruled 2026-12-02). The kit-harness
    pair proof exits 2 in this sweep on every release, because the sweep has no harness checkout and must not
    have one (the App key never sits beside pull-request code). Its hosted verdict waits on the owner's GitHub
    App credential and on the harness pin in .github/harness-pair.json, which is null (KDEC-051 M2). So
    RELEASE_ACCEPTED_UNKNOWN below carries exactly one entry, for exactly that test and exactly that reason,
    accepted through its expiry (2027-01-01, 30 days). It is never a pass: the sweep prints an
    ACCEPTED-UNKNOWN line naming the expiry, the summary still names the test UNKNOWN, and the summary never
    begins with PASS. It blocks again (RELEASE_BLOCKED_UNKNOWN) when ANY of these holds: the date is past
    its expiry; the table names a second test, another test, or a field outside ACCEPTANCE_FIELDS; a field
    is missing or malformed; the window is longer than 30 days; the reason is not the ruled one; the pin is
    no longer null (the reason no longer holds); or the test exited 2 for any cause other than
    HARNESS_LEG_NOT_RUN. Any other UNKNOWN still blocks. "Today" is an input (KIT_TODAY, KDEC-076).
    tests/prove_unknown_never_passes.py U6 holds every one of these.

EXIT  0 every test left the tree as it found it and none failed   1 one or more did not, or one
      failed (exit 1) or timed out   2 could not be checked, or (at a release) a test is UNKNOWN that
      no table entry says is decided elsewhere
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _acceptance import A  # noqa: E402  (scripts/acceptance_scope.py: "today" is an input, KDEC-076)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SELF = os.path.basename(__file__)
# Tools that need arguments or a live target, not self-contained tests.
SKIP = {'verify_expected_signals.py': 'needs --fixture and --sarif-dir (a runtime tool)',
        'make_fixture.py': 'a generator invoked by other tests',
        SELF: 'this file'}
TIMEOUT = 600
RELEASE_ENV = 'KIT_SWEEP_RELEASE'
RELEASE_BLOCKED = 'RELEASE_BLOCKED_UNKNOWN'

# test -> (kind, where its verdict is decided). The ONLY UNKNOWNs a release may carry. Closed: a new entry is
# a reviewed change, held by tests/prove_unknown_never_passes.py U5 (a `job` must be needed by "Self-test
# required" and run the test at the top level; a `person` test must never run in self-test.yml).
UNKNOWN_DECIDED_ELSEWHERE = {
    'check_actionlint.py': ('job', 'actionlint'),
    'check_yamllint.py': ('job', 'yaml-lint'),
    'live_ticketing_run.py': ('person', 'run by a person against a personal tracker, never in CI'),
}

# The ONE release acceptance of an UNKNOWN (KDEC-079, owner ruling 2026-12-02). Dated, scoped, expiring; it
# may name only ACCEPTABLE_TEST, for only ACCEPTABLE_REASON, and is held by prove_unknown_never_passes.py U6.
# Renewal is a person's reviewed change to this table; nothing here moves a date. Delete the entry when the
# kit-harness pair's verdict is decided by its own workflow (diag option 1) or when it expires.
ACCEPTED_UNKNOWN = 'ACCEPTED-UNKNOWN'
ACCEPTABLE_TEST = 'prove_kit_harness_pair.py'
ACCEPTABLE_REASON = 'harness-app-credential-absent-and-pin-null'
ACCEPTABLE_MARKER = 'UNKNOWN: HARNESS_LEG_NOT_RUN'
ACCEPTANCE_FIELDS = ('reason', 'why', 'owner', 'ruled', 'expires', 'decision')
ACCEPTANCE_MAX_DAYS = 30
PAIR_PIN = os.path.join('.github', 'harness-pair.json')
RELEASE_ACCEPTED_UNKNOWN = {
    'prove_kit_harness_pair.py': {
        'reason': 'harness-app-credential-absent-and-pin-null',
        'why': 'the GitHub App credential the kit-harness-pair workflow needs is not yet created, and the '
               'harness pin in .github/harness-pair.json is null (KDEC-051 M2); the sweep runs the proof '
               'with no harness checkout, so it can only report HARNESS_LEG_NOT_RUN',
        'owner': 'kit-owner',
        'ruled': '2026-12-02',
        'expires': '2027-01-01',
        'decision': 'KDEC-079',
    },
}


def _date(v):
    import datetime
    if not isinstance(v, str):
        raise ValueError('not a YYYY-MM-DD string: %r' % (v,))
    return datetime.date.fromisoformat(v)


def acceptance_problems(table, pin_commit):
    """-> [why the acceptance table cannot be applied]. Empty: it is well formed and its reason holds.
    Any problem voids the WHOLE table (fail closed): an acceptance cannot widen by growing."""
    if not isinstance(table, dict):
        return ['the acceptance table is not a mapping']
    probs = []
    for test in sorted(table, key=str):
        if test != ACCEPTABLE_TEST:
            probs.append('it names %r: the acceptance may cover only %s' % (test, ACCEPTABLE_TEST))
    e = table.get(ACCEPTABLE_TEST)
    if e is None:
        return probs
    if not isinstance(e, dict):
        return probs + ['the %s entry is not a mapping' % ACCEPTABLE_TEST]
    missing = [f for f in ACCEPTANCE_FIELDS if f not in e]
    extra = sorted(str(f) for f in e if f not in ACCEPTANCE_FIELDS)
    if missing:
        probs.append('missing field(s): %s' % ', '.join(missing))
    if extra:
        probs.append('field(s) outside the ruled shape: %s' % ', '.join(extra))
    for f in ('why', 'owner', 'decision'):
        if f in e and not (isinstance(e[f], str) and e[f].strip()):
            probs.append('field %s is empty or not text' % f)
    if 'reason' in e and e['reason'] != ACCEPTABLE_REASON:
        probs.append('reason %r is not the ruled one (%s)' % (e['reason'], ACCEPTABLE_REASON))
    try:
        ruled, expires = _date(e.get('ruled')), _date(e.get('expires'))
        days = (expires - ruled).days
        if not 0 < days <= ACCEPTANCE_MAX_DAYS:
            probs.append('the window %s..%s is %d days: it must be 1..%d' % (ruled, expires, days,
                                                                          ACCEPTANCE_MAX_DAYS))
    except (TypeError, ValueError) as ex:
        probs.append('ruled/expires unreadable: %s' % ex)
    if pin_commit is not None:
        probs.append('the harness pin is %r, not null: the ruled reason no longer holds' % (pin_commit,))
    return probs


def read_pin(root):
    """-> the pin's `commit` (None when null). Unreadable -> a non-None marker, so the reason fails closed."""
    import json
    try:
        with open(os.path.join(root, PAIR_PIN), encoding='utf-8') as fh:
            return json.load(fh).get('commit')
    except (OSError, ValueError, AttributeError) as ex:
        return 'unreadable (%s)' % ex


def decide_acceptance(unknown, today, outputs, pin_commit, table=None):
    """-> ({test: the ACCEPTED-UNKNOWN line}, [lines saying why an acceptance did not apply]).
    `today` is a date (an input, never read here); `outputs` maps a test to what it printed. Only a test
    that exited 2 can be accepted, and only ACCEPTABLE_TEST, and only while acceptance_problems() is empty."""
    table = RELEASE_ACCEPTED_UNKNOWN if table is None else table
    accepted, notes = {}, []
    if not table:
        return accepted, notes
    probs = acceptance_problems(table, pin_commit)
    if probs:
        return accepted, ['acceptance VOID (blocks): %s' % '; '.join(probs)]
    if ACCEPTABLE_TEST not in unknown:
        return accepted, notes
    e = table[ACCEPTABLE_TEST]
    expires = _date(e['expires'])
    if today > expires:
        notes.append('%s acceptance EXPIRED %s (blocks): %s, ruled %s, %s; renew by a reviewed change or close it'
                     % (ACCEPTABLE_TEST, expires, e['owner'], e['ruled'], e['decision']))
        return accepted, notes
    if ACCEPTABLE_MARKER not in (outputs or {}).get(ACCEPTABLE_TEST, ''):
        notes.append('%s exited 2 without %r: an UNKNOWN for another cause is not the accepted one (blocks)'
                     % (ACCEPTABLE_TEST, ACCEPTABLE_MARKER))
        return accepted, notes
    accepted[ACCEPTABLE_TEST] = ('%s %s until %s (owner %s, ruled %s, %s; %s) -- NOT a pass; blocks from the day '
                                 'after' % (ACCEPTED_UNKNOWN, ACCEPTABLE_TEST, expires, e['owner'], e['ruled'],
                                            e['decision'], e['reason']))
    return accepted, notes


def verdict_of(rc):
    """-> PASS (0), UNKNOWN (2: a tool or credential this host lacks), FAIL (anything else)."""
    if rc == 0:
        return 'PASS'
    if rc == 2:
        return 'UNKNOWN'
    return 'FAIL'


def summary(dirty, failed, unknown, release=False, accepted=()):
    """-> (the summary line, the sweep's exit). Never PASS-first while a test is UNKNOWN; at a release an
    UNKNOWN the table does not place elsewhere, and decide_acceptance() did not accept, is exit 2. An
    accepted UNKNOWN stays UNKNOWN in the line and is named ACCEPTED-UNKNOWN: never a pass."""
    if dirty or failed:
        return 'FAIL: %d test(s) changed the tree, %d failed or exited outside 0/1/2' % (len(dirty), len(failed)), 1
    accepted = [t for t in unknown if t in (accepted or ())] if release else []
    blocking = [t for t in unknown if t not in UNKNOWN_DECIDED_ELSEWHERE and t not in accepted] if release else []
    if blocking:
        return ('%s: %d test(s) UNKNOWN at a release, and no job or person is recorded as deciding them '
                '(a hosted UNKNOWN never releases): %s' % (RELEASE_BLOCKED, len(blocking), ', '.join(blocking))), 2
    if unknown:
        return ('TREE CLEAN, %d test(s) UNKNOWN (exit 2: a tool or credential this host lacks; not a pass): %s%s'
                % (len(unknown), ', '.join(unknown),
                   ('; %s at this release (a dated owner acceptance, not a pass): %s'
                    % (ACCEPTED_UNKNOWN, ', '.join(accepted))) if accepted else '')), 0
    return ('PASS: every test left the tracked tree exactly as it found it, and none failed '
            '(exit 2 is UNKNOWN on this host and is reported, not failed).'), 0


def git(args, cwd, check=True):
    return subprocess.run(['git'] + args, cwd=cwd, capture_output=True, text=True, encoding='utf-8',
                          errors='replace', check=check)


def sandbox():
    work = tempfile.mkdtemp(prefix='tree-clean-')
    repo = os.path.join(work, 'kit')
    git(['clone', '--quiet', '--no-hardlinks', ROOT, repo], cwd=work)
    # Carry the working tree's TRACKED changes, so the tests that run are the ones on disk now.
    diff = git(['diff', 'HEAD', '--binary'], cwd=ROOT).stdout
    if diff.strip():
        p = subprocess.run(['git', 'apply', '--whitespace=nowarn', '-'], cwd=repo, input=diff,
                           text=True, encoding='utf-8', capture_output=True)
        if p.returncode != 0:
            raise RuntimeError('could not carry working-tree changes: %s' % p.stderr[:300])
        git(['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qam', 'wip'], cwd=repo)
    # Untracked tests on disk are carried too, as committed files, so they run.
    for f in sorted(os.listdir(HERE)):
        if f.endswith('.py') and not os.path.exists(os.path.join(repo, 'tests', f)):
            shutil.copyfile(os.path.join(HERE, f), os.path.join(repo, 'tests', f))
    if git(['status', '--porcelain'], cwd=repo).stdout.strip():
        git(['add', '-A'], cwd=repo)
        git(['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qm', 'untracked'], cwd=repo)
    return work, repo


def main():
    try:
        work, repo = sandbox()
    except Exception as e:  # noqa: BLE001
        print('UNKNOWN: could not build the sandbox clone: %s' % e)
        return 2
    try:
        tests = sorted(f for f in os.listdir(os.path.join(repo, 'tests'))
                       if f.endswith('.py') and not f.startswith('_'))
        dirty, failed, unknown, outputs = [], [], [], {}
        for t in tests:
            if t in SKIP:
                print('  skip  %-40s %s' % (t, SKIP[t]))
                continue
            try:
                p = subprocess.run([sys.executable, os.path.join('tests', t)], cwd=repo,
                                   capture_output=True, text=True, encoding='utf-8',
                                   errors='replace', timeout=TIMEOUT)
                rc = p.returncode
            except subprocess.TimeoutExpired:
                rc = 'timeout'
            status = git(['status', '--porcelain'], cwd=repo).stdout.strip()
            mark = 'DIRTY' if status else 'clean'
            print('  %-5s %-40s exit=%s' % (mark, t, rc))
            v = verdict_of(rc)
            if v == 'FAIL':
                failed.append((t, rc, (p.stdout + p.stderr) if rc != 'timeout' else ''))
            elif v == 'UNKNOWN':
                unknown.append(t)
                outputs[t] = p.stdout + p.stderr
            if status:
                dirty.append((t, status.splitlines()))
                git(['checkout', '--', '.'], cwd=repo, check=False)
                git(['clean', '-fdq'], cwd=repo, check=False)
        if dirty or failed:
            print('')
            for t, lines in dirty:
                print('FAIL: %s changed the tree:' % t)
                for line in lines[:12]:
                    print('        %s' % line)
            for t, rc, out in failed:
                print('FAIL: %s %s:' % (t, 'timed out' if rc == 'timeout' else
                                        'exited 1 (refused)' if rc == 1 else
                                        'exited %s (neither a verdict nor UNKNOWN)' % rc))
                for line in out.strip().splitlines()[-12:]:
                    print('        %s' % line)
        release = os.environ.get(RELEASE_ENV, '').strip().lower() == 'true'
        try:
            accepted, notes = decide_acceptance(unknown, A.today(), outputs, read_pin(repo))
        except ValueError as ex:  # an unreadable KIT_TODAY: no acceptance applies (fail closed)
            accepted, notes = {}, ['acceptance VOID (blocks): today is unreadable: %s' % ex]
        for t in unknown:
            kind, where = UNKNOWN_DECIDED_ELSEWHERE.get(t, (None, None))
            print('  UNKNOWN %-40s %s' % (t, ('decided in job %s' % where) if kind == 'job' else
                                         ('decided by a person: %s' % where) if kind == 'person' else
                                         ('accepted, see the %s line' % ACCEPTED_UNKNOWN) if t in accepted else
                                         'decided NOWHERE else%s' % (' -- blocks this release' if release else '')))
        for t in sorted(accepted):
            print('  ' + accepted[t])
            if os.environ.get('GITHUB_ACTIONS') == 'true':
                print('::warning title=%s::%s' % (ACCEPTED_UNKNOWN, accepted[t]))
        for n in notes:
            print('  ' + n)
        line, code = summary(dirty, failed, unknown, release, accepted)
        print(line)
        step_summary = os.environ.get('GITHUB_STEP_SUMMARY')
        if step_summary and accepted:
            try:
                with open(step_summary, 'a', encoding='utf-8') as fh:
                    fh.write(''.join('- **%s**\n' % accepted[t] for t in sorted(accepted)))
            except OSError:
                pass
        return code
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
