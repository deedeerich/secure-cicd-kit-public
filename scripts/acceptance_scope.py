#!/usr/bin/env python3
"""An expired acceptance blocks only the changes it applies to, and every release.

WHY THIS EXISTS (owner ruling 2026-12-01)

    The kit holds dated acceptances: a gap that is NOT proven, owned, and accepted until a date
    (validate-scanners.yml ACCEPTED_UNPROVEN, tests/reconcile_validation.py DEFERRALS). Until
    2026-12-01 an expired acceptance failed EVERY run that read it, whatever the run changed: the
    depcheck acceptance expired on 2026-11-30 and a pull request that touched nothing Dependency-
    Check reads went red. The owner: "If the exception doesn't affect this branch, why is it
    blocking? It should only block on branches the exception actually impacts."

    So an expired acceptance is decided per run:

      ACCEPTED        not expired: reported as accepted, not a pass, not a failure
      EXPIRED_BLOCK   expired, and EITHER this run is a release (a push to the default branch, a
                      pull request into it, a scheduled run, a dispatch on the default branch),
                      where everything in scope applies, OR the change touches the acceptance's
                      scope (the scanner, its configuration, the paths and ecosystems it covers)
      EXPIRED_WARN    expired, and the change touches none of its scope: a visible warning that
                      names the acceptance, never a failure

    FAIL CLOSED: an acceptance that declares no scope applies everywhere; a change whose file list
    could not be read touches everything; a run whose kind cannot be told is a release. Renewal is
    NEVER automatic: nothing here moves a date. A warning is not a renewal either -- the acceptance
    still blocks the first in-scope change and every release until a person renews it or the gap
    is closed.

    TODAY IS AN INPUT. Every caller takes "today" from its caller (an argument, or the env var
    named by TODAY_ENV) and reads the wall clock only when none is given, so a proof decides the
    same way on every day it runs (owner ruling 2026-12-01: tests must not read the real clock for
    expiry).

USAGE
    python scripts/acceptance_scope.py --self-test
    python scripts/acceptance_scope.py --mode --event E --ref R --base-ref B --default-branch D
        prints `release` or `change`
    import acceptance_scope as A; A.verdict(expires, today, mode, scope, changed)

EXIT  0 decided / self-test passed   1 self-test failed   2 could not decide (bad arguments)
"""
import argparse
import datetime
import os
import re
import sys

RELEASE, CHANGE = 'release', 'change'
ACCEPTED, EXPIRED_WARN, EXPIRED_BLOCK = 'ACCEPTED', 'EXPIRED_WARN', 'EXPIRED_BLOCK'
TODAY_ENV = 'KIT_TODAY'


def today(value=None):
    """-> date: `value` (YYYY-MM-DD), else $KIT_TODAY, else the UTC date. Unreadable -> ValueError."""
    v = (value or os.environ.get(TODAY_ENV) or '').strip()
    if v:
        return datetime.date.fromisoformat(v)
    return datetime.datetime.now(datetime.timezone.utc).date()


def run_mode(event, ref='', base_ref='', default_branch=''):
    """-> RELEASE or CHANGE. A release: a push or scheduled run on the default branch, a pull request
    into it, a dispatch on it. Anything not provably a change is a release (fail closed)."""
    event = (event or '').strip()
    default_branch = (default_branch or '').strip()
    if not default_branch:
        return RELEASE
    on_default = (ref or '').strip() in ('refs/heads/' + default_branch, default_branch)
    if event in ('pull_request', 'pull_request_target'):
        return RELEASE if (base_ref or '').strip() == default_branch else CHANGE
    if event in ('push', 'schedule', 'workflow_dispatch', 'merge_group'):
        return RELEASE if on_default else CHANGE
    return RELEASE


def _glob_re(pattern):
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if pattern.startswith('**/', i):
            out.append('(?:.*/)?')
            i += 3
            continue
        if pattern.startswith('**', i):
            out.append('.*')
            i += 2
            continue
        out.append('[^/]*' if c == '*' else '[^/]' if c == '?' else re.escape(c))
        i += 1
    return re.compile('^' + ''.join(out) + '$')


def touches(scope, changed):
    """-> the changed paths inside `scope` (a list of globs). No scope declared, or a change list that
    could not be read (None): everything is in scope -- returned as ['*'] so a caller can name why."""
    if not scope or changed is None:
        return ['*']
    pats = [_glob_re(p.strip().lstrip('./')) for p in scope if p and p.strip()]
    hit = []
    for path in changed:
        p = path.strip().replace('\\', '/').lstrip('./')
        if p and any(r.match(p) for r in pats):
            hit.append(p)
    return hit


def verdict(expires, today_, mode, scope, changed):
    """-> (ACCEPTED | EXPIRED_WARN | EXPIRED_BLOCK, why). `expires` is YYYY-MM-DD or a date; an
    unreadable date is expired (a gap with no readable end is not accepted)."""
    try:
        end = expires if isinstance(expires, datetime.date) else datetime.date.fromisoformat(str(expires))
    except ValueError:
        return EXPIRED_BLOCK, 'the expiry %r cannot be read' % (expires,)
    if end >= today_:
        return ACCEPTED, 'accepted until %s' % end
    if mode != CHANGE:
        return EXPIRED_BLOCK, 'expired %s; a release applies everything in scope' % end
    hit = touches(scope, changed)
    if hit:
        why = ('no scope declared, so it applies everywhere' if not scope else
               'the changed files could not be read, so the change is taken to touch its scope'
               if changed is None else 'this change touches its scope: %s' % ', '.join(hit[:5]))
        return EXPIRED_BLOCK, 'expired %s; %s' % (end, why)
    return EXPIRED_WARN, ('expired %s; this change touches none of its scope, so it is a warning here. '
                          'It still blocks an in-scope change and every release until renewed or closed'
                          % end)


def _git(args):
    import subprocess
    p = subprocess.run(['git'] + args, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout


def _changed_since(base):
    """-> the paths HEAD changes against `base` (fetched, shallow, when the checkout lacks it), or None."""
    if not base or set(base) == {'0'}:
        return None
    rc, out = _git(['diff', '--name-only', base, 'HEAD'])
    if rc != 0:
        _git(['fetch', '--no-tags', '--depth=1', 'origin', base])
        rc, out = _git(['diff', '--name-only', base, 'HEAD'])
    return [ln.strip() for ln in out.splitlines() if ln.strip()] if rc == 0 else None


def run_context(env=None):
    """-> (mode, changed) for the run this process is part of, so a gate that reads a dated register
    decides an expired entry per change (KDEC-076 M2):
      1. ACCEPTANCE_MODE (and ACCEPTANCE_CHANGED, a file listing the change's paths) when set;
      2. else, inside GitHub Actions, the event: the run's kind from run_mode(), and for a pull request
         the files its merge commit changes against the base commit (fetched when absent);
      3. else (a laptop, a proof): a RELEASE -- the strict answer, so nothing local is ever excused.
    A list that cannot be read is None, which touches every scope (fail closed)."""
    env = os.environ if env is None else env
    if (env.get('ACCEPTANCE_MODE') or '').strip():
        return env['ACCEPTANCE_MODE'].strip(), read_changed(env.get('ACCEPTANCE_CHANGED'))
    if (env.get('GITHUB_ACTIONS') or '').lower() != 'true':
        return RELEASE, None
    event = {}
    try:
        import json
        with open(env.get('GITHUB_EVENT_PATH') or '', encoding='utf-8') as fh:
            event = json.load(fh)
    except (OSError, ValueError):
        return RELEASE, None
    default = ((event.get('repository') or {}).get('default_branch') or '')
    mode = run_mode(env.get('GITHUB_EVENT_NAME', ''), env.get('GITHUB_REF', ''), env.get('GITHUB_BASE_REF', ''),
                     default)
    if mode != CHANGE:
        return mode, None
    base = ((event.get('pull_request') or {}).get('base') or {}).get('sha') or event.get('before')
    return mode, _changed_since(base)


def decide(expires, today_, scope, ctx=None):
    """verdict() for this run: `ctx` is (mode, changed), run_context() when None."""
    mode, changed = ctx if ctx is not None else run_context()
    return verdict(expires, today_, mode, scope, changed)


def read_changed(path):
    """-> the changed paths listed one per line in `path`, or None when there is no readable list."""
    if not path:
        return None
    try:
        with open(path, encoding='utf-8') as fh:
            return [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return None


def self_test():
    bad = []
    d = datetime.date(2026, 12, 1)
    scope = ['.github/workflows/validate-scanners.yml', '**/pom.xml', 'fixture/java/**']
    cases = [
        ('unexpired', ('2026-12-01', d, CHANGE, scope, ['README.md']), ACCEPTED),
        ('expired, unrelated change', ('2026-11-30', d, CHANGE, scope, ['README.md']), EXPIRED_WARN),
        ('expired, in-scope change', ('2026-11-30', d, CHANGE, scope, ['app/pom.xml']), EXPIRED_BLOCK),
        ('expired, nested in-scope', ('2026-11-30', d, CHANGE, scope, ['fixture/java/a/B.java']), EXPIRED_BLOCK),
        ('expired, root pom', ('2026-11-30', d, CHANGE, scope, ['pom.xml']), EXPIRED_BLOCK),
        ('expired, release', ('2026-11-30', d, RELEASE, scope, ['README.md']), EXPIRED_BLOCK),
        ('expired, unknown change list', ('2026-11-30', d, CHANGE, scope, None), EXPIRED_BLOCK),
        ('expired, no scope declared', ('2026-11-30', d, CHANGE, [], ['README.md']), EXPIRED_BLOCK),
        ('unreadable expiry', ('soon', d, CHANGE, scope, ['README.md']), EXPIRED_BLOCK),
        ('star stays in one directory', ('2026-11-30', d, CHANGE, ['fixture/*.xml'], ['fixture/a/b.xml']),
         EXPIRED_WARN),
    ]
    for label, args, want in cases:
        got = verdict(*args)[0]
        if got != want:
            bad.append('%s: %s (want %s)' % (label, got, want))
    modes = [
        (('pull_request', 'refs/pull/1/merge', 'main', 'main'), RELEASE),
        (('pull_request', 'refs/pull/1/merge', 'integ/r5', 'main'), CHANGE),
        (('push', 'refs/heads/main', '', 'main'), RELEASE),
        (('push', 'refs/heads/lane', '', 'main'), CHANGE),
        (('schedule', 'refs/heads/main', '', 'main'), RELEASE),
        (('workflow_dispatch', 'refs/heads/lane', '', 'main'), CHANGE),
        (('workflow_dispatch', 'refs/heads/main', '', 'main'), RELEASE),
        (('', '', '', 'main'), RELEASE),
        (('pull_request', 'x', 'main', ''), RELEASE),
    ]
    for args, want in modes:
        if run_mode(*args) != want:
            bad.append('run_mode%r: %s (want %s)' % (args, run_mode(*args), want))
    if run_context({}) != (RELEASE, None):
        bad.append('run_context outside GitHub Actions is not a release: %r' % (run_context({}),))
    if run_context({'ACCEPTANCE_MODE': 'change'})[0] != CHANGE:
        bad.append('run_context ignores ACCEPTANCE_MODE')
    if run_context({'GITHUB_ACTIONS': 'true', 'GITHUB_EVENT_PATH': '/nonexistent/event.json'}) != (RELEASE, None):
        bad.append('run_context with an unreadable event is not a release')
    if today('2027-01-02') != datetime.date(2027, 1, 2):
        bad.append('today() ignores the value it is given')
    for b in bad:
        print('FAIL ' + b)
    if bad:
        return 1
    print('PASS: an expired acceptance warns on an unrelated change and blocks an in-scope change, an unknown '
          'change list, an undeclared scope and every release; today is an input.')
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--mode', action='store_true', help='print release or change for these event facts')
    ap.add_argument('--event', default='')
    ap.add_argument('--ref', default='')
    ap.add_argument('--base-ref', default='')
    ap.add_argument('--default-branch', default='')
    a = ap.parse_args(argv)
    if a.self_test:
        return self_test()
    if a.mode:
        print(run_mode(a.event, a.ref, a.base_ref, a.default_branch))
        return 0
    ap.print_usage()
    return 2


if __name__ == '__main__':
    sys.exit(main())
