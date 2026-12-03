#!/usr/bin/env python3
"""Every rule of the workflow policy gate refuses a seeded violation (completion ledger L83).

WHY THIS EXISTS

    workflow-policy-check.yml is the gate a consumer runs over its own workflows (POLICY R1-R9). Its
    only proof was the kit's dogfood run -- one tree, soft-failed -- so no rule had a fixture that
    showed it can say no. Reading it found four holes:

      job uses   a JOB-level `uses:` (a reusable-workflow call, with the caller's secrets) was never
                 checked for pinning; only steps were
      images     `container:` and `services:` images, and `docker://` steps, were never checked
      R9         `inputs.*` was not an injectable context, though a dispatch input is typed text
      zero       a `workflows_path` that matched nothing exited 0: a green gate over zero files

WHAT IT PROVES
    The policy script is extracted from the shipped step and run against one constructed workflow
    per rule (the real tree is never read):
      R1 no ref; R1 moving branch; R2 untrusted tag; R3 no permissions; R4 pull_request_target head
      checkout; R5 azure/login creds; R6 deploy on push ungated; R7 deploy by tag; R8 secrets inherit
      (a WARN); R9 issue title in run; and the new rules -- a reusable-workflow call by tag, an
      unpinned container image, a tag-pinned service image, a `docker://` step on `latest`, and
      `inputs.*` in run -- each named in the output with the expected severity.
    ZERO   no workflow files: the script exits non-zero and records files_scanned=0, and the posture
           step, run as shipped, routes that EVIDENCE_UNTRUSTED (unavailable, not clean)
    CONTROL a clean workflow passes (rc 0, no ERROR)
    TRUSTED (consumer defect D-B, workbench run 47006682164 on kit c7547ed) `trusted_orgs` is the list of
           owners EXEMPT from SHA pinning, so fewer owners is STRICTER. The posture step, run as shipped:
           empty (trust no owner, what docs/assurance/PINNING.md tells a regulated consumer to set), a
           subset, a subset with other case and spacing, and the baseline reordered are each AT BASELINE
           and route PROCEED; a list naming an owner the baseline does not is a weakening -- unattributed
           it routes DECISION_REQUIRED, attributed (reason + authority) PROCEED_WITH_ADVISORY. c7547ed
           compared the list as a literal and routed the empty list DECISION_REQUIRED.
    MUTANT  the posture step with trusted_orgs compared as a literal again must fail the empty case

    PINNING SWEEP (ledger L82, O-23 -- added with the sweep, so it reads the REAL tree as well)
    R2C    a composite action's step by tag is an ERROR, as a workflow step is
    NOTE   an untrusted SHA with no `# vX.Y.Z` comment is named (the gate's own advisory)
    TREE   the shipped script, run over this repository's own workflows and composites with
           `trusted_orgs` EMPTY (so no owner is exempt), finds ZERO references that are not
           SHA-pinned. On 2cd078e it found 161. The stricter rules the gate does not hold --
           templates/, the version comment matching the SHA -- are tests/check_action_pins.py.
    OWN    (workbench adoption K11, 2026-12-02) the gate's own job: every actions/checkout step sets
           `persist-credentials: false` (the gate reads files; a token left in .git/config is a token
           any later step, or any tool it runs, can use), and every `pip install` names an exact version
           (PyYAML was unpinned while the Dependabot reusable pinned pyyaml==6.0.3)
    DOGFOOD self-test's `dogfood-policy` job calls the gate with `require_sha_pinning: true` and
           `soft_fail: false` (or the defaults), and carries no weakening record: the dated
           exception was removed by the sweep, not re-dated

EXIT  0 all hold   1 any does not   2 could not be checked
"""
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
WF = '.github/workflows/workflow-policy-check.yml'
SHA = 'a' * 40

HEAD = 'name: t\non:\n  push:\npermissions:\n  contents: read\njobs:\n'
CASES = [
    # (label, workflow text, want severity, substring of the finding)
    ('R1 step with no ref', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: someone/tool\n', 'ERROR', 'has no ref'),
    ('R1 moving branch', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: someone/tool@main\n', 'ERROR', 'moving branch'),
    ('R2 untrusted tag', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: someone/tool@v2\n', 'ERROR', 'not SHA-pinned'),
    ('R3 no permissions', 'name: t\non:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-latest\n'
     '    steps:\n      - run: echo hi\n', 'ERROR', 'no `permissions:`'),
    ('R4 pull_request_target head', 'name: t\non:\n  pull_request_target:\npermissions:\n'
     '  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: actions/checkout@v4\n        with:\n'
     '          ref: ${{ github.event.pull_request.head.sha }}\n', 'ERROR', 'fork code'),
    ('R5 azure/login creds', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: azure/login@v2\n        with:\n          creds: ${{ secrets.X }}\n',
     'ERROR', 'long-lived'),
    ('R6 deploy on push ungated', HEAD + '  deploy:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - run: echo deploying\n', 'ERROR', 'deploy-shaped job reachable from `push`'),
    ('R7 deploy by tag', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - run: az containerapp update --name x --image myreg.io/app:1.2\n',
     'ERROR', 'without an `@sha256:` digest'),
    ('R8 secrets inherit', HEAD + '  a:\n    uses: actions/reusable/.github/workflows/x.yml@v1\n'
     '    secrets: inherit\n', 'WARN', 'secrets: inherit'),
    ('R9 issue title in run', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - run: echo "${{ github.event.issue.title }}"\n', 'ERROR', 'attacker-controlled'),
    ('L83 reusable workflow by tag', HEAD + '  a:\n'
     '    uses: someone/kit/.github/workflows/x.yml@v1\n', 'ERROR', 'not SHA-pinned'),
    ('L83 reusable workflow on a branch', HEAD + '  a:\n'
     '    uses: someone/kit/.github/workflows/x.yml@main\n', 'ERROR', 'moving branch'),
    ('L83 container unpinned', HEAD + '  a:\n    runs-on: ubuntu-latest\n    container: node\n'
     '    steps:\n      - run: echo hi\n', 'ERROR', 'image `node` is unpinned'),
    ('L83 service image by tag', HEAD + '  a:\n    runs-on: ubuntu-latest\n    services:\n'
     '      db:\n        image: postgres:16\n    steps:\n      - run: echo hi\n',
     'ERROR', 'mutable tag'),
    ('L83 docker step on latest', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: docker://alpine:latest\n', 'ERROR', 'image `alpine:latest` is unpinned'),
    ('L83 inputs in run', 'name: t\non:\n  workflow_dispatch:\n    inputs:\n      who:\n'
     '        type: string\npermissions:\n  contents: read\njobs:\n  a:\n'
     '    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ inputs.who }}"\n',
     'ERROR', 'attacker-controlled'),
]
# Cases that need a composite action beside the workflow: (label, composite text, sev, substring).
CLEAN_WF = HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n'
COMPOSITE_CASES = [
    ('R2C composite step by tag', 'name: c\ndescription: d\nruns:\n  using: composite\n  steps:\n'
     '    - uses: someone/tool@v2\n', 'ERROR', 'not SHA-pinned'),
]
NOTE_CASES = [
    ('NOTE SHA with no version comment', HEAD + '  a:\n    runs-on: ubuntu-latest\n    steps:\n'
     '      - uses: someone/tool@' + SHA + '\n', 'NOTE', 'add a trailing `# vX.Y.Z` comment'),
]
SELF_TEST = '.github/workflows/self-test.yml'
CLEAN = (HEAD + '  a:\n    runs-on: ubuntu-latest\n'
         '    container: node@sha256:' + 'b' * 64 + '\n    steps:\n'
         '      - uses: actions/checkout@v4\n'
         '      - uses: someone/tool@' + SHA + '  # v1.2.3\n'
         '      - env:\n          WHO: ${{ inputs.who }}\n        run: echo "$WHO"\n')


INPUTS = {'inputs.trusted_orgs': 'actions,github,azure,docker,hashicorp',
          'inputs.require_sha_pinning': 'true', 'inputs.allow_deploy_on_push': 'false'}


def policy_step():
    import _step_harness as H
    return H.step(WF, 'policy-check', 'policy')


def policy_script(step):
    m = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF", step.get('run') or '', re.S)
    return m.group(1) if m else None


def run_policy(step, script, wf_dir, work, overrides=None):
    import _step_harness as H
    # ONE RELOCATION, declared: the script records its file count in /tmp for the shell to emit;
    # a probe must not write outside its own temp directory.
    script = script.replace('/tmp/policy_files_scanned', os.path.join(work, 'count').replace('\\', '/'))
    # The step's OWN env block, substituted as the runner does: the variable names are the shipped
    # ones, never retyped here.
    ctx = dict(INPUTS, **{'inputs.workflows_path': wf_dir})
    ctx.update(overrides or {})
    env = dict(os.environ, PYTHONUTF8='1')
    for k, v in (step.get('env') or {}).items():
        env[str(k)] = H.substitute(v, ctx)[0]
    env.pop('GITHUB_STEP_SUMMARY', None)
    env.pop('GITHUB_OUTPUT', None)
    p = subprocess.run([sys.executable, '-c', script], cwd=work, env=env, capture_output=True,
                       text=True, encoding='utf-8', errors='replace')
    return p.returncode, p.stdout + p.stderr


def finding(out, sev, text):
    return any(sev in ln and text in ln for ln in out.splitlines())


def main():
    try:
        import yaml  # noqa: F401
    except ImportError:
        print('UNKNOWN: PyYAML unavailable.')
        return 2
    pstep = policy_step()
    script = policy_script(pstep) if pstep else None
    if not script:
        print('UNKNOWN: no policy heredoc in %s' % WF)
        return 2
    bad = []
    work = tempfile.mkdtemp(prefix='policy-rules-')
    try:
        for i, (label, text, sev, sub) in enumerate(CASES):
            d = os.path.join(work, 'c%d' % i, '.github', 'workflows')
            os.makedirs(d)
            io.open(os.path.join(d, 'w.yml'), 'w', encoding='utf-8').write(text)
            rc, out = run_policy(pstep, script, d, os.path.join(work, 'c%d' % i))
            ok = finding(out, sev, sub) and (rc != 0 if sev == 'ERROR' else True)
            print('  %-36s rc=%s %s' % (label, rc, 'ok' if ok else 'WRONG'))
            if not ok:
                bad.append('%s: no %s naming %r (rc=%s)' % (label, sev, sub, rc))
        for i, (label, comp, sev, sub) in enumerate(COMPOSITE_CASES):
            base = os.path.join(work, 'k%d' % i)
            d = os.path.join(base, '.github', 'workflows')
            os.makedirs(d)
            os.makedirs(os.path.join(base, '.github', 'actions', 'c'))
            io.open(os.path.join(d, 'w.yml'), 'w', encoding='utf-8').write(CLEAN_WF)
            io.open(os.path.join(base, '.github', 'actions', 'c', 'action.yml'), 'w',
                    encoding='utf-8').write(comp)
            rc, out = run_policy(pstep, script, d, base)
            ok = finding(out, sev, sub) and rc != 0
            print('  %-36s rc=%s %s' % (label, rc, 'ok' if ok else 'WRONG'))
            if not ok:
                bad.append('%s: no %s naming %r (rc=%s)' % (label, sev, sub, rc))
        for i, (label, text, sev, sub) in enumerate(NOTE_CASES):
            d = os.path.join(work, 'n%d' % i, '.github', 'workflows')
            os.makedirs(d)
            io.open(os.path.join(d, 'w.yml'), 'w', encoding='utf-8').write(text)
            rc, out = run_policy(pstep, script, d, os.path.join(work, 'n%d' % i))
            ok = finding(out, sev, sub) and rc == 0
            print('  %-36s rc=%s %s' % (label, rc, 'ok' if ok else 'WRONG'))
            if not ok:
                bad.append('%s: no %s naming %r, or it blocked (rc=%s)' % (label, sev, sub, rc))

        # TREE: this repository's own workflows and composites, no owner exempt.
        tw = os.path.join(work, 'tree')
        os.makedirs(tw)
        rc, out = run_policy(pstep, script, os.path.join(ROOT, '.github', 'workflows'), tw,
                             {'inputs.trusted_orgs': ''})
        unpinned = [ln for ln in out.splitlines() if 'ERROR' in ln and 'not SHA-pinned' in ln]
        print('  %-36s rc=%s unpinned=%d' % ('TREE every owner, real workflows', rc, len(unpinned)))
        if unpinned:
            bad.append('TREE %d remote `uses:` reference(s) in this repository are not SHA-pinned '
                       '(trusted_orgs empty); first: %s' % (len(unpinned), unpinned[0][:200]))
        elif rc != 0:
            bad.append('TREE the gate refused this repository for another reason (rc=%s): %s'
                       % (rc, out[-600:]))

        # OWN: the gate's own job holds what it would ask of a consumer (K11).
        import yaml
        wdoc = yaml.safe_load(io.open(os.path.join(ROOT, WF), encoding='utf-8')) or {}
        own = []
        for jname, job in sorted((wdoc.get('jobs') or {}).items()):
            for st in job.get('steps') or []:
                if str(st.get('uses', '')).startswith('actions/checkout@') and                         (st.get('with') or {}).get('persist-credentials') is not False:
                    own.append('%s: a checkout without persist-credentials: false' % jname)
                for m in re.finditer(r'pip install(?:\s+-{1,2}[\w-]+)*((?:\s+[^\s-][^\s]*)+)', str(st.get('run') or '')):
                    for pkg in m.group(1).split():
                        if not re.match(r'^[A-Za-z0-9_.\[\]-]+==\d', pkg):
                            own.append('%s: pip installs %r without an exact version' % (jname, pkg))
        print('  %-36s %s' % ('OWN checkout and pip pins', 'ok' if not own else 'WRONG'))
        bad += ['OWN ' + x for x in own]

        # DOGFOOD: the self-test calls the gate at baseline, with no dated exception left.
        sdoc = yaml.safe_load(io.open(os.path.join(ROOT, SELF_TEST), encoding='utf-8')) or {}
        dog = ((sdoc.get('jobs') or {}).get('dogfood-policy') or {})
        w = dog.get('with') or {}
        dog_bad = []
        if dog.get('uses') != './.github/workflows/workflow-policy-check.yml':
            dog_bad.append('dogfood-policy does not call the shipped gate (%r)' % dog.get('uses'))
        if w.get('require_sha_pinning', True) is not True:
            dog_bad.append('require_sha_pinning is %r, not true' % w.get('require_sha_pinning'))
        if w.get('soft_fail', False) is not False:
            dog_bad.append('soft_fail is %r, not false' % w.get('soft_fail'))
        left = sorted(k for k in w if str(k).startswith('weakening_'))
        if left:
            dog_bad.append('a weakening record is still carried: %s' % ', '.join(left))
        print('  %-36s %s' % ('DOGFOOD self-test at baseline', 'ok' if not dog_bad else 'WRONG'))
        bad += ['DOGFOOD ' + x for x in dog_bad]

        d = os.path.join(work, 'clean', '.github', 'workflows')
        os.makedirs(d)
        io.open(os.path.join(d, 'w.yml'), 'w', encoding='utf-8').write(CLEAN)
        rc, out = run_policy(pstep, script, d, os.path.join(work, 'clean'))
        print('  %-36s rc=%s' % ('CONTROL clean workflow', rc))
        if rc != 0 or 'ERROR' in ''.join(ln for ln in out.splitlines() if ln.startswith('|')):
            bad.append('CONTROL a clean workflow was refused (rc=%s): %s' % (rc, out[-500:]))

        # ZERO: the whole shipped step, under bash, against a path that matches nothing.
        import _step_harness as H
        bash, why = H.usable_bash()
        if not bash:
            print('UNKNOWN: no usable bash for the shipped steps (%s)' % why)
            return 2
        ctx = {'inputs.workflows_path': '.github/workflows',
               'inputs.trusted_orgs': 'actions,github,azure,docker,hashicorp',
               'inputs.require_sha_pinning': 'true', 'inputs.allow_deploy_on_push': 'false',
               'inputs.soft_fail': 'false', 'inputs.weakening_reason': '',
               'inputs.weakening_authority': '', 'inputs.weakening_exception_ref': '',
               'inputs.weakening_expires': ''}
        zws = os.path.join(work, 'zero')
        os.makedirs(os.path.join(zws, '.github', 'workflows'))
        step = dict(H.step(WF, 'policy-check', 'policy'))
        # ONE RELOCATION, declared: /tmp -> this probe's workspace.
        step['run'] = step['run'].replace('/tmp/', zws.replace('\\', '/') + '/')
        r = H.run(bash, step, ctx, zws, extra_env={'PYTHON': sys.executable})
        files_scanned = r['outputs'].get('files_scanned')
        print('  %-36s rc=%s files_scanned=%r' % ('ZERO no workflow files (step)', r['rc'], files_scanned))
        if r['rc'] == 0:
            bad.append('ZERO a workflows_path matching no file exited 0: a green gate over nothing')
        if files_scanned != '0':
            bad.append('ZERO files_scanned=0 was not emitted for the posture step (%r)' % files_scanned)
        post = H.step(WF, 'policy-check', 'posture')
        for label, outcome, count, want in (('ZERO posture', 'failure', '0', 'EVIDENCE_UNTRUSTED'),
                                            ('count absent', 'success', '', 'EVIDENCE_UNTRUSTED'),
                                            ('CONTROL 3 files, clean', 'success', '3', 'PROCEED')):
            ws = os.path.join(work, 'posture-' + label.split()[0])
            os.makedirs(ws, exist_ok=True)
            pc = dict(ctx, **{'steps.policy.outcome': outcome,
                              'steps.policy.outputs.files_scanned': count})
            route = H.run(bash, post, pc, ws)['outputs'].get('routing_result')
            print('  %-36s routing=%s' % (label, route))
            if route != want:
                bad.append('%s: the posture step routed %r, want %s' % (label, route, want))
        bad += check_trusted_orgs(bash, post, ctx, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for b in bad:
        print(('FAIL ' + b).encode('ascii', 'replace').decode('ascii'))
    if bad:
        return 1
    print('PASS: every policy rule refuses its seeded violation, including a reusable-workflow call,')
    print('      container, service and docker:// images, and inputs.* in run; zero files is not green.')
    return 0


BASE_ORGS = 'actions,github,azure,docker,hashicorp'
TRUSTED_CASES = [
    # label, trusted_orgs, weakening_reason, weakening_authority, expected route, expected record state
    ('TRUSTED baseline', BASE_ORGS, '', '', 'PROCEED', 'WEAKENING_AT_BASELINE'),
    ('TRUSTED empty', '', '', '', 'PROCEED', 'WEAKENING_AT_BASELINE'),
    ('TRUSTED narrower', 'actions,github', '', '', 'PROCEED', 'WEAKENING_AT_BASELINE'),
    ('TRUSTED narrower case/space', ' Actions , GITHUB ,', '', '', 'PROCEED', 'WEAKENING_AT_BASELINE'),
    ('TRUSTED reordered', 'hashicorp,docker,azure,github,actions', '', '', 'PROCEED', 'WEAKENING_AT_BASELINE'),
    ('TRUSTED broader', BASE_ORGS + ',someone', '', '', 'DECISION_REQUIRED', 'CONTROL_RECONFIGURED'),
    ('TRUSTED other owner only', 'someone', '', '', 'DECISION_REQUIRED', 'CONTROL_RECONFIGURED'),
    ('TRUSTED wildcard', '*', '', '', 'DECISION_REQUIRED', 'CONTROL_RECONFIGURED'),
    ('TRUSTED broader attributed', BASE_ORGS + ',someone', 'vendor X tags only', 'Dana Example',
     'PROCEED_WITH_ADVISORY', 'CONTROL_RECONFIGURED'),
]
# The c7547ed shape: the list compared as a literal string.
TRUSTED_MUTANT_OLD = 'posture trusted_orgs            SCOPE_NARROWED   "subset:'
TRUSTED_MUTANT_NEW = 'posture trusted_orgs            SCOPE_NARROWED   "'


def trusted_route(bash, post, ctx, work, label, orgs, reason, authority):
    import _step_harness as H
    import json
    ws = os.path.join(work, 'trusted-%d' % abs(hash((label, orgs, post.get('run')))))
    os.makedirs(ws, exist_ok=True)
    pc = dict(ctx, **{'steps.policy.outcome': 'success', 'steps.policy.outputs.files_scanned': '3',
                      'inputs.trusted_orgs': orgs, 'inputs.weakening_reason': reason,
                      'inputs.weakening_authority': authority})
    out = H.run(bash, post, pc, ws)['outputs']
    state = None
    try:
        for w in json.loads(out.get('weakenings') or '[]'):
            if w.get('input') == 'trusted_orgs':
                state = w.get('state')
    except ValueError:
        state = 'UNREADABLE'
    return out.get('routing_result'), state


def check_trusted_orgs(bash, post, ctx, work):
    """D-B: fewer trusted owners is stricter, never a weakening; an owner beyond the baseline is one."""
    bad = []
    for label, orgs, reason, authority, want, want_state in TRUSTED_CASES:
        route, state = trusted_route(bash, post, ctx, work, label, orgs, reason, authority)
        print('  %-36s routing=%s trusted_orgs=%s' % (label, route, state))
        if route != want:
            bad.append('%s: trusted_orgs=%r routed %r, want %s' % (label, orgs, route, want))
        if state != want_state:
            bad.append('%s: trusted_orgs=%r recorded %r, want %s' % (label, orgs, state, want_state))
    run = post.get('run') or ''
    if run.count(TRUSTED_MUTANT_OLD) != 1:
        bad.append('MUTANT: the posture step does not compare trusted_orgs as a subset (%r)' % TRUSTED_MUTANT_OLD)
        return bad
    mutant = dict(post, run=run.replace(TRUSTED_MUTANT_OLD, TRUSTED_MUTANT_NEW))
    route, _state = trusted_route(bash, mutant, ctx, work, 'MUTANT', '', '', '')
    print('  %-36s routing=%s -> %s' % ('MUTANT literal compare, empty', route,
                                        'caught' if route != 'PROCEED' else 'SURVIVED'))
    if route == 'PROCEED':
        bad.append('MUTANT: trusted_orgs compared as a literal survived the empty case')
    return bad


if __name__ == '__main__':
    sys.exit(main())
