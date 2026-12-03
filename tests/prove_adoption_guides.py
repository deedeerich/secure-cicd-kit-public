#!/usr/bin/env python3
"""The auto-merge and branch-protection guides say what the owner asked, and their rulesets would work.

WHY THIS EXISTS (owner, 2026-11-06): "which repos should automerge be turned on for? ... what are the risks?"
and "What branch protections am I turning on?" A guide whose ruleset requires a check nothing emits blocks
every pull request forever, and a risk without a mitigation is a worry, not a plan.

  POSITIVE
    A1  AUTOMERGE_RISKS_AND_ROLLOUT.md names all eleven risks, each followed by PROPOSED suggested
        mitigations; it says auto-merge is opt-in per repository; the rollout never includes a repository
        whose main deploys to production without an environment approval gate
    B1  BRANCH_PROTECTION_SETTINGS.md holds a ruleset for each of the four repository types; each parses,
        blocks deletion and force pushes, requires a pull request and status checks, has no bypass actor
    B2  every required check a ruleset names is a check the kit emits (the templates' derived names, or
        self-test's `Self-test required`)
    B4  every check the application ruleset requires is emitted by a caller kit init writes, OR section 3
        names the template that emits it and says kit init does not write it (adoption trial 2026-11-25:
        `policy / Workflow policy` comes only from templates/policy.yml, which kit init never writes, so
        the ruleset as written blocked every pull request of a kit-init repository forever)
    B3  only `main` needs approval (owner 2026-11-18, KDEC-073): the long-lived `dev` ruleset requires the
        same status checks and blocks deletion and force pushes, but requires NO approval (no approving
        review, no code-owner review, no last-push approval); START_HERE_KIT.md says the same
    B5  ONE single-developer application ruleset (workbench adoption K12, 2026-12-02): section 3b's
        `main: application (solo)` requires EXACTLY the status checks of `main: application` (so a solo
        repository is gated on the same checks), 0 approvals, signed commits and linear history; the solo
        profile (developer-safety/branch-protection/solo.json, and its PROFILES.md row) requires the same
        checks; PROFILES.md points at section 3b; and both say that a repository that deploys nothing
        requires its own aggregate check (docs/adoption/CONSUMER_AGGREGATE.md), because the gate job passes
        DECISION_REQUIRED and advisories
    R1  ROLLOUT_PLAN.md (owner, 2026-11-06, KDEC-041): the waves in order (greenfield and landing-zone-vended,
        existing at crawl report-only, walk only after the backlog is triaged, legacy never gated at walk
        until triaged); the approver SLA is the same business day with a backup approver; a missed SLA is
        escalated and never auto-approved; small teams' approvers come from platform or security outside
        the team; it links both guides and both guides link back to it
  NEGATIVE
    N1  a ruleset requiring a check nothing emits is refused (the B2 rule, on a seeded copy)
    N2  a ruleset with a bypass actor is refused (the B1 rule, on a seeded copy)
    N3  a risk section without its mitigations is refused (the A1 rule, on a seeded copy)
    N4  a rollout plan that lets a missed SLA auto-approve, or gates legacy at walk before triage, is refused
    N5  a `dev` ruleset that requires an approval, or one that drops the status checks, is refused
    N6  section 3 without the note for a check kit init does not wire is refused (the B4 rule, on a seeded copy)
    N7  a solo ruleset whose checks differ from the application ruleset's, or that drops signed commits, is
        refused (the B5 rule, on a seeded copy)

EXIT 0 all hold   1 any does not   2 PyYAML unavailable
"""
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
AUTOMERGE_DOC = os.path.join(ROOT, 'docs', 'adoption', 'AUTOMERGE_RISKS_AND_ROLLOUT.md')
BP = os.path.join(ROOT, 'docs', 'adoption', 'BRANCH_PROTECTION_SETTINGS.md')
RISKS = ['compromised patch or minor release', 'Semver-violating breaking changes', 'Thin test coverage',
         'deploys to production without CAB', 'pull_request_target', 'Review fatigue', 'separation of duties',
         'grouped update hides', 'Transitive dependencies', 'Licence changes', 'Volume and noise']
RP = os.path.join(ROOT, 'docs', 'adoption', 'ROLLOUT_PLAN.md')
TYPES = ['main: kit', 'main: public mirror', 'main: application', 'main: application (solo)', 'main: infrastructure']
SOLO = 'main: application (solo)'
SOLO_JSON = os.path.join(ROOT, 'developer-safety', 'branch-protection', 'solo.json')
PROFILES = os.path.join(ROOT, 'developer-safety', 'branch-protection', 'PROFILES.md')
AGGREGATE_DOC = 'docs/adoption/CONSUMER_AGGREGATE.md'
DEV = 'dev: long-lived branch (checks, no approval)'
START = os.path.join(ROOT, 'START_HERE_KIT.md')
FAILS = []


def check(cond, label, detail=''):
    print('  %s %s%s' % ('ok  ' if cond else 'FAIL', label, ('  -- ' + str(detail)[:400]) if detail and not cond else ''))
    if not cond:
        FAILS.append(label)


def automerge_problems(text):
    probs = []
    secs = re.split(r'\n### ', text)
    for r in RISKS:
        sec = [s for s in secs if r.lower() in s.split('\n', 1)[0].lower()]
        if not sec:
            probs.append('no risk section for %r' % r)
        elif '**Suggested mitigations** (PROPOSED)' not in sec[0] or not re.search(r'\n- \S', sec[0]):
            probs.append('the risk %r has no PROPOSED mitigations' % r)
    if 'opt-in' not in text or 'per repository' not in text:
        probs.append('does not say auto-merge is opt-in per repository')
    if not re.search(r'\*\*Never\*\*: a repository whose `main` deploys to production without an environment approval gate', text):
        probs.append('the rollout does not exclude repositories that auto-deploy to production without an approval gate')
    return probs


def rollout_problems(rp, am, bp):
    probs = []
    waves = ['**1. Greenfield and landing-zone-vended**', '**2. Existing repositories, at crawl**',
             '**3. Walk, then run**', '**Legacy**']
    pos = [rp.find(w) for w in waves]
    if any(x < 0 for x in pos) or pos != sorted(pos):
        probs.append('the waves are missing or out of order')
    for phrase, why in [('report-only for N weeks', 'existing repositories report-only for N weeks'),
                        ('never gated at walk until their backlog is triaged', 'legacy never gated at walk until triaged'),
                        ('same business day', 'the approver SLA is the same business day'),
                        ('a backup approver', 'a backup approver'),
                        ('A missed SLA never auto-approves anything', 'a missed SLA never auto-approves'),
                        ('small-teams', None), ('escalates', 'a missed SLA is escalated')]:
        if why is None:
            if not re.search(r'come from \*\*platform or security, outside the\s+team\*\*', rp):
                probs.append("small teams' approvers do not come from platform or security outside the team")
        elif phrase not in rp:
            probs.append('no: ' + why)
    for doc, name in ((rp, 'ROLLOUT_PLAN'),):
        for link in ('AUTOMERGE_RISKS_AND_ROLLOUT.md', 'BRANCH_PROTECTION_SETTINGS.md'):
            if link not in doc:
                probs.append('%s does not link %s' % (name, link))
    for doc, name in ((am, 'AUTOMERGE_RISKS_AND_ROLLOUT'), (bp, 'BRANCH_PROTECTION_SETTINGS')):
        if 'ROLLOUT_PLAN.md' not in doc:
            probs.append('%s does not link back to ROLLOUT_PLAN.md' % name)
    return probs


def rulesets(text):
    out = {}
    for block in re.findall(r'```json\n(.*?)```', text, re.S):
        try:
            d = json.loads(block)
        except ValueError:
            continue
        if isinstance(d, dict) and d.get('target') == 'branch':
            out[d.get('name')] = d
    return out


def ruleset_problems(rs, emitted):
    probs = []
    for t in TYPES:
        d = rs.get(t)
        if not d:
            probs.append('no ruleset for %s' % t)
            continue
        types = [r.get('type') for r in d.get('rules') or []]
        for need in ('deletion', 'non_fast_forward', 'pull_request', 'required_status_checks'):
            if need not in types:
                probs.append('%s lacks %s' % (t, need))
        if d.get('bypass_actors'):
            probs.append('%s has a bypass actor' % t)
        for r in d.get('rules') or []:
            if r.get('type') == 'required_status_checks':
                for c in r['parameters']['required_status_checks']:
                    if c['context'] not in emitted:
                        probs.append('%s requires %r, which nothing emits' % (t, c['context']))
    return probs


KIT_INIT = os.path.join(ROOT, 'scripts', 'kit_init.py')


def emitted_by_template(root):
    """-> {template file name: {check name}} (the same derivation as check_branch_protection_profiles.emitted)."""
    import glob
    import check_branch_protection_profiles as CB
    out = {}
    for t in sorted(glob.glob(os.path.join(root, 'templates', '*.yml'))):
        names = out.setdefault(os.path.basename(t), set())
        for jid, job in (CB.load_yaml(t).get('jobs') or {}).items():
            if not isinstance(job, dict):
                continue
            caller = CB.label(jid, job)
            m = re.search(r'/\.github/workflows/([A-Za-z0-9._-]+\.ya?ml)@', str(job.get('uses') or ''))
            if not m:
                names.add(caller)
                continue
            callee = os.path.join(root, '.github', 'workflows', m.group(1))
            if os.path.exists(callee):
                for cid, cjob in (CB.load_yaml(callee).get('jobs') or {}).items():
                    names.add('%s / %s' % (caller, CB.label(cid, cjob)))
    return out


def kit_init_templates():
    return set(re.findall(r"render_template\('([A-Za-z0-9._-]+\.yml)'", io.open(KIT_INIT, encoding='utf-8').read()))


SECURITY_CALLERS = ('security.yml', 'build-deploy.yml', 'build-deploy-static.yml')   # one per deploy shape
ALWAYS = ('dependabot-config-check.yml',)                                            # every shape


def application_wiring_problems(rs, bp_text, by_template, written):
    """B4: per deploy shape kit init can write (one security caller plus the files every shape gets), a check
    the application ruleset requires that this shape's files do not emit must be explained in section 3: the
    template that emits it, and that kit init does not write it."""
    probs = []
    d = rs.get('main: application') or {}
    sec = re.search(r'## 3\. A consumer application repository.*?(?=\n## )', bp_text, re.S)
    sec = sec.group(0) if sec else ''
    for caller in SECURITY_CALLERS:
        if caller not in written:
            probs.append('kit init no longer writes %s: update SECURITY_CALLERS' % caller)
            continue
        files = (caller,) + ALWAYS
        have = set().union(*(by_template.get(f, set()) for f in files))
        for r in d.get('rules') or []:
            if r.get('type') != 'required_status_checks':
                continue
            for c in r['parameters']['required_status_checks']:
                ctx = c['context']
                if ctx in have:
                    continue
                srcs = sorted(t for t, names in by_template.items() if ctx in names)
                if not any('templates/%s' % t in sec for t in srcs) or 'kit init does not write' not in sec:
                    probs.append('%r: a repository kit init wires with %s never reports it (it comes from %s); '
                                 'section 3 does not say so, so the ruleset blocks every pull request' % (ctx, caller, srcs))
    return probs


def dev_problems(rs, emitted, start_text):
    """KDEC-073: only main needs an approval; dev needs the checks, never an approval."""
    probs = []
    d = rs.get(DEV)
    if not d:
        return ['no %r ruleset' % DEV]
    inc = ((d.get('conditions') or {}).get('ref_name') or {}).get('include') or []
    if inc != ['refs/heads/dev']:
        probs.append('the dev ruleset targets %r, not refs/heads/dev only' % inc)
    types = [r.get('type') for r in d.get('rules') or []]
    for need in ('deletion', 'non_fast_forward', 'required_status_checks'):
        if need not in types:
            probs.append('the dev ruleset lacks %s' % need)
    if d.get('bypass_actors'):
        probs.append('the dev ruleset has a bypass actor')
    for r in d.get('rules') or []:
        if r.get('type') == 'pull_request':
            p = r.get('parameters') or {}
            if p.get('required_approving_review_count') or p.get('require_code_owner_review') or                     p.get('require_last_push_approval'):
                probs.append('the dev ruleset requires an approval: only main needs approval')
        if r.get('type') == 'required_status_checks':
            for c in r['parameters']['required_status_checks']:
                if c['context'] not in emitted:
                    probs.append('the dev ruleset requires %r, which nothing emits' % c['context'])
    if 'Only `main` needs an approval' not in start_text or 'never an approval' not in start_text:
        probs.append('START_HERE_KIT.md does not say that only main needs an approval and dev never does')
    return probs


def _checks(d):
    for r in (d or {}).get('rules') or []:
        if r.get('type') == 'required_status_checks':
            return sorted(c['context'] for c in r['parameters']['required_status_checks'])
    return None


def solo_problems(rs, bp_text, solo_json, profiles_text):
    """B5 (K12): one single-developer application ruleset, the same checks everywhere it is described."""
    probs = []
    solo, app = rs.get(SOLO), rs.get('main: application')
    if not solo:
        return ['no %r ruleset in BRANCH_PROTECTION_SETTINGS.md' % SOLO]
    if _checks(solo) != _checks(app):
        probs.append('the solo ruleset requires %s; the application ruleset requires %s' % (_checks(solo), _checks(app)))
    types = [r.get('type') for r in solo.get('rules') or []]
    for need in ('required_signatures', 'required_linear_history'):
        if need not in types:
            probs.append('the solo ruleset lacks %s (the solo profile requires it)' % need)
    for r in solo.get('rules') or []:
        if r.get('type') == 'pull_request' and (r.get('parameters') or {}).get('required_approving_review_count') != 0:
            probs.append('the solo ruleset requires an approval a single developer cannot give')
    sj = sorted((solo_json.get('required_status_checks') or {}).get('contexts') or [])
    if sj != _checks(app):
        probs.append('solo.json requires %s; the application ruleset requires %s' % (sj, _checks(app)))
    if '3b' not in profiles_text or 'BRANCH_PROTECTION_SETTINGS.md' not in profiles_text:
        probs.append('PROFILES.md does not point the solo profile at BRANCH_PROTECTION_SETTINGS.md section 3b')
    for name, text in (('BRANCH_PROTECTION_SETTINGS.md', bp_text), ('PROFILES.md', profiles_text)):
        if AGGREGATE_DOC not in text or 'DECISION_REQUIRED' not in text:
            probs.append('%s does not say a repository that deploys nothing requires its aggregate check (%s)'
                         % (name, AGGREGATE_DOC))
    return probs


def main():
    try:
        import yaml  # noqa: F401
    except ImportError:
        print('UNKNOWN: PyYAML unavailable')
        return 2
    import check_branch_protection_profiles as CB
    emitted = set(CB.emitted(ROOT)[0]) | {'Self-test required'}
    am = io.open(AUTOMERGE_DOC, encoding='utf-8').read()
    bp = io.open(BP, encoding='utf-8').read()
    print('Adoption guides (auto-merge risks, branch protection):')
    p = automerge_problems(am)
    check(not p, 'A1 eleven risks with PROPOSED mitigations; opt-in per repository; never auto-deploy without a gate', p)
    rs = rulesets(bp)
    p = ruleset_problems(rs, emitted)
    check(not p, 'B1/B2 four rulesets: each blocks deletion and force push, requires a PR and only emitted checks, no bypass', p)
    bad = json.loads(json.dumps(rs))
    bad['main: application']['rules'][-1]['parameters']['required_status_checks'].append({'context': 'lint'})
    check(any('nothing emits' in x for x in ruleset_problems(bad, emitted)), 'N1 a check nothing emits is refused')
    bad = json.loads(json.dumps(rs))
    bad['main: kit']['bypass_actors'] = [{'actor_id': 1, 'actor_type': 'Team', 'bypass_mode': 'always'}]
    check(any('bypass actor' in x for x in ruleset_problems(bad, emitted)), 'N2 a bypass actor is refused')
    by_t, written = emitted_by_template(ROOT), kit_init_templates()
    p = application_wiring_problems(rs, bp, by_t, written)
    check(written and not p, 'B4 every required application check is wired by kit init, or section 3 says which '
          'template adds it', p or 'kit init writes no template?')
    cut = bp.replace('kit init does not write', 'kit init writes')
    check(cut != bp and any('does not say so' in x for x in application_wiring_problems(rs, cut, by_t, written)),
          'N6 section 3 without the note for a check kit init does not wire is refused')
    start = io.open(START, encoding='utf-8').read()
    p = dev_problems(rs, emitted, start)
    check(not p, 'B3 only main needs approval: the dev ruleset requires the checks and no approval; START_HERE says so', p)
    bad = json.loads(json.dumps(rs))
    for r in (bad.get(DEV) or {}).get('rules') or []:
        if r.get('type') == 'pull_request':
            r['parameters']['required_approving_review_count'] = 1
    check(any('requires an approval' in x for x in dev_problems(bad, emitted, start)),
          'N5 a dev ruleset that requires an approval is refused')
    bad = json.loads(json.dumps(rs))
    if bad.get(DEV):
        bad[DEV]['rules'] = [r for r in bad[DEV]['rules'] if r.get('type') != 'required_status_checks']
    check(any('lacks required_status_checks' in x for x in dev_problems(bad, emitted, start)),
          'N5 a dev ruleset that drops the status checks is refused')
    solo_json = json.load(io.open(SOLO_JSON, encoding='utf-8'))
    prof = io.open(PROFILES, encoding='utf-8').read()
    p = solo_problems(rs, bp, solo_json, prof)
    check(not p, 'B5 one solo application ruleset: the application checks, 0 approvals, signed + linear; solo.json, '
          'PROFILES.md and the aggregate note agree', p)
    if rs.get(SOLO):
        bad = json.loads(json.dumps(rs))
        for r in bad[SOLO]['rules']:
            if r.get('type') == 'required_status_checks':
                r['parameters']['required_status_checks'] = r['parameters']['required_status_checks'][:1]
        check(any('the solo ruleset requires' in x for x in solo_problems(bad, bp, solo_json, prof)),
              'N7 a solo ruleset with other checks than the application ruleset is refused')
        bad = json.loads(json.dumps(rs))
        bad[SOLO]['rules'] = [r for r in bad[SOLO]['rules'] if r.get('type') != 'required_signatures']
        check(any('required_signatures' in x for x in solo_problems(bad, bp, solo_json, prof)),
              'N7 a solo ruleset without signed commits is refused')
    rp = io.open(RP, encoding='utf-8').read()
    p = rollout_problems(rp, am, bp)
    check(not p, 'R1 the rollout plan: waves in order, report-only, legacy never at walk untriaged, same-day SLA, '
          'backup, escalation never auto-approval, small teams approved from outside; linked both ways', p)
    bad = rp.replace('A missed SLA never auto-approves anything', 'A missed SLA auto-approves after a day')
    check(bad != rp and any('auto-approves' in x for x in rollout_problems(bad, am, bp)),
          'N4 a missed SLA that auto-approves is refused')
    bad = rp.replace('never gated at walk until their backlog is triaged', 'moved to walk after N weeks')
    check(bad != rp and any('legacy' in x for x in rollout_problems(bad, am, bp)),
          'N4 legacy gated at walk before its backlog is triaged is refused')
    cut = am.replace('### 9. Transitive dependencies\n\nA small direct bump pulls in many indirect changes.\n**Suggested mitigations** (PROPOSED):',
                     '### 9. Transitive dependencies\n\nA small direct bump pulls in many indirect changes.\n')
    check(cut != am and any('Transitive' in x for x in automerge_problems(cut)), 'N3 a risk without mitigations is refused')
    if FAILS:
        print('FAIL: %d claim(s)' % len(FAILS))
        return 1
    print('PASS: the guides answer the owner, and every ruleset would require only checks the kit emits.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
