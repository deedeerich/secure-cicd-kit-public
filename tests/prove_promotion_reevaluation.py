#!/usr/bin/env python3
"""A promotion binds to the evidence of the exact digest and re-evaluates it; it never rescans the code.

WHY THIS EXISTS (owner, 2026-11-18, approved 2026-11-24, KDEC-070): "deploys bind to the evidence of the exact
artifact (no rescan at promotion); cancelled/missing required evidence never passes (tested at the gate
boundary); outcome and cause are separate fields." The brief for this revision adds what promotion still
RE-EVALUATES against that exact digest: current vulnerability intelligence (new advisories against the recorded
SBOM), evidence freshness, exception validity and expiry, approval state, and the target environment's policy.

scripts/promotion.py judge() and gate-decide hold it:

  POSITIVE
    B1  the promotion record binds its evidence to the digest (provenance.evidence_binding: security gate,
        SBOM, attestation, each with state, digest, produced_at; schema unchanged at the top level); a record written before this change derives the
        same binding from the fields it already carries
    R1  a promotion whose bound evidence is complete, fresh, on this digest, with valid exceptions, the
        approval its predecessor needs and an acceptable gate route, is PROMOTION_ALLOWED: outcome ALLOWED,
        no cause
    R2  new advisories against the recorded SBOM still refuse (the existing re-scan, unchanged)
  NEGATIVE (each named by its own cause; outcome and cause are separate fields)
    E1  required evidence MISSING or CANCELLED never passes                 PROMOTION_REFUSED_EVIDENCE_MISSING
    E2  evidence bound to another digest                                    PROMOTION_REFUSED_EVIDENCE_DIGEST
    E3  evidence older than the target environment allows, or undated       PROMOTION_REFUSED_EVIDENCE_STALE
    E4  an exception the digest relied on expired, or was revoked           PROMOTION_REFUSED_EXCEPTION_INVALID
    E5  the predecessor's approval was rejected, or uat's is not APPROVED   PROMOTION_REFUSED_APPROVAL_STATE
    E6  the target's policy refuses the recorded gate route or an advisory
        cause, or the target policy could not be read                       PROMOTION_REFUSED_TARGET_POLICY
    E7  break-glass lifts none of E1, E2, E4, E5, E6
  A REQUIRED SCANNER THAT DID NOT RUN BLOCKS PRODUCTION (owner ruling 2026-11-25, OWNER-APPROVED)
    S1  into prod, an applicable required obligation the build left unsatisfied (a provider did not run,
        or nothing covered it) refuses                                     PROMOTION_REFUSED_REQUIRED_SCANNER_NOT_RUN
    S2  into prod, a record with no obligation evidence whose gate named SCANNER_DID_NOT_RUN refuses
        (it cannot show another provider satisfied the obligation)
    S3  into prod, a provider that did not run while another qualified provider satisfied the same
        obligation (obligation SATISFIED) is ALLOWED, even though the gate's advisory cause names it
    S4  an explicitly authorised, valid exception on the default branch permits it; one that is expired,
        self-approved, approved by a bot, revoked, for another digest, or for another obligation does not
    S5  a time-bound gap acceptance the gate recorded holds only while it is unexpired at promotion
    S6  into uat the rule is off by default and on when the target policy sets it; prod cannot turn it off
    S7  break-glass does not lift it
    S8  the deploy records the security gate's obligation view (scanner_obligations input) in provenance;
        the evaluator, the composite, the security workflow, the three deploy reusables and the templates
        carry it
    S9  the evidence-age default (30 days) is one named, configurable constant, marked PROPOSED (unratified)
  GATE BOUNDARY (gate-decide, the step the deploy runs before login)
    G1  a cancelled security gate and a missing SBOM each exit 1, write promotion-gate.json with outcome
        REFUSED and the cause in `causes`, and print the refusal; the complete case exits 0, outcome ALLOWED
    G2  the inlined copies in the three deploy reusables match scripts/promotion.py (inline_deploy_scripts)

EXIT 0 all hold   1 any does not
"""
import copy
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
import promotion as PR  # noqa: E402

FAILS = []
D1, D2 = 'sha256:' + '1' * 64, 'sha256:' + '2' * 64
NOW = PR.parse_ts('2026-11-25T12:00:00Z')
SIGNER = 'org/app/.github/workflows/build.yml@refs/heads/main'


def check(cond, label, detail=''):
    print('  %s  %s%s' % ('PASS' if cond else 'FAIL', label, ('  -- %s' % detail) if (detail and not cond) else ''))
    if not cond:
        FAILS.append(label)


def binding(digest=D1, at='2026-11-20T10:00:00Z', gate='COMPLETE', sbom='COMPLETE', att='COMPLETE', route='PROCEED'):
    return {'digest': digest, 'items': [
        {'kind': 'security-gate', 'state': gate, 'digest': digest, 'produced_at': at, 'ref': 'run 41',
         'route': route},
        {'kind': 'sbom', 'state': sbom, 'digest': digest, 'produced_at': at, 'ref': 'sha256:' + 'f' * 64},
        {'kind': 'attestation', 'state': att, 'digest': digest, 'produced_at': at, 'ref': 'ATTESTATION_VERIFIED'}]}


def rec(digest=D1, tier='test', envname='test', at='2026-11-24T12:00:00Z', approval_state='NONE_REQUIRED_OR_RECORDED',
        ev=None, exceptions=None, causes=(), route='PROCEED'):
    r = {'schema': PR.SCHEMA, 'state': PR.VERIFIED, 'artifact': {'digest': digest, 'sbom_sha256': 'f' * 64},
         'environment': {'name': envname, 'tier': tier, 'adapter': 'containerapp',
                         'target_resource_id': '/subs/x/rg/rg-a/containerApps/web'},
         'provenance': {'source_ref': 'refs/heads/main', 'build_workflow': SIGNER, 'gate_routing_result': route,
                        'advisory_causes': list(causes), 'attestation_outcome': 'ATTESTATION_VERIFIED',
                        'evidence_binding': binding(digest, route=route) if ev is None else ev},
         'conditions': {'missing': []}, 'validity': {'verified_at': at}, 'run': {'id': '7'},
         'approval': {'state': approval_state, 'approvers': [{'login': 'approver-a', 'state': 'approved'}]},
         '_artifact': {'head_branch': 'main'}}
    if exceptions is not None:
        r['provenance']['exceptions_relied_on'] = exceptions
    return r


def ctx(**o):
    c = {'digest': D1, 'required_predecessor': 'test', 'source_environment': 'test', 'source': rec(),
         'history': [], 'revocations': [], 'rescan': {'state': 'COMPLETE', 'critical': [], 'high': []},
         'kev': {'state': 'AVAILABLE', 'blocking': []}, 'attestation': 'ATTESTATION_VERIFIED',
         'release_path': 'normal', 'exception': {}, 'now': NOW, 'destination_tier': 'uat',
         'expected_target': '/subs/x/rg/rg-a/containerapps/web'}
    c.update(o)
    return c


def codes(res):
    return [r['code'] for r in res['refusals']]


def pure():
    print('R / E: the judgement')
    res = PR.judge(ctx())
    check(res['verdict'] == 'PROMOTION_ALLOWED' and res['outcome'] == 'ALLOWED' and res['causes'] == [] and
          res['cause'] is None, 'R1 complete, fresh, bound evidence: ALLOWED, no cause', res)
    res = PR.judge(ctx(rescan={'state': 'COMPLETE', 'critical': [], 'high': ['CVE-2026-9@zlib:1']}))
    check('PROMOTION_REFUSED_NEW_FINDING' in codes(res) and res['outcome'] == 'REFUSED',
          'R2 a new advisory against the recorded SBOM refuses (re-evaluated, never rescanned)', res)
    old = rec(ev={})
    old['provenance'].pop('evidence_binding')
    old['artifact']['version_metadata'] = json.dumps({'built_at': '2026-11-20T10:00:00Z'})
    b = PR.evidence_binding_of(old)
    check(sorted(i['kind'] for i in b['items']) == ['attestation', 'sbom', 'security-gate'] and
          all(i['state'] == 'COMPLETE' and i['digest'] == D1 for i in b['items']),
          'B1 a record from before this change derives its binding from the fields it carries', b)
    check(PR.judge(ctx(source=old))['verdict'] == 'PROMOTION_ALLOWED', 'B1 ... and promotes on it')
    cases = [
        ('E1 security gate MISSING', dict(source=rec(ev=binding(gate='MISSING'))), 'PROMOTION_REFUSED_EVIDENCE_MISSING'),
        ('E1 security gate CANCELLED', dict(source=rec(ev=binding(gate='CANCELLED'))), 'PROMOTION_REFUSED_EVIDENCE_MISSING'),
        ('E1 SBOM evidence MISSING', dict(source=rec(ev=binding(sbom='MISSING'))), 'PROMOTION_REFUSED_EVIDENCE_MISSING'),
        ('E1 no binding at all and no fields', dict(source=dict(rec(ev={}), provenance={'source_ref': 'refs/heads/main',
                                                                                         'build_workflow': SIGNER},
                                                                artifact={'digest': D1})),
         'PROMOTION_REFUSED_EVIDENCE_MISSING'),
        ('E2 evidence bound to another digest', dict(source=rec(ev=binding(digest=D2))), 'PROMOTION_REFUSED_EVIDENCE_DIGEST'),
        ('E3 evidence 40 days old (uat allows 30)', dict(source=rec(ev=binding(at='2026-10-16T10:00:00Z'))),
         'PROMOTION_REFUSED_EVIDENCE_STALE'),
        ('E3 evidence undated', dict(source=rec(ev=binding(at=''))), 'PROMOTION_REFUSED_EVIDENCE_STALE'),
        ('E4 relied-on exception expired', dict(source=rec(exceptions=[{'ref': 'EXC-1', 'expires': '2026-11-24',
                                                                        'authority': 'sec'}])),
         'PROMOTION_REFUSED_EXCEPTION_INVALID'),
        ('E4 relied-on exception revoked', dict(source=rec(exceptions=[{'ref': 'EXC-2', 'expires': '2026-12-31',
                                                                        'authority': 'sec'}]),
                                                revocations=[{'kind': 'exception', 'match': 'EXC-2', 'reason': 'withdrawn'}]),
         'PROMOTION_REFUSED_EXCEPTION_INVALID'),
        ('E4 relied-on exception with no expiry', dict(source=rec(exceptions=[{'ref': 'EXC-3', 'expires': ''}])),
         'PROMOTION_REFUSED_EXCEPTION_INVALID'),
        ('E5 the predecessor approval was rejected', dict(source=rec(approval_state='REJECTED')),
         'PROMOTION_REFUSED_APPROVAL_STATE'),
        ('E5 prod from uat whose approval is not APPROVED',
         dict(source=rec(tier='uat', envname='uat'), source_environment='uat', required_predecessor='uat',
              destination_tier='prod'), 'PROMOTION_REFUSED_APPROVAL_STATE'),
        ('E6 the target refuses an advisory cause the build carried',
         dict(source=rec(causes=['SCANNER_DID_NOT_RUN'], route='PROCEED_WITH_ADVISORY'),
              target_policy={'required_evidence': ['security-gate'], 'max_evidence_age_days': 30,
                             'refuse_advisory_causes': ['SCANNER_DID_NOT_RUN']}), 'PROMOTION_REFUSED_TARGET_POLICY'),
        ('E6 a gate route the target does not accept', dict(source=rec(route='DECISION_REQUIRED')),
         'PROMOTION_REFUSED_TARGET_POLICY'),
        ('E6 the target policy could not be read', dict(target_policy_error='HTTP 500'), 'PROMOTION_REFUSED_TARGET_POLICY'),
    ]
    for label, over, want in cases:
        res = PR.judge(ctx(**over))
        check(want in codes(res) and res['outcome'] == 'REFUSED' and want in res['causes'] and res['cause'],
              '%s: %s (outcome REFUSED, cause separate)' % (label, want), res)
    exc = {'reason': 'incident 7', 'authority': 'release-approvers', 'exception_ref': 'EXC-BG',
           'expires': '2026-11-27'}
    for label, over, want in cases:
        if not label.startswith(('E1', 'E2', 'E4', 'E5', 'E6')):
            continue
        res = PR.judge(ctx(release_path='break-glass', exception=exc, **over))
        if want not in codes(res):
            check(False, 'E7 break-glass lifted %s (%s)' % (want, label), res)
            break
    else:
        check(True, 'E7 break-glass lifts none of the evidence, exception, approval or target-policy refusals')
    res = PR.judge(ctx(release_path='break-glass', exception=exc,
                       source=rec(ev=binding(at='2026-10-16T10:00:00Z'))))
    check('PROMOTION_REFUSED_EVIDENCE_STALE' not in codes(res) and
          any(o['code'] == 'PROMOTION_REFUSED_EVIDENCE_STALE' for o in res['overridden']),
          'E7 break-glass may lift stale evidence, and says so (overridden)', res)
    res = PR.judge(ctx(destination_tier='test', source=rec(ev={})))
    check(res['verdict'] == 'PROMOTION_ALLOWED' or 'PROMOTION_REFUSED_EVIDENCE_MISSING' not in codes(res),
          'R1 below uat the default target policy requires no binding (dev and test are ungated)', res)


PROD = dict(source=None, source_environment='uat', required_predecessor='uat', destination_tier='prod')
NS = 'PROMOTION_REFUSED_REQUIRED_SCANNER_NOT_RUN'


def prod_rec(obl=None, causes=(), route='PROCEED'):
    r = rec(tier='uat', envname='uat', approval_state='APPROVED', causes=causes, route=route)
    if obl is not None:
        r['provenance']['scanner_obligations'] = obl
    return r


def sx(ob='dast', ref='EXC-S1', req='dev-a', appr='sec-lead', exp='2026-12-20', digest=None):
    e = {'obligation': ob, 'exception_ref': ref, 'requested_by': req, 'approved_by': appr, 'expires': exp}
    if digest:
        e['digest'] = digest
    return e


def has(rel, *needles):
    t = io.open(os.path.join(ROOT, rel), encoding='utf-8').read()
    miss = [n for n in needles if n not in t]
    check(not miss, 'S8 %s carries %s' % (rel, ', '.join(needles)), miss)


def scanner_not_run():
    print('S: a required scanner that did not run blocks production (owner ruling 2026-11-25)')
    unsat = {'state': 'UNAVAILABLE', 'unsatisfied': ['dast(UNAVAILABLE)'], 'accepted': []}
    pol = dict(PR.DEFAULT_TARGET_POLICY['prod'])

    def j(r, **o):
        c = dict(PROD, source=r)
        c.update(o)
        return PR.judge(ctx(**c))
    res = j(prod_rec(unsat, ['SCANNER_DID_NOT_RUN'], 'PROCEED_WITH_ADVISORY'))
    check(NS in codes(res) and res['outcome'] == 'REFUSED' and NS in res['causes'],
          'S1 prod: an unsatisfied required obligation refuses (outcome REFUSED, cause named)', res)
    res = j(prod_rec({'state': 'COVERAGE_GAP', 'unsatisfied': ['iac(COVERAGE_GAP)'], 'accepted': []}))
    check(NS in codes(res), 'S1 prod: a required control nothing covered refuses', res)
    res = j(prod_rec(None, ['SCANNER_DID_NOT_RUN'], 'PROCEED_WITH_ADVISORY'))
    check(NS in codes(res), 'S2 prod: no obligation evidence and SCANNER_DID_NOT_RUN refuses', res)
    res = j(prod_rec({'state': 'SATISFIED', 'unsatisfied': [], 'accepted': []}, ['SCANNER_DID_NOT_RUN'],
                     'PROCEED_WITH_ADVISORY'))
    check(NS not in codes(res) and res['verdict'] == 'PROMOTION_ALLOWED',
          'S3 prod: another qualified provider satisfied the obligation: ALLOWED', res)
    check(j(prod_rec())['verdict'] == 'PROMOTION_ALLOWED', 'S3 prod: nothing missed, nothing named: ALLOWED')
    res = j(prod_rec(unsat), target_policy=dict(pol, required_scanner_exceptions=[sx()]))
    check(res['verdict'] == 'PROMOTION_ALLOWED', 'S4 a valid, explicitly authorised exception permits it', res)
    res = j(prod_rec(None, ['SCANNER_DID_NOT_RUN']),
            target_policy=dict(pol, required_scanner_exceptions=[sx(ob='*', digest=D1)]))
    check(res['verdict'] == 'PROMOTION_ALLOWED',
          'S4 with no obligation evidence, an exception pinned to this digest permits it', res)
    for label, e, extra in (('expired', sx(exp='2026-11-24'), {}), ('self-approved', sx(appr='dev-a'), {}),
                            ('approved by a bot', sx(appr='release-bot[bot]'), {}), ('undated', sx(exp=''), {}),
                            ('for another digest', sx(digest=D2), {}), ('for another obligation', sx(ob='sast'), {}),
                            ('wildcard not pinned to a digest', sx(ob='*'), {}),
                            ('revoked', sx(), {'revocations': [{'kind': 'exception', 'match': 'EXC-S1'}]})):
        res = j(prod_rec(unsat), target_policy=dict(pol, required_scanner_exceptions=[e]), **extra)
        check(NS in codes(res), 'S4 an exception %s does not permit it' % label, res)
    acc = {'state': 'GAP_ACCEPTED', 'unsatisfied': [], 'accepted': ['dast(GAP_ACCEPTED:dynamic:until-2026-11-24)']}
    check(NS in codes(j(prod_rec(acc))), 'S5 a gap acceptance that expired before the promotion refuses')
    acc = dict(acc, accepted=['dast(GAP_ACCEPTED:dynamic:until-2026-12-31)'])
    check(j(prod_rec(acc))['verdict'] == 'PROMOTION_ALLOWED', 'S5 an unexpired gap acceptance holds')
    bad = dict(acc, accepted=['dast(GAP_ACCEPTED:dynamic:until-someday)'])
    check(NS in codes(j(prod_rec(bad))), 'S5 a gap acceptance whose expiry cannot be read refuses (never read as valid)')
    uat = rec(tier='test', causes=['SCANNER_DID_NOT_RUN'], route='PROCEED_WITH_ADVISORY')
    uat['provenance']['scanner_obligations'] = unsat
    check(NS not in codes(PR.judge(ctx(source=uat))), 'S6 into uat the rule is off by default')
    upol = dict(PR.DEFAULT_TARGET_POLICY['uat'], refuse_required_scanner_not_run=True)
    check(NS in codes(PR.judge(ctx(source=uat, target_policy=upol))), 'S6 into uat the target policy can turn it on')
    res = j(prod_rec(unsat), target_policy=dict(pol, refuse_required_scanner_not_run=False))
    check(NS in codes(res), 'S6 prod cannot turn it off', res)
    bg = {'reason': 'incident 7', 'authority': 'release-approvers', 'exception_ref': 'EXC-BG', 'expires': '2026-11-27'}
    check(NS in codes(j(prod_rec(unsat), release_path='break-glass', exception=bg)), 'S7 break-glass does not lift it')
    got = PR.parse_obligations('UNAVAILABLE;dast(UNAVAILABLE) iac(PARTIAL);sca(GAP_ACCEPTED:x:until-2026-12-01)')
    check(got == {'state': 'UNAVAILABLE', 'unsatisfied': ['dast(UNAVAILABLE)', 'iac(PARTIAL)'],
                  'accepted': ['sca(GAP_ACCEPTED:x:until-2026-12-01)']} and PR.parse_obligations('') is None,
          "S8 the deploy parses the gate's obligation view; empty is no evidence", got)
    import scanner_obligations as SO
    gv = SO.gate_view([{'obligation': 'dast', 'state': 'UNAVAILABLE', 'required': True, 'phase': 'security-gate',
                        'providers': [], 'gap': []},
                       {'obligation': 'sast', 'state': 'SATISFIED', 'required': True, 'phase': 'security-gate',
                        'providers': [], 'gap': []}], [])
    check(gv.get('unsatisfied') == 'dast(UNAVAILABLE)', 'S8 the evaluator names the unsatisfied obligations', gv)
    has('.github/actions/scanner-obligations/action.yml', 'obligation_unsatisfied:')
    has('.github/workflows/reusable-security.yml', 'scanner_obligations:',
        'steps.obligations.outputs.obligation_unsatisfied')
    for k in ('appservice', 'containerapp', 'staticwebapp'):
        has('.github/workflows/reusable-deploy-%s.yml' % k, 'scanner_obligations:',
            'SCANNER_OBLIGATIONS: ${{ inputs.scanner_obligations }}')
    for t in ('templates/build-deploy.yml', 'templates/build-deploy-static.yml'):
        has(t, 'scanner_obligations: ${{ needs.security.outputs.scanner_obligations }}')
    check(getattr(PR, 'DEFAULT_MAX_EVIDENCE_AGE_DAYS', None) == 30 and
          PR.DEFAULT_TARGET_POLICY['prod']['max_evidence_age_days'] == 30,
          'S9 the evidence-age default is one named constant (30 days)')
    src = io.open(os.path.join(ROOT, 'scripts', 'promotion.py'), encoding='utf-8').read()
    head = src.split('DEFAULT_MAX_EVIDENCE_AGE_DAYS = 30')[0][-600:] if 'DEFAULT_MAX_EVIDENCE_AGE_DAYS = 30' in src else ''
    check('PROPOSED' in head, 'S9 ... marked PROPOSED (not ratified) where it is defined')

def boundary():
    print('G: the gate boundary (gate-decide, before login)')
    script = os.path.join(ROOT, 'scripts', 'promotion.py')
    for label, source, want_rc, want_cause in (
            ('complete', rec(), 0, None),
            ('cancelled security gate', rec(ev=binding(gate='CANCELLED')), 1, 'PROMOTION_REFUSED_EVIDENCE_MISSING'),
            ('missing SBOM evidence', rec(ev=binding(sbom='MISSING')), 1, 'PROMOTION_REFUSED_EVIDENCE_MISSING')):
        work = tempfile.mkdtemp()
        os.makedirs(os.path.join(work, 'promotion'))
        col = {'run_id': '41', 'source_environment': 'test', 'required_predecessor': 'test',
               'expected_source_target': '/subs/x/rg/rg-a/containerapps/web', 'source': source,
               'source_error': '', 'history': [], 'revocations': [],
               'rescan': {'state': 'COMPLETE', 'why': '', 'critical': [], 'high': []},
               'target_policy': None, 'target_policy_error': ''}
        json.dump(col, io.open(os.path.join(work, 'promotion', 'collected.json'), 'w'))
        # Settings are written lower-case and upper-cased on use, as deploy_contract.env reads them.
        sets = dict(kit_promotion_now='2026-11-25T12:00:00Z', image_digest=D1, kev_state='AVAILABLE',
                    kev_blocking='', attestation_outcome='ATTESTATION_VERIFIED', release_path='normal',
                    environment_tier='uat', promote_from_environment='test', promotion_predecessor='test',
                    github_output=os.path.join(work, 'out'), github_step_summary=os.path.join(work, 'sum'),
                    runner_temp=work)
        env = dict(os.environ, **dict((k.upper(), v) for k, v in sets.items()))
        p = subprocess.run([sys.executable, script, 'gate-decide'], cwd=work, env=env, capture_output=True, text=True,
                           timeout=120)
        try:
            gate = json.load(io.open(os.path.join(work, 'deploy-evidence', 'promotion-gate.json'), encoding='utf-8'))
        except (OSError, ValueError):
            gate = None
        ok = (p.returncode == want_rc and gate and gate.get('outcome') == ('ALLOWED' if want_rc == 0 else 'REFUSED')
              and (want_cause is None or want_cause in gate.get('causes', [])) and
              (want_cause is None or want_cause in p.stdout))
        check(ok, 'G1 %s: exit %d, outcome %s%s' % (label, want_rc, 'ALLOWED' if want_rc == 0 else 'REFUSED',
                                                     ', cause ' + want_cause if want_cause else ''),
              (p.returncode, gate, p.stdout[-400:], p.stderr[-400:]))
    p = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'inline_deploy_scripts.py'), '--check'],
                       cwd=ROOT, capture_output=True, text=True, timeout=300)
    check(p.returncode == 0, 'G2 the inlined copies in the deploy reusables match scripts/promotion.py',
          (p.stdout + p.stderr)[-400:])


def main():
    print('Promotion re-evaluation (KDEC-070): bound to the digest\'s evidence, re-judged, never rescanned')
    pure()
    scanner_not_run()
    boundary()
    if FAILS:
        print('FAIL: %d claim(s)' % len(FAILS))
        return 1
    print('PASS: evidence bound to the digest; freshness, exceptions, approval, target policy and new advisories '
          're-evaluated; cancelled or missing evidence never passes at the gate boundary; outcome and cause separate.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
