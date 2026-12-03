#!/usr/bin/env python3
"""A neutral export ships the KIT, not the workshop it was built in.

WHY THIS EXISTS

    The first export to the public mirror after the release to main (2026-10-16) was prepared and
    read before it was pushed, and three things in it were not the kit:

      .context/          the agents' continuity records: the owner's personal trackers by project
                         key, which builder platform receives the explainer, private commit ids it
                         was reconciled against. Working memory for this repository's sessions,
                         meaningless to a reader of the public copy and not theirs to read.
      an employer slug   the deny pattern for one employer's name matched it with a space or none,
                         and missed it with a hyphen -- the form an overlay directory takes.
      a private repo     the Level 2 consumer repository was named in an architecture document.

    The last two are deny-list entries (export-deny.txt, which never ships, so the names are not
    repeated here). The first is SCOPE, and scope is asserted by running the export as shipped.

WHAT IT PROVES
    E1  the export runs to completion on this tree with the neutral profile (its deny gate passes)
    E2  nothing under .context/, overlays/ or scripts/export-profiles/ is shipped, and neither is
        scripts/export-deny.txt nor the kit's own internal consumer-path test workflow
    E3  the kit itself is shipped: the reusable workflows, the scripts and this test

    And, against a throwaway source repository built here (the exporter copied into it, so the
    real tree and its deny list are never touched), the three places the exporter's behaviour and
    its documentation disagreed (review findings, 2026-10-16):
    E4  NO DENY LIST IS A REFUSAL. With export-deny.txt absent, or present with no pattern in it,
        the export exits non-zero and writes nothing. It used to print a warning and export with
        nothing checked -- and since the deny list never ships, every recipient running the
        shipped script onward was in exactly that state.
    E5  THE PROFILE IS BOUND TO THE DESTINATION. The watermark records the profile a copy was
        taken under, and an incremental under a different profile (or none, or into a copy whose
        watermark predates the field) is refused by name. The profile README promised this; the
        watermark had no such field and nothing compared one. A same-profile incremental still
        runs (the positive control).
    E7  THE WATERMARK KEEPS THE COMMIT AND DROPS THE BRANCH (owner's choice for the public copy,
        2026-10-16). It records the source commit -- the three-way incremental needs nothing
        else -- and a neutral source label, never the private branch name; an incremental from
        the commit alone still runs and advances it.
    E9  THE COPY PASSES ITS OWN CHECKS. The capability inventory is regenerated from the copy (it
        named a workflow the export withholds), and the copy's proof census passes (a tool only
        the withheld workflow runs looked unwired). Both failed the first public Release 2 PR.
    E8  WHAT GIT DOES NOT TRACK IS NOT THE KIT. An untracked file that is not gitignored (a scanner
        tarball an earlier CI step downloaded) is neither scanned nor shipped.
    E6  THE EXCLUDED PATH IS EXCLUDED. A path list defined for exclusion was never read, so the
        file it named shipped in every full export and every incremental.
    E10 THE ZIP HOLDS WHAT WAS EXPORTED, AND NOTHING A CHECK LEFT BEHIND (2026-10-26). The work
        package for 4060290 carried 32 compiled .pyc files under __pycache__: the copy's own checks
        were run inside the exported tree, and the tree was then zipped by hand. The copy step
        excluded __pycache__; nothing guarded the step after it. `--zip` now packs a tree and
        REFUSES, writing no zip, when the tree holds __pycache__, *.pyc/*.pyo, .pytest_cache,
        .git, .context, .claude, export profiles, the deny list or an overlay the copy's profile
        did not include. A clean export zips (the positive control), `--out ... --zip` packs the
        copy it has just written, and an existing zip is never overwritten.
    E12 A FIXTURE NAMED LIKE A WORKSHOP FOLDER IS STILL A FIXTURE (2026-11-17). The AI-agent
        inventory's positive fixture holds tests/fixtures/ai_artifacts/positive/.claude/skills/...,
        because a `.claude` folder is exactly what that proof must find. The full export dropped
        every `.claude` at any depth while the incremental dropped it only at the top two levels:
        the public mirror (incremental) held the fixture and passed hosted; the consumer copy
        (full) lacked it, and prove_ai_artifact_inventory failed in the work package. Under
        tests/fixtures/ a `.claude` folder is content in every path -- full, incremental, the zip
        packer and its re-check; anywhere else it is excluded in every path, at any depth.
    E11 A KIT HOST'S PROFILE RECEIVES THE PRE-FLIGHT (owner ruling, 2026-11-03). A profile that
        names the withheld consumer-path workflow with INCLUDE_PATH gets it in the full export, in
        its zip (packed and re-packed by --zip-tree), recorded in the watermark (files and
        included_paths), and in an incremental into a copy taken before the profile named it (a
        NEW file there; a CONFLICT, left alone, where the destination already holds a different
        file at that path). The neutral export still withholds it (E2, E6). Refused: INCLUDE_PATH
        of a path the export does not withhold, and INCLUDE_PATH with no reason.
    E12 A REAL KIT-HOST COPY CARRIES THE PRE-FLIGHT AND WHAT IT NEEDS: consumer-path-test.yml,
        consumer-path-negative.yml, every tracked file under tests/consumer-fixture/,
        tests/make_fixture.py and tests/verify_expected_signals.py; and in that copy
        tests/prove_job_token_named.py CHECKS the shipped workflow (no SOURCE-ONLY line for it)
        and passes. Runs where the profile and its overlay exist (the source repository).
    E13 THE PUBLIC COPY CARRIES ITS LICENCE (2026-12-02). LICENSE, NOTICE, SECURITY.md and
        CONTRIBUTING.md ship; LICENSE is the canonical Apache-2.0 text by sha256; NOTICE carries the
        copyright line; SECURITY.md routes reports through GitHub private reporting with no email
        address and has a safe-harbor section; README and CONTRIBUTING link them by paths that exist.
        Negative: a reworded LICENSE, a NOTICE without its copyright line, an email address in
        SECURITY.md and a README that drops a link are each refused.
        AMENDED 2026-12-03 (owner, KDEC-080 amendment A1): licence publication is a switch,
        scripts/export-license.json `license_publication`, HELD or GRANTED, and E13 holds both:
          HELD     the neutral copy carries NO LICENSE and NO NOTICE; README's License section says no
                   licence is granted and all rights are reserved; CONTRIBUTING says contributions are
                   not accepted until a licence is published (no inbound = outbound wording); no
                   shipped document links LICENSE or NOTICE; SECURITY.md and THIRD_PARTY_TOOLS.md ship.
                   A profile (work-facing) copy is unaffected and keeps the private tree's LICENSE.
          GRANTED  exactly the Apache-2.0 copy above: LICENSE by sha256, NOTICE, and README, CONTRIBUTING
                   and THIRD_PARTY_TOOLS.md byte-identical to the source.
          FAIL CLOSED  a missing switch file, a missing key, any other value (lower case included),
                   or a HELD edit whose text no longer matches the source exactly once, REFUSES the
                   export and writes nothing: a licence is never published by default.
        An incremental (--into) under HELD writes the held form, never LICENSE or NOTICE, and refuses
        a destination that already holds either.

USAGE  python3 tests/prove_export_scope.py
EXIT   0 scope holds, 1 it does not, 2 the export could not be run
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPORT = os.path.join(ROOT, 'scripts', 'export_for_adoption.py')

INTERNAL_WORKFLOW = '.github/workflows/consumer-path-test.yml'
NEVER_SHIPPED_TREES = ('.context/', 'overlays/', 'scripts/export-profiles/')
NEVER_SHIPPED_FILES = ('scripts/export-deny.txt', INTERNAL_WORKFLOW)
WATERMARK = '.neutral-export-watermark.json'
# A branch name the synthetic source works on; it must never reach a written watermark (E7).
PRIVATE_BRANCH = 'zzq-private-branch'

# A made-up recipient for the synthetic source. Nothing here names anybody real.
RECIPIENT = 'recipient-x'
RECIPIENT_TOKEN = 'zzqrecipientname'
DENY_TEXT = ('# synthetic deny list for the proof\n'
             + RECIPIENT_TOKEN + '   || the synthetic recipient\'s name\n'
             + '!zzqownername     || the synthetic owner identity, never liftable\n')
PROFILE_TEXT = ('INCLUDE_OVERLAY ' + RECIPIENT + '\n'
                'LIFT ' + RECIPIENT_TOKEN + '   || this copy is for them\n')
# A kit host: the same recipient, plus the withheld pre-flight (E11).
HOST = 'host-y'
HOST_PROFILE_TEXT = (PROFILE_TEXT + 'INCLUDE_PATH ' + INTERNAL_WORKFLOW
                     + '  || this copy is a kit host; the consumer path test is its pre-flight\n')


def _git(args, cwd):
    return subprocess.run(['git', '-c', 'user.name=proof', '-c', 'user.email=proof@example.invalid',
                           '-c', 'core.autocrlf=false'] + args, cwd=cwd, capture_output=True,
                          text=True, encoding='utf-8', errors='replace')


def _write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)


def make_source(work, deny_text):
    """A minimal committed source repository holding the exporter as shipped."""
    src = os.path.join(work, 'src')
    os.makedirs(os.path.join(src, 'scripts'))
    shutil.copyfile(EXPORT, os.path.join(src, 'scripts', 'export_for_adoption.py'))
    if deny_text is not None:
        _write(os.path.join(src, 'scripts', 'export-deny.txt'), deny_text)
    _write(os.path.join(src, 'scripts', 'export-profiles', RECIPIENT + '.txt'), PROFILE_TEXT)
    _write(os.path.join(src, 'scripts', 'export-profiles', HOST + '.txt'), HOST_PROFILE_TEXT)
    _write(os.path.join(src, 'README.md'), 'a kit\n')
    # Every neutral export reads the licence switch and refuses without one (E13); this source has no
    # licence files and no licence wording, so HELD with no edits is its honest state.
    _write(os.path.join(src, LICENSE_SWITCH), json.dumps({'license_publication': 'HELD', 'license_files':
                                                          list(LICENSE_FILES), 'held_edits': []}) + '\n')
    _write(os.path.join(src, INTERNAL_WORKFLOW.replace('/', os.sep)), 'name: internal\n')
    _write(os.path.join(src, 'overlays', RECIPIENT, 'notes.md'), 'for ' + RECIPIENT_TOKEN + '\n')
    for args in (['init', '-q'], ['checkout', '-q', '-b', PRIVATE_BRANCH], ['add', '-A'],
                 ['commit', '-qm', 'base']):
        p = _git(args, src)
        if p.returncode != 0:
            raise RuntimeError('git %s failed: %s' % (args[0], p.stderr[:300]))
    return src


def run_export(src, *args):
    env = dict(os.environ, PYTHONIOENCODING='utf-8')
    return subprocess.run([sys.executable, os.path.join(src, 'scripts', 'export_for_adoption.py')]
                          + list(args), cwd=src, capture_output=True, text=True, encoding='utf-8',
                          errors='replace', env=env)


def prove_no_deny_list_refuses(fails):
    for label, deny in (('absent', None), ('empty', '# only a comment\n\n')):
        work = tempfile.mkdtemp(prefix='export-nodeny-')
        try:
            src = make_source(work, deny)
            out = os.path.join(work, 'copy')
            p = run_export(src, '--out', out)
            if p.returncode == 0:
                fails.append('E4 deny list %s: the export exited 0 with nothing checked' % label)
            if os.path.exists(out):
                fails.append('E4 deny list %s: the export wrote %s' % (label, out))
        finally:
            shutil.rmtree(work, ignore_errors=True)


def prove_profile_bound(fails):
    work = tempfile.mkdtemp(prefix='export-profile-')
    try:
        src = make_source(work, DENY_TEXT)
        dest = os.path.join(work, 'copy')
        p = run_export(src, '--out', dest, '--profile', RECIPIENT)
        if p.returncode != 0:
            fails.append('E5 setup: the profiled full export failed: %s' % (p.stdout + p.stderr)[-600:])
            return
        raw = open(os.path.join(dest, WATERMARK), encoding='utf-8').read()
        wm = json.loads(raw)
        if PRIVATE_BRANCH in raw:
            fails.append('E7 the watermark names the private source branch')
        if not wm.get('source_commit'):
            fails.append('E7 the watermark does not record the source commit')
        if wm.get('profile') != RECIPIENT:
            fails.append('E5 the watermark does not record the profile (got %r)' % wm.get('profile'))
        _write(os.path.join(src, 'README.md'), 'a kit, changed\n')
        _git(['commit', '-qam', 'change'], src)
        p = run_export(src, '--into', dest)
        if p.returncode == 0:
            fails.append('E5 an incremental with NO profile into a profiled copy was not refused')
        p = run_export(src, '--into', dest, '--profile', RECIPIENT, '--apply')
        if p.returncode != 0:
            fails.append('E5 control: a same-profile incremental was refused: %s'
                         % (p.stdout + p.stderr)[-600:])
        else:
            # E7: the three-way check ran from the commit alone, and the advanced watermark
            # still names no branch.
            raw = open(os.path.join(dest, WATERMARK), encoding='utf-8').read()
            if PRIVATE_BRANCH in raw:
                fails.append('E7 the incremental watermark names the private source branch')
            if json.loads(raw).get('source_commit') != _git(['rev-parse', 'HEAD'], src).stdout.strip():
                fails.append('E7 the incremental did not advance the watermark to the source commit')
        # A neutral copy, then an incremental that tries to bring a profile into it.
        dest2 = os.path.join(work, 'copy2')
        p = run_export(src, '--out', dest2)
        if p.returncode != 0:
            fails.append('E5 setup: the neutral full export failed: %s' % (p.stdout + p.stderr)[-600:])
            return
        _write(os.path.join(src, 'README.md'), 'a kit, changed again\n')
        _git(['commit', '-qam', 'change2'], src)
        p = run_export(src, '--into', dest2, '--profile', RECIPIENT)
        if p.returncode == 0:
            fails.append('E5 a profiled incremental into a NEUTRAL copy was not refused')
        # A watermark written before the field existed says nothing about its rules.
        wp = os.path.join(dest2, WATERMARK)
        legacy = json.load(open(wp, encoding='utf-8'))
        legacy.pop('profile', None)
        with open(wp, 'w', encoding='utf-8') as f:
            json.dump(legacy, f)
        p = run_export(src, '--into', dest2)
        if p.returncode == 0:
            fails.append('E5 an incremental into a copy whose watermark records no profile was '
                         'not refused')
    finally:
        shutil.rmtree(work, ignore_errors=True)


def prove_excluded_path(fails):
    work = tempfile.mkdtemp(prefix='export-exclude-')
    try:
        src = make_source(work, DENY_TEXT)
        dest = os.path.join(work, 'copy')
        p = run_export(src, '--out', dest)
        if p.returncode != 0:
            fails.append('E6 setup: the full export failed: %s' % (p.stdout + p.stderr)[-600:])
            return
        if os.path.exists(os.path.join(dest, INTERNAL_WORKFLOW.replace('/', os.sep))):
            fails.append('E6 the full export shipped %s' % INTERNAL_WORKFLOW)
            # Reset so the incremental is tested on its own: as though it had never shipped.
            os.remove(os.path.join(dest, INTERNAL_WORKFLOW.replace('/', os.sep)))
            wp = os.path.join(dest, WATERMARK)
            wm = json.load(open(wp, encoding='utf-8'))
            wm.get('files', {}).pop(INTERNAL_WORKFLOW, None)
            with open(wp, 'w', encoding='utf-8') as f:
                json.dump(wm, f)
        _write(os.path.join(src, INTERNAL_WORKFLOW.replace('/', os.sep)), 'name: internal v2\n')
        _git(['commit', '-qam', 'touch internal'], src)
        p = run_export(src, '--into', dest, '--apply')
        if os.path.exists(os.path.join(dest, INTERNAL_WORKFLOW.replace('/', os.sep))):
            fails.append('E6 the incremental export shipped %s' % INTERNAL_WORKFLOW)
    finally:
        shutil.rmtree(work, ignore_errors=True)
def prove_host_profile_ships_preflight(fails):
    """E11: INCLUDE_PATH sends the withheld workflow to a kit host's copy, and only there."""
    work = tempfile.mkdtemp(prefix='export-host-')
    wf = INTERNAL_WORKFLOW.replace('/', os.sep)
    try:
        src = make_source(work, DENY_TEXT)
        dest = os.path.join(work, 'copy')
        zp = os.path.join(work, 'copy.zip')
        p = run_export(src, '--out', dest, '--profile', HOST, '--zip', zp)
        if p.returncode != 0:
            fails.append('E11 the kit-host full export failed: %s' % (p.stdout + p.stderr)[-600:])
            return
        if not os.path.isfile(os.path.join(dest, wf)):
            fails.append('E11 the kit-host full export did not ship %s' % INTERNAL_WORKFLOW)
        wm = json.load(open(os.path.join(dest, WATERMARK), encoding='utf-8'))
        if INTERNAL_WORKFLOW not in wm.get('files', {}):
            fails.append('E11 the kit-host watermark does not record %s as shipped' % INTERNAL_WORKFLOW)
        if wm.get('included_paths') != [INTERNAL_WORKFLOW]:
            fails.append('E11 the kit-host watermark does not name the included path (got %r)'
                         % wm.get('included_paths'))
        if not os.path.isfile(zp) or 'copy/' + INTERNAL_WORKFLOW not in _zip_names(zp):
            fails.append('E11 the kit-host zip does not carry %s: %s' % (INTERNAL_WORKFLOW, (p.stdout + p.stderr)[-300:]))
        again = os.path.join(work, 'again.zip')
        q = run_export(src, '--zip-tree', dest, '--zip', again)
        if q.returncode != 0 or 'copy/' + INTERNAL_WORKFLOW not in (_zip_names(again) if os.path.isfile(again) else []):
            fails.append('E11 --zip-tree refused or dropped the included path in a kit-host copy: %s'
                         % (q.stdout + q.stderr)[-300:])
        # The neutral copy beside it still withholds the file, and its watermark names nothing.
        neutral = os.path.join(work, 'neutral')
        r = run_export(src, '--out', neutral)
        if r.returncode != 0 or os.path.exists(os.path.join(neutral, wf)):
            fails.append('E11 the neutral export beside a kit-host profile shipped %s (exit %d)'
                         % (INTERNAL_WORKFLOW, r.returncode))
        elif json.load(open(os.path.join(neutral, WATERMARK), encoding='utf-8')).get('included_paths') != []:
            fails.append('E11 a neutral watermark names an included path')
        # A copy taken under the host profile BEFORE it named the path: no file, no record.
        old = os.path.join(work, 'old')
        r = run_export(src, '--out', old, '--profile', HOST)
        os.remove(os.path.join(old, wf))
        wp = os.path.join(old, WATERMARK)
        wmo = json.load(open(wp, encoding='utf-8'))
        wmo['files'].pop(INTERNAL_WORKFLOW, None)
        wmo['included_paths'] = []
        with open(wp, 'w', encoding='utf-8') as f:
            json.dump(wmo, f)
        clash = os.path.join(work, 'clash')
        shutil.copytree(old, clash)
        _write(os.path.join(clash, wf), 'name: an older harness the destination holds\n')
        _write(os.path.join(src, 'README.md'), 'a kit, moved on\n')
        _git(['commit', '-qam', 'move on'], src)
        r = run_export(src, '--into', old, '--profile', HOST, '--apply')
        if r.returncode != 0 or not os.path.isfile(os.path.join(old, wf)):
            fails.append('E11 an incremental into a kit-host copy taken before the profile named the '
                         'path did not deliver it as new: %s' % (r.stdout + r.stderr)[-400:])
        r = run_export(src, '--into', clash, '--profile', HOST, '--apply')
        said = r.stdout + r.stderr
        held = open(os.path.join(clash, wf), encoding='utf-8').read()
        if 'CONFLICT' not in said or INTERNAL_WORKFLOW not in said or 'older harness' not in held:
            fails.append('E11 an incremental over an older file at the included path did not report a '
                         'CONFLICT and leave it alone: %s' % said[-400:])
        # Refusals.
        for label, line in (('a path the export does not withhold', 'INCLUDE_PATH README.md || why\n'),
                            ('no reason', 'INCLUDE_PATH ' + INTERNAL_WORKFLOW + '\n'),
                            ('the deny list', 'INCLUDE_PATH scripts/export-deny.txt || why\n')):
            _write(os.path.join(src, 'scripts', 'export-profiles', 'bad.txt'), line)
            out = os.path.join(work, 'bad-' + str(abs(hash(label))))
            r = run_export(src, '--out', out, '--profile', 'bad', '--allow-dirty')
            if r.returncode == 0 or os.path.exists(out):
                fails.append('E11 INCLUDE_PATH with %s was not refused' % label)
            elif 'INCLUDE_PATH' not in r.stdout + r.stderr:
                fails.append('E11 the refusal of INCLUDE_PATH with %s does not name the directive: %s'
                             % (label, (r.stdout + r.stderr)[-200:]))
    finally:
        shutil.rmtree(work, ignore_errors=True)


PREFLIGHT_NEEDS = ('.github/workflows/consumer-path-test.yml', '.github/workflows/consumer-path-negative.yml',
                   'tests/make_fixture.py', 'tests/verify_expected_signals.py')


def prove_real_host_copy(fails, env):
    """E12: each real kit-host copy carries the pre-flight and checks it.

    A kit-host profile is one whose INCLUDE_PATH names the withheld consumer-path workflow. It is found
    by that property rather than by name, so the shipped test names no recipient."""
    pdir = os.path.join(ROOT, 'scripts', 'export-profiles')
    hosts = []
    if os.path.isdir(pdir):
        for fn in sorted(os.listdir(pdir)):
            if fn.endswith('.txt') and any(
                    ln.strip().startswith('INCLUDE_PATH ') and INTERNAL_WORKFLOW in ln
                    for ln in open(os.path.join(pdir, fn), encoding='utf-8')):
                hosts.append(fn[:-4])
    if not hosts:
        print('E12 not applicable: no kit-host profile in this tree')
        return
    for name in hosts:
        _prove_one_host_copy(fails, env, name, os.path.join(pdir, name + '.txt'))


def _prove_one_host_copy(fails, env, name, prof):
    # A RELEASE TREE (main) carries the profile but never its overlay (KDEC-003, KDEC-013): the
    # exporter refuses a profile whose overlay is absent, so there is no kit-host copy to check.
    # SOURCE-ONLY by name; the development branch, which holds the overlay, ran E12. (PR #11's
    # private self-test 41901549538 went red on E12 for exactly this.)
    wanted = [ln.split(None, 1)[1].strip() for ln in open(prof, encoding="utf-8")
              if ln.strip().startswith('INCLUDE_OVERLAY ') and len(ln.split(None, 1)) == 2]
    absent = [o for o in wanted if not os.path.isdir(os.path.join(ROOT, 'overlays', o))]
    if absent:
        print('SOURCE-ONLY E12: the kit-host profile %s includes %d overlay(s) this tree does not carry '
              '(a release tree keeps overlays/ out). There is no kit-host copy to build here; E12 ran '
              'on the development branch. Nothing was checked here, and nothing passed.' % (name, len(absent)))
        return
    work = tempfile.mkdtemp(prefix='export-host-')
    try:
        out = os.path.join(work, 'copy')
        p = subprocess.run([sys.executable, EXPORT, '--out', out, '--profile', name, '--allow-dirty'],
                           cwd=ROOT, capture_output=True, text=True, encoding='utf-8', errors='replace', env=env)
        if p.returncode != 0:
            fails.append('E12 the %s export failed: %s' % (name, (p.stdout + p.stderr)[-600:]))
            return
        for rel in PREFLIGHT_NEEDS:
            if not os.path.isfile(os.path.join(out, rel.replace('/', os.sep))):
                fails.append('E12 the %s copy lacks %s' % (name, rel))
        q = subprocess.run(['git', '-C', ROOT, 'ls-files', '-z', '--', 'tests/consumer-fixture'],
                           capture_output=True)
        fixture = [n for n in q.stdout.decode('utf-8', 'replace').split('\0') if n]
        lack = [n for n in fixture if not os.path.isfile(os.path.join(out, n.replace('/', os.sep)))]
        if not fixture or lack:
            fails.append('E12 the %s copy lacks %d of %d fixture file(s): %s'
                         % (name, len(lack), len(fixture), lack[:5]))
        r = subprocess.run([sys.executable, os.path.join(out, 'tests', 'prove_job_token_named.py')], cwd=out,
                           capture_output=True, text=True, encoding='utf-8', errors='replace',
                           env=dict(env, PYTHONDONTWRITEBYTECODE='1'))
        said = r.stdout + r.stderr
        if r.returncode != 0 or 'SOURCE-ONLY ' + INTERNAL_WORKFLOW in said:
            fails.append('E12 in the %s copy prove_job_token_named.py did not CHECK the shipped %s and '
                         'pass (exit %d): %s' % (name, INTERNAL_WORKFLOW, r.returncode, said.strip()[-300:]))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def prove_untracked_not_kit(fails):
    """E8: a file git does not track is not the kit, ignored or not.

    Self-test run 39618329392 (2026-10-21) went red because an earlier step downloaded a scanner
    tarball into the checkout. It was untracked but not gitignored, so the exporter scanned it --
    a denied short name matched three bytes of compressed data -- and would have copied it. The
    exporter excluded only IGNORED files, though its own rule is that the kit is what git tracks.
    """
    work = tempfile.mkdtemp(prefix='export-untracked-')
    try:
        src = make_source(work, DENY_TEXT)
        stray_bin = os.path.join(src, 'scanner_9.9.9_linux_x64.tar.gz')
        with open(stray_bin, 'wb') as f:
            f.write(b'\x1f\x8b\x08\x00' + b'\x00\x07' + RECIPIENT_TOKEN.encode() + b'\x00\xff')
        _write(os.path.join(src, 'downloads', 'notes.txt'), 'fetched for ' + RECIPIENT_TOKEN + '\n')
        out = os.path.join(work, 'copy')
        p = run_export(src, '--out', out, '--allow-dirty')
        if p.returncode != 0:
            fails.append('E8 an untracked, non-ignored file blocked the export: %s'
                         % (p.stdout + p.stderr)[-400:])
        for rel in ('scanner_9.9.9_linux_x64.tar.gz', 'downloads/notes.txt'):
            if os.path.exists(os.path.join(out, rel.replace('/', os.sep))):
                fails.append('E8 the export shipped the untracked file %s' % rel)
        if not os.path.isfile(os.path.join(out, 'README.md')) and p.returncode == 0:
            fails.append('E8 control: the tracked README.md was not shipped')
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _zip_names(path):
    import zipfile
    with zipfile.ZipFile(path) as zf:
        return zf.namelist()


# Leftovers a check run inside an exported tree can create, plus what must never ship at all.
ZIP_LEFTOVERS = (('scripts/__pycache__/helper.cpython-311.pyc', 'scripts/__pycache__'),
                 ('scripts/stray.pyc', 'scripts/stray.pyc'),
                 ('scripts/stray.pyo', 'scripts/stray.pyo'),
                 ('.pytest_cache/v/cache/nodeids', '.pytest_cache'),
                 ('.git/HEAD', '.git'),
                 ('.context/CONTINUATION.md', '.context'),
                 ('.claude/settings.json', '.claude'),
                 ('scripts/export-profiles/x.txt', 'scripts/export-profiles'),
                 ('scripts/export-deny.txt', 'scripts/export-deny.txt'),
                 ('overlays/someone-else/notes.md', 'overlays/someone-else'))


def prove_zip_refuses_leftovers(fails):
    """E10: --zip packs only a clean exported tree, and refuses anything a check left behind."""
    work = tempfile.mkdtemp(prefix='export-zip-')
    try:
        src = make_source(work, DENY_TEXT)
        _write(os.path.join(src, 'scripts', 'helper.py'), 'X = 1\n')
        _git(['add', '-A'], src)
        _git(['commit', '-qm', 'helper'], src)
        out = os.path.join(work, 'copy')
        zp = os.path.join(work, 'copy.zip')
        p = run_export(src, '--out', out, '--profile', RECIPIENT, '--zip', zp)
        if p.returncode != 0 or not os.path.isfile(zp):
            fails.append('E10 --out with --zip did not produce a zip (exit %d): %s'
                         % (p.returncode, (p.stdout + p.stderr)[-400:]))
            return
        names = _zip_names(zp)
        if not all(n.startswith('copy/') for n in names):
            fails.append('E10 zip entries are not under one top folder named for the copy: %s'
                         % names[:3])
        for must in ('README.md', 'scripts/helper.py', WATERMARK,
                     'overlays/' + RECIPIENT + '/notes.md'):
            if 'copy/' + must not in names:
                fails.append('E10 control: the zip is missing %s' % must)
        for rel, root_of in ZIP_LEFTOVERS:
            path = os.path.join(out, rel.replace('/', os.sep))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as f:
                f.write(b'\x00leftover\n')
            bad = os.path.join(work, 'bad.zip')
            q = run_export(src, '--zip-tree', out, '--zip', bad)
            said = q.stdout + q.stderr
            if q.returncode == 0:
                fails.append('E10 --zip-tree packed a tree holding %s' % rel)
            if os.path.exists(bad):
                fails.append('E10 --zip-tree wrote a zip although the tree holds %s' % rel)
                os.remove(bad)
            if root_of not in said.replace('\\', '/'):
                fails.append('E10 the refusal for %s did not name %s: %s'
                             % (rel, root_of, said.strip()[-200:]))
            target = os.path.join(out, root_of.replace('/', os.sep))
            if os.path.isdir(target):
                shutil.rmtree(target)
            elif os.path.exists(target):
                os.remove(target)
        again = os.path.join(work, 'again.zip')
        r = run_export(src, '--zip-tree', out, '--zip', again)
        if r.returncode != 0 or not os.path.isfile(again):
            fails.append('E10 control: a clean exported tree did not zip: %s'
                         % (r.stdout + r.stderr)[-300:])
        elif sorted(_zip_names(again)) != sorted(names):
            fails.append('E10 control: re-zipping the clean tree changed the entry list')
        if os.path.isfile(again) and run_export(src, '--zip-tree', out, '--zip',
                                                again).returncode == 0:
            fails.append('E10 --zip overwrote an existing zip')
    finally:
        shutil.rmtree(work, ignore_errors=True)


def prove_fixture_workshop_names(fails):
    """E12: `.claude` under tests/fixtures/ ships in every path; elsewhere, at any depth, never."""
    work = tempfile.mkdtemp(prefix='export-fixture-')
    fixture = 'tests/fixtures/ai/positive/.claude/skills/s/SKILL.md'
    nested = 'docs/deep/.claude/settings.json'
    try:
        src = make_source(work, DENY_TEXT)
        _write(os.path.join(src, fixture.replace('/', os.sep)), 'a skill\n')
        _write(os.path.join(src, nested.replace('/', os.sep)), '{}\n')
        _git(['add', '-A'], src)
        _git(['commit', '-qm', 'fixture'], src)
        out = os.path.join(work, 'copy')
        zp = os.path.join(work, 'copy.zip')
        p = run_export(src, '--out', out, '--profile', RECIPIENT, '--zip', zp)
        if p.returncode != 0 or not os.path.isfile(zp):
            fails.append('E12 the full export with --zip failed (exit %d): %s'
                         % (p.returncode, (p.stdout + p.stderr)[-400:]))
            return
        if not os.path.isfile(os.path.join(out, fixture.replace('/', os.sep))):
            fails.append('E12 the full export dropped the fixture %s' % fixture)
        if os.path.exists(os.path.join(out, nested.replace('/', os.sep))):
            fails.append('E12 the full export shipped the nested %s' % nested)
        names = _zip_names(zp)
        if 'copy/' + fixture not in names:
            fails.append('E12 the zip does not hold the fixture %s' % fixture)
        if any('/.claude/' in n and not n.startswith('copy/tests/fixtures/') for n in names):
            fails.append('E12 the zip holds a .claude folder outside tests/fixtures/')
        again = os.path.join(work, 'again.zip')
        r = run_export(src, '--zip-tree', out, '--zip', again)
        if r.returncode != 0:
            fails.append('E12 --zip-tree refused a tree whose only .claude is a fixture: %s'
                         % (r.stdout + r.stderr)[-300:])
        stray = os.path.join(out, nested.replace('/', os.sep))
        os.makedirs(os.path.dirname(stray), exist_ok=True)
        _write(stray, '{}\n')
        bad = os.path.join(work, 'bad.zip')
        q = run_export(src, '--zip-tree', out, '--zip', bad)
        if q.returncode == 0 or os.path.exists(bad):
            fails.append('E12 --zip-tree packed a tree holding the nested %s' % nested)
        shutil.rmtree(os.path.join(out, 'docs', 'deep', '.claude'))
        # The incremental agrees with the full export, both ways: both files change in the
        # source, so both are in its diff; the fixture arrives, the nested one never does.
        _write(os.path.join(src, fixture.replace('/', os.sep)), 'a skill, changed\n')
        _write(os.path.join(src, nested.replace('/', os.sep)), '{"changed": true}\n')
        _git(['commit', '-qam', 'change'], src)
        p = run_export(src, '--into', out, '--profile', RECIPIENT, '--apply')
        if p.returncode != 0:
            fails.append('E12 the incremental failed: %s' % (p.stdout + p.stderr)[-400:])
            return
        fp = os.path.join(out, fixture.replace('/', os.sep))
        if not os.path.isfile(fp) or 'changed' not in open(fp, encoding='utf-8').read():
            fails.append('E12 the incremental did not deliver the changed fixture %s' % fixture)
        if os.path.exists(os.path.join(out, nested.replace('/', os.sep))):
            fails.append('E12 the incremental shipped the nested %s' % nested)
    finally:
        shutil.rmtree(work, ignore_errors=True)


MUST_SHIP = ('.github/workflows/reusable-security.yml',
             '.github/workflows/reusable-ticket-reconcile.yml',
             'scripts/export_for_adoption.py',
             'tests/prove_export_scope.py',
             # E12: the AI-agent inventory's positive fixture, a `.claude` folder by design.
             'tests/fixtures/ai_artifacts/positive/.claude/skills/release/SKILL.md',
             # KDEC-072: START_HERE_KIT.md tells the work side to classify its fixture alerts with these.
             'tests/negative-test-manifest.json', 'scripts/fixture_seeds.py',
             # E13: the public release's security policy and contribution terms ship in either state.
             'SECURITY.md', 'CONTRIBUTING.md', 'docs/THIRD_PARTY_TOOLS.md')
# E13 (amended 2026-12-03): the licence files ship only when licence publication is GRANTED.
LICENSE_FILES = ('LICENSE', 'NOTICE')
LICENSE_SWITCH = os.path.join('scripts', 'export-license.json')
HELD_RESERVATION = 'No license is granted for this repository yet, and all rights are reserved.'
HELD_CONTRIBUTIONS = 'Contributions are not being accepted until a license is published.'
# A licence claim, or a link to a licence file, that must not survive in a HELD copy.
HELD_FORBIDDEN = ('inbound = outbound', 'Licensed under the Apache', 'licensed under the [Apache',
                  'kit-authored and Apache-2.0', 'Developer Certificate of Origin')
DEAD_LICENSE_LINK = re.compile(r'\]\((?:\.\./)*(?:LICENSE|NOTICE)\)')


def license_state(root):
    """-> 'HELD' / 'GRANTED' as the switch at `root` records it, or None when it cannot be read."""
    try:
        return json.load(open(os.path.join(root, LICENSE_SWITCH), encoding='utf-8')).get('license_publication')
    except (OSError, ValueError, AttributeError):
        return None

# E13 THE PUBLIC COPY CARRIES ITS LICENCE (owner, 2026-12-02: Apache License 2.0). The canonical
# text of https://www.apache.org/licenses/LICENSE-2.0.txt, byte for byte (sha256 checked against a
# second published copy when it was added); .gitattributes keeps its line endings LF on every checkout.
APACHE_2_0_SHA256 = 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30'
# Never the account handle: export-deny.txt marks it never-liftable, so a NOTICE naming it would refuse
# every export (Apache-2.0 eligibility audit 2026-12-02, F-01).
NOTICE_COPYRIGHT = 'Copyright 2026 The Secure CI/CD Kit Authors'
# Each document links the others by these relative paths; a link that the copy cannot resolve is a
# dead link on the public repository's front page.
RELEASE_LINKS = {'README.md': ('LICENSE', 'NOTICE', 'SECURITY.md', 'CONTRIBUTING.md',
                               'docs/THIRD_PARTY_TOOLS.md'),
                 'CONTRIBUTING.md': ('LICENSE', 'NOTICE', 'SECURITY.md')}


def prove_held_files(out, fails):
    """E13 HELD: no LICENSE, no NOTICE, the reservation stated, no licence claim or dead licence link."""
    for rel in LICENSE_FILES:
        if os.path.exists(os.path.join(out, rel)):
            fails.append('E13 HELD: the copy carries %s while licence publication is held' % rel)
    readme = os.path.join(out, 'README.md')
    if not os.path.isfile(readme) or HELD_RESERVATION not in open(readme, encoding='utf-8').read():
        fails.append('E13 HELD: README does not state the reservation %r' % HELD_RESERVATION)
    contrib = os.path.join(out, 'CONTRIBUTING.md')
    if not os.path.isfile(contrib) or HELD_CONTRIBUTIONS not in open(contrib, encoding='utf-8').read():
        fails.append('E13 HELD: CONTRIBUTING does not say %r' % HELD_CONTRIBUTIONS)
    for dp, _dn, fns in os.walk(out):
        for fn in fns:
            if not fn.endswith('.md'):
                continue
            path = os.path.join(dp, fn)
            rel = os.path.relpath(path, out).replace(os.sep, '/')
            text = open(path, encoding='utf-8', errors='replace').read()
            if DEAD_LICENSE_LINK.search(text):
                fails.append('E13 HELD: %s links a licence file the copy does not carry' % rel)
            for phrase in HELD_FORBIDDEN:
                if phrase in text:
                    fails.append('E13 HELD: %s still says %r' % (rel, phrase))
    for doc, targets in HELD_LINKS.items():
        path = os.path.join(out, doc)
        text = open(path, encoding='utf-8').read() if os.path.isfile(path) else ''
        for t in targets:
            if '](%s)' % t not in text:
                fails.append('E13 %s does not link %s' % (doc, t))


HELD_LINKS = {'README.md': ('SECURITY.md', 'CONTRIBUTING.md', 'docs/THIRD_PARTY_TOOLS.md'),
              'CONTRIBUTING.md': ('SECURITY.md',)}


def prove_release_files(out, fails, state='GRANTED'):
    """E13: LICENSE is the canonical Apache-2.0 text, NOTICE names the copyright holder, and the
    release documents link one another by paths that exist in the copy. HELD: prove_held_files."""
    import hashlib
    if state == 'HELD':
        prove_held_files(out, fails)
    elif state != 'GRANTED':
        fails.append('E13 licence publication state %r is neither HELD nor GRANTED' % (state,))
        return
    for rel in (LICENSE_FILES if state == 'GRANTED' else ()):
        if not os.path.isfile(os.path.join(out, rel)):
            fails.append('E13 GRANTED: the copy lacks %s' % rel)
    lic = os.path.join(out, 'LICENSE')
    if os.path.isfile(lic):
        got = hashlib.sha256(open(lic, 'rb').read()).hexdigest()
        if got != APACHE_2_0_SHA256:
            fails.append('E13 LICENSE is not the canonical Apache-2.0 text (sha256 %s)' % got)
    notice = os.path.join(out, 'NOTICE')
    if os.path.isfile(notice):
        text = open(notice, encoding='utf-8').read()
        if NOTICE_COPYRIGHT not in text or 'Apache License, Version 2.0' not in text:
            fails.append('E13 NOTICE does not carry %r and the licence name' % NOTICE_COPYRIGHT)
    sec = os.path.join(out, 'SECURITY.md')
    if os.path.isfile(sec):
        text = open(sec, encoding='utf-8').read()
        if 'Report a vulnerability' not in text or 'Safe harbor' not in text:
            fails.append('E13 SECURITY.md lacks the private-reporting route or the safe-harbor section')
        if re.search(r'[\w.+-]+@[\w-]+\.[\w.]+', text):
            fails.append('E13 SECURITY.md names an email address; reports go through GitHub only')
    for doc, targets in (RELEASE_LINKS if state == 'GRANTED' else {}).items():
        path = os.path.join(out, doc)
        if not os.path.isfile(path):
            continue
        text = open(path, encoding='utf-8').read()
        for t in targets:
            if '](%s)' % t not in text:
                fails.append('E13 %s does not link %s' % (doc, t))


def prove_release_files_refuses(fails):
    """E13 negative: a reworded LICENSE, a NOTICE without the copyright line, a SECURITY.md that gives
    an email address, and a README that drops a link are each refused by the same rule."""
    good = tempfile.mkdtemp(prefix='release-files-')
    try:
        for rel in ('LICENSE', 'NOTICE', 'SECURITY.md', 'CONTRIBUTING.md', 'README.md'):
            shutil.copy(os.path.join(ROOT, rel), os.path.join(good, rel))
        os.makedirs(os.path.join(good, 'docs'))
        shutil.copy(os.path.join(ROOT, 'docs', 'THIRD_PARTY_TOOLS.md'), os.path.join(good, 'docs', 'THIRD_PARTY_TOOLS.md'))
        control = []
        prove_release_files(good, control)
        if control:
            fails.append('E13 control: the release files of this tree were refused: %s' % control)
        cases = (('LICENSE', lambda t: t.replace('Version 2.0', 'Version 2.1', 1), 'LICENSE is not'),
                 ('NOTICE', lambda t: t.replace('Copyright', 'Copr.', 1), 'NOTICE does not'),
                 ('SECURITY.md', lambda t: t + '\nOr mail security@example.org.\n', 'email address'),
                 ('README.md', lambda t: t.replace('](SECURITY.md)', '](docs/SECURITY.md)'), 'does not link'))
        for rel, mutate, want in cases:
            path = os.path.join(good, rel)
            orig = open(path, 'rb').read()
            open(path, 'wb').write(mutate(orig.decode('utf-8')).encode('utf-8'))
            got = []
            prove_release_files(good, got)
            if not any(want in g for g in got):
                fails.append('E13 negative: a mutated %s was not refused (%r expected, got %s)'
                             % (rel, want, got))
            open(path, 'wb').write(orig)
    finally:
        shutil.rmtree(good, ignore_errors=True)


# The release documents a licence switch acts on, copied from this tree into the synthetic source.
RELEASE_DOCS = ('LICENSE', 'NOTICE', 'README.md', 'SECURITY.md', 'CONTRIBUTING.md',
                'docs/THIRD_PARTY_TOOLS.md', 'docs/architecture/code-walkthrough/root-and-config.md')


def _switch_source(work, switch):
    """A synthetic source holding this tree's release documents and exporter, with `switch` as its
    scripts/export-license.json (a dict written as JSON, a raw string written as is, None for absent)."""
    src = make_source(work, DENY_TEXT)
    for rel in RELEASE_DOCS:
        dst = os.path.join(src, rel.replace('/', os.sep))
        os.makedirs(os.path.dirname(dst) or src, exist_ok=True)
        shutil.copyfile(os.path.join(ROOT, rel.replace('/', os.sep)), dst)
    path = os.path.join(src, LICENSE_SWITCH)
    if isinstance(switch, dict):
        _write(path, json.dumps(switch, indent=2) + '\n')
    elif isinstance(switch, str):
        _write(path, switch)
    else:
        os.remove(path)
    for args in (['add', '-A'], ['commit', '-qm', 'release documents and licence switch']):
        q = _git(args, src)
        if q.returncode != 0 and 'nothing to commit' not in q.stdout:
            raise RuntimeError('git %s failed: %s' % (args[0], q.stderr[:300]))
    return src


def _real_switch():
    return json.load(open(os.path.join(ROOT, LICENSE_SWITCH), encoding='utf-8'))


def _same(a, b):
    return open(a, 'rb').read().replace(b'\r\n', b'\n') == open(b, 'rb').read().replace(b'\r\n', b'\n')


def prove_license_switch(fails):
    """E13 (amended 2026-12-03): HELD and GRANTED each export as specified, and every unreadable
    switch, unknown value or stale HELD edit refuses with nothing written."""
    try:
        base = _real_switch()
    except (OSError, ValueError) as e:
        fails.append('E13 the licence switch %s cannot be read: %s' % (LICENSE_SWITCH, e))
        return
    for state in ('HELD', 'GRANTED'):
        work = tempfile.mkdtemp(prefix='export-lic-%s-' % state.lower())
        try:
            src = _switch_source(work, dict(base, license_publication=state))
            out = os.path.join(work, 'copy')
            p = run_export(src, '--out', out)
            if p.returncode != 0:
                fails.append('E13 %s: the export refused (exit %d): %s'
                             % (state, p.returncode, (p.stdout + p.stderr)[-500:]))
                continue
            got = []
            prove_release_files(out, got, state)
            fails.extend(got)
            if state == 'GRANTED':
                for rel in RELEASE_DOCS:
                    if not os.path.isfile(os.path.join(out, rel)) or not _same(
                            os.path.join(src, rel), os.path.join(out, rel)):
                        fails.append('E13 GRANTED: %s is not exactly the source file' % rel)
            else:
                # A profile (work-facing) copy is not the public copy: it keeps the private tree's licence.
                pout = os.path.join(work, 'profile-copy')
                q = run_export(src, '--out', pout, '--profile', RECIPIENT)
                if q.returncode != 0:
                    fails.append('E13 HELD: the profile export refused: %s' % (q.stdout + q.stderr)[-400:])
                elif not all(os.path.isfile(os.path.join(pout, r)) and _same(os.path.join(src, r), os.path.join(pout, r))
                             for r in ('LICENSE', 'NOTICE', 'README.md', 'CONTRIBUTING.md')):
                    fails.append('E13 HELD: the profile copy lost or rewrote the licence documents')
                # The held copy's own E13 negatives: each re-introduced licence claim is refused.
                cases = (('LICENSE', lambda d: shutil.copyfile(os.path.join(src, 'LICENSE'), os.path.join(d, 'LICENSE')),
                          'carries LICENSE'),
                         ('README.md', lambda d: _sub(d, 'README.md', HELD_RESERVATION, 'Licensed under the Apache License 2.0.'),
                          'does not state the reservation'),
                         ('CONTRIBUTING.md', lambda d: _sub(d, 'CONTRIBUTING.md', HELD_CONTRIBUTIONS,
                                                            HELD_CONTRIBUTIONS + ' Accepted inbound = outbound.'),
                          'inbound = outbound'),
                         ('docs/THIRD_PARTY_TOOLS.md', lambda d: _sub(d, 'docs/THIRD_PARTY_TOOLS.md', '# Third-party',
                                                                      'See [NOTICE](../NOTICE).\n# Third-party'),
                          'links a licence file'))
                for rel, mutate, want in cases:
                    mut = os.path.join(work, 'mut-' + os.path.basename(rel))
                    shutil.copytree(out, mut)
                    mutate(mut)
                    got = []
                    prove_release_files(mut, got, 'HELD')
                    if not any(want in g for g in got):
                        fails.append('E13 HELD negative: a copy with a changed %s was not refused (%r expected, got %s)'
                                     % (rel, want, got[:3]))
                prove_held_incremental(fails, src, out)
        finally:
            shutil.rmtree(work, ignore_errors=True)
    # FAIL CLOSED: each of these refuses and writes nothing.
    stale = dict(base, license_publication='HELD')
    stale['held_edits'] = [dict(e) for e in base.get('held_edits', [])]
    if stale['held_edits']:
        stale['held_edits'][0]['find'] = 'zzq text the source does not hold'
    refusals = (('the switch file is absent', None),
                ('the switch file is not JSON', 'license_publication: HELD\n'),
                ('the key is missing', {k: v for k, v in base.items() if k != 'license_publication'}),
                ('the value is lower case', dict(base, license_publication='granted')),
                ('the value is unknown', dict(base, license_publication='PENDING')),
                ('the value is empty', dict(base, license_publication='')),
                ('a HELD edit no longer matches the source', stale))
    for label, switch in refusals:
        work = tempfile.mkdtemp(prefix='export-lic-refuse-')
        try:
            src = _switch_source(work, switch)
            out = os.path.join(work, 'copy')
            p = run_export(src, '--out', out)
            if p.returncode == 0 or os.path.exists(out):
                fails.append('E13 FAIL CLOSED: the export ran when %s (exit %d, copy written: %s)'
                             % (label, p.returncode, os.path.exists(out)))
            elif 'licen' not in (p.stdout + p.stderr).lower():
                fails.append('E13 FAIL CLOSED: the refusal when %s does not name the licence switch: %s'
                             % (label, (p.stdout + p.stderr)[-300:]))
        finally:
            shutil.rmtree(work, ignore_errors=True)


def _sub(root, rel, old, new):
    path = os.path.join(root, rel.replace('/', os.sep))
    text = open(path, encoding='utf-8').read()
    open(path, 'w', encoding='utf-8', newline='').write(text.replace(old, new, 1))


def prove_held_incremental(fails, src, out):
    """E13 HELD incremental: a changed README arrives in its held form, LICENSE and NOTICE never arrive,
    and a destination already holding a licence file is refused."""
    _sub(src, 'README.md', '## License', '## License\n\nA line added after the first export.\n')
    with open(os.path.join(src, 'NOTICE'), 'a', encoding='utf-8', newline='\n') as f:
        f.write('\nAn attribution added after the first export.\n')
    for args in (['add', '-A'], ['commit', '-qm', 'later change']):
        _git(args, src)
    p = run_export(src, '--into', out, '--apply')
    if p.returncode != 0:
        fails.append('E13 HELD incremental refused (exit %d): %s' % (p.returncode, (p.stdout + p.stderr)[-400:]))
        return
    got = []
    prove_held_files(out, got)
    fails.extend('incremental: ' + g for g in got)
    readme = open(os.path.join(out, 'README.md'), encoding='utf-8').read()
    if 'A line added after the first export.' not in readme:
        fails.append('E13 HELD incremental: the README change did not arrive')
    wm = json.load(open(os.path.join(out, WATERMARK), encoding='utf-8'))
    if any(r in wm.get('files', {}) for r in LICENSE_FILES):
        fails.append('E13 HELD incremental: the watermark records a licence file as shipped')
    import hashlib
    rec = wm.get('files', {}).get('README.md')
    if rec != hashlib.sha256(open(os.path.join(out, 'README.md'), 'rb').read()).hexdigest():
        fails.append('E13 HELD incremental: the watermark does not record README as it was shipped (held form)')
    # A destination that already holds a licence file is refused, not silently kept publishing it.
    shutil.copyfile(os.path.join(src, 'LICENSE'), os.path.join(out, 'LICENSE'))
    with open(os.path.join(src, 'SECURITY.md'), 'a', encoding='utf-8', newline='\n') as f:
        f.write('\nA later line.\n')
    for args in (['add', '-A'], ['commit', '-qm', 'another change']):
        _git(args, src)
    q = run_export(src, '--into', out, '--apply')
    if q.returncode == 0 or 'LICENSE' not in (q.stdout + q.stderr):
        fails.append('E13 HELD incremental: a destination holding LICENSE was not refused by name (exit %d)'
                     % q.returncode)


def main():
    work = tempfile.mkdtemp(prefix='export-scope-')
    out = os.path.join(work, 'copy')
    try:
        env = dict(os.environ, PYTHONIOENCODING='utf-8')
        # --allow-dirty: a developer's uncommitted edits must not stop the SCOPE being checked;
        # the watermark it writes lives in a temp directory and is discarded.
        p = subprocess.run([sys.executable, EXPORT, '--out', out, '--allow-dirty'], cwd=ROOT,
                           capture_output=True, text=True, encoding='utf-8', errors='replace',
                           env=env)
        if p.returncode != 0 or not os.path.isdir(out):
            print('FAIL E1: the neutral export did not complete (exit %d):' % p.returncode)
            print((p.stdout + p.stderr)[-2500:])
            return 1
        shipped = []
        for dp, _dn, fns in os.walk(out):
            for fn in fns:
                shipped.append(os.path.relpath(os.path.join(dp, fn), out).replace(os.sep, '/'))
        fails = []
        for rel in shipped:
            if rel.startswith(NEVER_SHIPPED_TREES) or rel in NEVER_SHIPPED_FILES:
                fails.append('E2 shipped %s' % rel)
        for rel in MUST_SHIP:
            if rel not in shipped:
                fails.append('E3 did not ship %s' % rel)
        print('exported %d file(s)' % len(shipped))
        # E9 THE COPY PASSES ITS OWN SELF-TEST CHECKS. The first public PR of Release 2 failed
        # twice in "Normalizer drift": the generated capability inventory named the internal
        # consumer-path workflow the export withholds, and a tool only that workflow runs then
        # looked unwired to the proof census. Run both against the exported tree, as shipped.
        inv = os.path.join(out, 'docs', 'assurance', 'CAPABILITY_INVENTORY_GENERATED.csv')
        before = open(inv, 'rb').read() if os.path.isfile(inv) else None
        subprocess.run([sys.executable, os.path.join(out, 'tests', 'capability_inventory.py')],
                       cwd=out, capture_output=True, text=True, env=env)
        after = open(inv, 'rb').read() if os.path.isfile(inv) else None
        if before is None or before.replace(b'\r\n', b'\n') != (after or b'').replace(b'\r\n', b'\n'):
            fails.append('E9 the exported capability inventory is not what the exported tree '
                         'generates: it describes the source, not the copy')
        cov = subprocess.run([sys.executable, os.path.join(out, 'tests', 'check_selftest_coverage.py')],
                             cwd=out, capture_output=True, text=True, encoding='utf-8',
                             errors='replace', env=env)
        if cov.returncode != 0:
            fails.append('E9 the exported tree fails its own proof census: %s'
                         % ' | '.join(l for l in cov.stdout.splitlines() if 'FAIL' in l)[:400])
        # The deny list never ships (E2), so in a copy the controls that guard the SOURCE have
        # nothing to read. Each must say so by name -- not fail the copy's self-test (third
        # failure of the first public Release 2 PR), and not pretend to have checked anything.
        # check_context_current.py joined 2026-10-22: the export ships no .context (E2), and once
        # the sweep refused any exit 1 the copy's self-test went red on it (public run 39840692734).
        # prove_register_mitigations.py joined 2026-11-06 (public run 42317591967, tree-clean): it read
        # the registers under .context/, which the copy never carries.
        for tool in ('check_export_safety.py', 'prove_deny_samples.py', 'prove_export_scope.py',
                     'check_context_current.py', 'prove_register_mitigations.py'):
            q = subprocess.run([sys.executable, os.path.join(out, 'tests', tool)], cwd=out,
                               capture_output=True, text=True, encoding='utf-8', errors='replace',
                               env=env)
            said = q.stdout + q.stderr
            if q.returncode != 0 or 'SOURCE-ONLY CONTROL' not in said:
                fails.append('E9 in the exported copy tests/%s exited %d without naming itself a '
                             'source-only control: %s' % (tool, q.returncode, said.strip()[-200:]))
        # scripts/check_register_mitigations.py joined 2026-11-06: self-test runs it under bash -e, and in
        # the copy it answered UNKNOWN (exit 2) for the registers under .context/, which the copy never carries.
        q = subprocess.run([sys.executable, os.path.join(out, 'scripts', 'check_register_mitigations.py')],
                           cwd=out, capture_output=True, text=True, encoding='utf-8', errors='replace', env=env)
        if q.returncode != 0 or 'SOURCE-ONLY CONTROL' not in (q.stdout + q.stderr):
            fails.append('E9 in the exported copy scripts/check_register_mitigations.py exited %d without naming '
                         'itself a source-only control: %s' % (q.returncode, (q.stdout + q.stderr).strip()[-200:]))
        # The proofs that READ the withheld consumer-path workflow must still pass in the copy
        # (each says SOURCE-ONLY for the part it cannot check). prove_job_token_named.py T9 copied
        # the kit's file from the tree under proof and crashed in the exported copy: the Release 4
        # candidate's "Normalizer drift" (public run 41885418827) went red on it. prove_dispatch_correlation.py
        # joined 2026-11-06: it crashed the same way in the Release 5 candidate (public run 42317591967).
        for tool in ('prove_job_token_named.py', 'prove_consumer_path_preflight.py',
                     'prove_dispatch_correlation.py'):
            q = subprocess.run([sys.executable, os.path.join(out, 'tests', tool)], cwd=out,
                               capture_output=True, text=True, encoding='utf-8', errors='replace',
                               env=env)
            if q.returncode == 1 or 'Traceback' in (q.stdout + q.stderr):
                fails.append('E9 in the exported copy tests/%s exited %d: %s'
                             % (tool, q.returncode, (q.stdout + q.stderr).strip()[-300:]))
        state = license_state(ROOT)
        if state not in ('HELD', 'GRANTED'):
            fails.append('E13 %s records licence publication %r: neither HELD nor GRANTED' % (LICENSE_SWITCH, state))
        for rel in LICENSE_FILES:
            if state == 'GRANTED' and rel not in shipped:
                fails.append('E3 did not ship %s (licence publication GRANTED)' % rel)
        prove_release_files(out, fails, state)
        prove_release_files_refuses(fails)
        try:
            prove_license_switch(fails)
            prove_no_deny_list_refuses(fails)
            prove_profile_bound(fails)
            prove_excluded_path(fails)
            prove_untracked_not_kit(fails)
            prove_zip_refuses_leftovers(fails)
            prove_fixture_workshop_names(fails)
            prove_host_profile_ships_preflight(fails)
            prove_real_host_copy(fails, env)
        except RuntimeError as e:
            print('UNKNOWN: the synthetic source could not be built: %s' % e)
            return 2
        if fails:
            for f in fails[:40]:
                print('FAIL ' + f)
            if len(fails) > 40:
                print('... %d more' % (len(fails) - 40))
            return 1
        print('PASS: the neutral export completes, ships the kit, and ships no continuity record,')
        print('      no overlay, no export profile, no deny list and no internal test workflow;')
        print('      no deny list is a refusal; the profile is bound to the destination; a kit host')
        print('      profile receives the consumer-path pre-flight (INCLUDE_PATH), and only it.')
        print('      (E11, E12); and licence publication is a fail-closed switch: HELD ships no LICENSE or')
        print('      NOTICE and states the reservation, GRANTED ships canonical Apache-2.0 and NOTICE (E13).')
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)



# SOURCE-ONLY CONTROL (2026-10-21). This control guards the SOURCE before anything leaves it. A
# neutral export never carries the deny list (tests/prove_export_scope.py E2), so in an exported
# copy -- recognised by its export watermark AND the list's absence -- there is nothing for it to
# read. It says so by name and does not fail the copy's own self-test; the source's gate checked
# this tree at export, at the commit the watermark records. An explicit list or a self-test run
# still runs normally. tests/prove_export_scope.py E9.
def _exported_copy_without_list(root, argv):
    if any(a.startswith('--deny') or a == '--self-test' for a in argv[1:]) or len(
            [a for a in argv[1:] if not a.startswith('-')]) > 0:
        return False
    wm = os.path.join(root, '.neutral-export-watermark.json')
    return os.path.isfile(wm) and not os.path.isfile(os.path.join(root, 'scripts',
                                                                  'export-deny.txt'))


def _say_source_only(name):
    print('SOURCE-ONLY CONTROL: %s guards the source repository before export. This is an '
          'exported copy (.neutral-export-watermark.json present) and, by design, carries no '
          'scripts/export-deny.txt, so there is nothing here for it to check; the source ran it '
          'at the commit the watermark records. Nothing was checked here, and nothing passed.'
          % name)
    return 0

if __name__ == '__main__':
    if _exported_copy_without_list(ROOT, sys.argv):
        sys.exit(_say_source_only('prove_export_scope.py'))
    sys.exit(main())
