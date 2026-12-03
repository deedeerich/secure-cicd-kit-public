#!/usr/bin/env python3
"""The shipped pre-commit config works in a CONSUMER's repository, on any stack.

WHY THIS EXISTS (workbench adoption K6, 2026-12-02)

    A Node 24 consumer copied developer-safety/hooks/.pre-commit-config.yaml as the README says and met
    three things the kit's own tree hides: the gitleaks hook pointed at
    developer-safety/hooks/gitleaks-azure.toml, a path that exists only inside the kit; the pytest
    pre-push hook ran on a repository with no Python and failed; and the hooks were pinned by tag (the
    versions themselves are held by tests/check_tool_pins_single_version.py V7). Hooks are feedback, not
    enforcement -- but a hook that fails on every push for a reason the developer did not cause teaches
    `--no-verify`.

WHAT IT PROVES (static, over the shipped file)
    C1  the gitleaks hook's --config names `.gitleaks.toml` (the repository root, where gitleaks also finds
        it unasked), never a kit-relative path; the README's setup copies the kit's gitleaks config there
    C2  every hook that needs a language toolchain is restricted to that stack's files (`types`, `types_or`
        or `files`), so a repository without that stack skips it: ruff and ruff-format (python), pytest
        (python), terraform_fmt and terraform_validate (terraform), shellcheck (shell)
    C3  no hook is `always_run`, and every local hook with pass_filenames: false is still file-restricted
    C4  the README's setup and docs/adoption/LEAK_GATES.md name the same config path
    C5  no committed detect-secrets baseline (workbench K7): the hook takes no `--baseline .secrets.baseline`
        and the README no longer says `detect-secrets scan > .secrets.baseline`. MEASURED 2026-12-02 with the
        pinned gitleaks 8.21.2 (Windows release zip, sha256 f238c85e... from the release checksums): the kit's
        own config (the CI copy is byte-identical) reports every `hashed_secret` line of a detect-secrets
        1.5.0 baseline as generic-api-key (7 of 7 in a 5-secret sample; 14 in the workbench), so a baseline
        committed as the docs said BLOCKED the kit's own gate. gitleaks 8.21.2 offers no narrower fix: a
        global [[allowlists]] table, [[rules.allowlists]] and [rules.allowlist] on the built-in
        generic-api-key rule were each measured IGNORED (7 findings remained), a global regexTarget=line
        would widen the existing placeholder allowlist to whole lines, and a path allowlist for the file
        would exempt a suppression file wholesale. With a gitleaks binary (GITLEAKS or PATH) the measurement
        is repeated here; the result is printed, the static rule decides.
  MUTANTS (each must be refused)
    M1  --config put back to the kit-relative path          M2  pytest's file restriction removed
    M3  terraform_validate's restriction removed             M4  always_run: true on ruff
    M5  the detect-secrets hook given --baseline .secrets.baseline again

EXIT 0 all hold   1 any does not   2 PyYAML missing
"""
import copy
import io
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CONFIG = os.path.join(ROOT, 'developer-safety', 'hooks', '.pre-commit-config.yaml')
README = os.path.join(ROOT, 'developer-safety', 'README.md')
LEAK = os.path.join(ROOT, 'docs', 'adoption', 'LEAK_GATES.md')
CONSUMER_CONFIG = '.gitleaks.toml'
KIT_CONFIG = 'developer-safety/hooks/gitleaks-azure.toml'

try:
    import yaml
except ImportError:
    print('UNKNOWN: PyYAML not available.')
    sys.exit(2)

# hook id -> the stack whose files must restrict it (a value in types/types_or, or a files regex fragment)
STACK = {'ruff': ('python', r'\.py'), 'ruff-format': ('python', r'\.py'), 'pytest-fast': ('python', r'\.py'),
         'terraform_fmt': ('terraform', r'\.tf'), 'terraform_validate': ('terraform', r'\.tf'),
         'shellcheck': ('shell', r'\.sh')}


def hooks(doc):
    for repo in doc.get('repos') or []:
        for h in repo.get('hooks') or []:
            yield repo.get('repo'), h


def problems(doc, readme, leak):
    bad = []
    seen = set()
    for repo, h in hooks(doc):
        hid = h.get('id')
        seen.add(hid)
        if hid == 'gitleaks':
            args = h.get('args') or []
            cfg = args[args.index('--config') + 1] if '--config' in args and args.index('--config') + 1 < len(args) else None
            if cfg != CONSUMER_CONFIG:
                bad.append('C1 the gitleaks hook reads %r, not %s in the consumer\'s repository' % (cfg, CONSUMER_CONFIG))
        if h.get('always_run'):
            bad.append('C3 %s is always_run: it runs whatever the repository holds' % hid)
        if hid in STACK:
            tag, rx = STACK[hid]
            types = list(h.get('types') or []) + list(h.get('types_or') or [])
            if tag not in types and rx not in str(h.get('files') or ''):
                bad.append('C2 %s is not restricted to %s files (types/types_or/files): it runs on a repository '
                           'without that stack' % (hid, tag))
        elif repo == 'local' and h.get('pass_filenames') is False and not (h.get('types') or h.get('types_or') or h.get('files')):
            bad.append('C3 local hook %s takes no file names and names no files: it runs on every push' % hid)
    for hid in ('gitleaks', 'pytest-fast', 'ruff', 'terraform_validate'):
        if hid not in seen:
            bad.append('C2 hook %s is missing from the config (the proof would hold vacuously)' % hid)
    for name, text in (('developer-safety/README.md', readme), ('docs/adoption/LEAK_GATES.md', leak)):
        if KIT_CONFIG not in text or CONSUMER_CONFIG not in text:
            bad.append('C4 %s does not say to copy %s to %s' % (name, KIT_CONFIG, CONSUMER_CONFIG))
        if re.search(r'detect-secrets\s+scan\s*>\s*\.secrets\.baseline', text):
            bad.append('C5 %s tells consumers to commit a .secrets.baseline, which the kit gitleaks config blocks' % name)
    for _repo, h in hooks(doc):
        if h.get('id') == 'detect-secrets' and '.secrets.baseline' in (h.get('args') or []):
            bad.append('C5 the detect-secrets hook reads a committed .secrets.baseline, which the kit gitleaks config blocks')
    return bad


def measure_baseline():
    """The K7 fact, re-measured when a gitleaks and detect-secrets are at hand. -> text (never decides)."""
    import json
    import subprocess
    import tempfile
    gl = os.environ.get('GITLEAKS') or shutil.which('gitleaks')
    ds = shutil.which('detect-secrets')
    if not gl or not ds or not shutil.which('git'):
        return 'K7 measurement not repeated here (needs gitleaks, detect-secrets and git); the static rule decides'
    d = tempfile.mkdtemp(prefix='k7-')
    try:
        subprocess.run(['git', 'init', '-q', d], check=True)
        src = os.path.join(d, 'cfg.py')
        io.open(src, 'w', encoding='utf-8').write('password = "' + 'hunter2' * 3 + '"\n')
        subprocess.run(['git', '-C', d, 'add', 'cfg.py'], check=True)
        base = subprocess.run([ds, 'scan'], cwd=d, capture_output=True, text=True).stdout
        subprocess.run(['git', '-C', d, 'rm', '-q', '--cached', 'cfg.py'], check=True)
        os.remove(src)
        io.open(os.path.join(d, '.secrets.baseline'), 'w', encoding='utf-8').write(base)
        rep = os.path.join(d, '..', os.path.basename(d) + '.json')
        subprocess.run([gl, 'detect', '--no-git', '--source', d, '--redact', '--config',
                        os.path.join(ROOT, *KIT_CONFIG.split('/')), '--report-format', 'json',
                        '--report-path', rep, '--exit-code', '0'], capture_output=True)
        hits = [f for f in json.load(io.open(rep, encoding='utf-8')) if f.get('File', '').endswith('.secrets.baseline')]
        os.remove(rep)
        return 'K7 re-measured: the kit gitleaks config reports %d finding(s) on a detect-secrets baseline%s' % (
            len(hits), '' if hits else ' -- the fact behind C5 changed; the docs may be revisited')
    except (OSError, ValueError, subprocess.CalledProcessError) as e:
        return 'K7 measurement could not run (%s); the static rule decides' % e
    finally:
        shutil.rmtree(d, ignore_errors=True)


def mutate(doc, hid, fn):
    d = copy.deepcopy(doc)
    for _repo, h in hooks(d):
        if h.get('id') == hid:
            fn(h)
    return d


def main():
    doc = yaml.safe_load(io.open(CONFIG, encoding='utf-8'))
    readme = io.open(README, encoding='utf-8').read()
    leak = io.open(LEAK, encoding='utf-8').read()
    fails = problems(doc, readme, leak)
    for f in fails:
        print('FAIL: ' + f)

    def unrestrict(h):
        for k in ('types', 'types_or', 'files'):
            h.pop(k, None)

    def kit_path(h):
        h['args'] = ['--config', KIT_CONFIG]

    def always(h):
        h['always_run'] = True

    def baseline(h):
        h['args'] = ['--baseline', '.secrets.baseline']

    mutants = [('M1 the kit-relative gitleaks config', mutate(doc, 'gitleaks', kit_path), 'C1'),
               ('M5 the committed baseline put back', mutate(doc, 'detect-secrets', baseline), 'C5'),
               ('M2 pytest unrestricted', mutate(doc, 'pytest-fast', unrestrict), 'C'),
               ('M3 terraform_validate unrestricted', mutate(doc, 'terraform_validate', unrestrict), 'C2'),
               ('M4 always_run on ruff', mutate(doc, 'ruff', always), 'C3')]
    for label, d, code in mutants:
        got = problems(d, readme, leak)
        if not [g for g in got if g.startswith(code) and g not in fails]:
            print('FAIL: %s survived' % label)
            fails.append(label)
    print(measure_baseline())
    if fails:
        print('FAIL: %d problem(s) in the shipped pre-commit config.' % len(fails))
        return 1
    print('PASS: the pre-commit config reads a consumer path, runs each toolchain hook only on its stack; 5 mutants refused.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
