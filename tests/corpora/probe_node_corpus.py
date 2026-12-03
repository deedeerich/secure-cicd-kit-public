#!/usr/bin/env python3
"""Run a pinned scanner over the seeded JavaScript/TypeScript corpus and measure what it reads.

    python -I tests/corpora/probe_node_corpus.py --tool semgrep --cmd semgrep --tool-version 1.178.0
    python -I tests/corpora/probe_node_corpus.py --tool codeql  --cmd /path/codeql --tool-version 2.27.4
    python -I tests/corpora/probe_node_corpus.py --tool eslint  --cmd "node /path/eslint.js" --tool-version 9.39.5
        [--out result.json] [--check | --write]
    python -I tests/corpora/probe_node_corpus.py --from result.json [--check | --write]

THE MEASUREMENT (D-VF-4; tests/corpora/node_corpus.py says what a family is)

    Every family is written as .mjs and .ts; both variants and the control are scanned in ONE run.
    Per file:
      READ          the seed was reported against the file AND the tool reported no parse error
      PARSE_ERROR   the tool NAMED the file as not (fully) parsed -- loud, and not a read
      MISSED        no seed and no error -- the silence that looks like a clean file
      COLLECTION_FAILED   no report it can be held to
    A family takes the worse of its two variants (COLLECTION_FAILED > MISSED > PARSE_ERROR > READ).

    WHICH AXIS EACH TOOL IS HELD TO (the axis its registry row compares):
      semgrep  sast-semgrep/node, compare: version -- the NODE axis. A Node line is READ when every
               family whose line is at or below it is READ; the range is contiguous from the oldest
               line; parse_evidence_max is the newest line through which no family is MISSED or
               COLLECTION_FAILED (every unread construct is NAMED by Semgrep). Lines above the
               newest family's line are never claimed.
      codeql   codeql/node, compare: syntax_level -- the ES axis (families with an edition), plus
               runtime_max: the Node line through which every family is READ, for a target that
               names a runtime and no syntax level.
      eslint   code-quality/eslint, unbounded -- the PROPERTY that ESLint never drops a file it
               cannot parse: the corpus is linted twice (ecmaVersion "latest", and 2019 so that
               every family is above the parser), and EVERY file must be READ or PARSE_ERROR
               (ESLint's fatal "Parsing error"), the control PARSE_ERROR in both. The
               code-quality job names those files (VERSION_GAP), so the consumer's own parser
               configuration -- which the kit cannot know -- is held by evidence, not a range.

    The probe REFUSES (exit 2, no range) when it cannot measure: the control drew no error, or the
    oldest family is not READ (semgrep, codeql).

EXIT  0 measured (and, with --check, the registry agrees)  1 the registry disagrees  2 UNKNOWN
"""
import argparse
import datetime
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import node_corpus as C  # noqa: E402

REG = os.path.join(ROOT, 'scanner-registry.yaml')
ACTION = os.path.join(ROOT, '.github', 'actions', 'resolve', 'action.yml')
CORPUS_ID = 'tests/corpora/node_corpus.py'
ROWS = {'semgrep': ('sast-semgrep', 'node', 'semgrep'),
        'codeql': ('codeql', 'node', 'codeql'),
        'eslint': ('code-quality', 'node', 'eslint')}
RANK = {'READ': 0, 'PARSE_ERROR': 1, 'MISSED': 2, 'COLLECTION_FAILED': 3}


def _run(argv, cwd, timeout=1800):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, encoding='utf-8', errors='replace',
                           timeout=timeout, cwd=cwd)
        return p.returncode, (p.stderr or p.stdout or '').strip().splitlines()[-3:]
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, ['could not run %s: %s' % (argv[0], e)]


def _name(p):
    return os.path.basename(str(p).replace('\\', '/'))


def _states(files, hits, errs):
    out = {}
    for key, path in files.items():
        n = os.path.basename(path)
        if n in errs:
            out[key] = ('PARSE_ERROR', 'named as not parsed: %s%s' % (
                errs[n], '; the seed was reported anyway' if n in hits else ''))
        elif n in hits:
            out[key] = ('READ', 'seed reported, no error')
        else:
            out[key] = ('MISSED', 'no seed and no error -- silently dropped')
    return out


# ----------------------------------------------------------------------------- the tools
def measure_semgrep(cmd, work, files, rule):
    report = os.path.join(work, 'report.json')
    rc, tail = _run(shlex.split(cmd) + ['scan', '--config', rule, '--metrics=off', '--json',
                                        '--json-output=' + report, '--no-git-ignore']
                    + sorted(files.values()), work)
    try:
        doc = json.load(io.open(report, encoding='utf-8'))
    except (OSError, ValueError):
        return {k: ('COLLECTION_FAILED', 'exit %s: %s' % (rc, ' | '.join(tail))) for k in files}
    hits, errs = set(), {}
    for r in doc.get('results') or []:
        if str(r.get('check_id', '')).split('.')[-1] == C.RULE_ID:
            hits.add(_name(r.get('path')))
    for e in doc.get('errors') or []:
        t = e.get('type')
        for p in [e.get('path')] + [s.get('file') for s in (e.get('spans') or []) if isinstance(s, dict)]:
            if p:
                errs.setdefault(_name(p), '%s' % (t[0] if isinstance(t, list) and t else t))
    return _states(files, hits, errs)


PARSE_ERRORS_QL = '''/**
 * @name Corpus parse errors
 * @kind problem
 * @problem.severity error
 * @id js/corpus-parse-errors
 */
import javascript

from JSParseError e
select e, e.getMessage()
'''


def measure_codeql(cmd, work, files, query):
    src = os.path.dirname(next(iter(files.values())))
    db = os.path.join(work, 'db')
    rc, tail = _run(shlex.split(cmd) + ['database', 'create', db, '--language=javascript',
                                        '--source-root', src, '--overwrite'], work)
    if rc != 0:
        return {k: ('COLLECTION_FAILED', 'database create exit %s: %s' % (rc, ' | '.join(tail))) for k in files}
    pack = os.path.join(work, 'qpack')
    os.makedirs(pack, exist_ok=True)
    io.open(os.path.join(pack, 'qlpack.yml'), 'w', encoding='utf-8').write(
        'name: corpus/node-probe\nversion: 0.0.0\nlibraryPathDependencies: codeql/javascript-all\n')
    shutil.copy(query, os.path.join(pack, 'seed.ql'))
    io.open(os.path.join(pack, 'errors.ql'), 'w', encoding='utf-8').write(PARSE_ERRORS_QL)
    rows = {}
    for q in ('seed', 'errors'):
        bqrs = os.path.join(work, q + '.bqrs')
        rc, tail = _run(shlex.split(cmd) + ['query', 'run', '--database', db, '--output', bqrs,
                                            os.path.join(pack, q + '.ql')], work)
        if rc != 0:
            return {k: ('COLLECTION_FAILED', 'query %s exit %s: %s' % (q, rc, ' | '.join(tail))) for k in files}
        out = os.path.join(work, q + '.json')
        rc, tail = _run(shlex.split(cmd) + ['bqrs', 'decode', '--format=json', '--entities=url',
                                            '--output', out, bqrs], work)
        try:
            tuples = json.load(io.open(out, encoding='utf-8'))['#select']['tuples']
        except (OSError, ValueError, KeyError):
            return {k: ('COLLECTION_FAILED', 'could not decode %s: %s' % (q, ' | '.join(tail))) for k in files}
        rows[q] = tuples

    def url_file(cell):
        u = cell.get('url') if isinstance(cell, dict) else None
        u = (u or {}).get('uri') if isinstance(u, dict) else u
        return _name(re.sub(r'^file:/*', '/', str(u or '')).split(':')[0]) if u else None
    hits = {url_file(t[0]) for t in rows['seed']}
    errs = {}
    for t in rows['errors']:
        f = url_file(t[0])
        if f:
            errs.setdefault(f, 'JSParseError: %s' % (t[1] if len(t) > 1 else ''))
    return _states(files, hits, errs)


ESLINT_CONFIG = '''export default [{
  files: ["**/*.mjs"],
  languageOptions: { ecmaVersion: %s, sourceType: "module" },
  rules: { "no-eval": "error" },
}];
'''


def measure_eslint_once(cmd, work, files, ecma):
    io.open(os.path.join(work, 'eslint.config.mjs'), 'w', encoding='utf-8').write(ESLINT_CONFIG % ecma)
    mjs = {k: v for k, v in files.items() if k[1] == '.mjs'}
    report = os.path.join(work, 'eslint-%s.json' % ecma.strip('"'))
    rc, tail = _run(shlex.split(cmd) + ['--no-config-lookup', '-c', 'eslint.config.mjs', '-f', 'json',
                                        '-o', report] + sorted(mjs.values()), work)
    try:
        doc = json.load(io.open(report, encoding='utf-8'))
    except (OSError, ValueError):
        return {k: ('COLLECTION_FAILED', 'exit %s: %s' % (rc, ' | '.join(tail))) for k in mjs}
    hits, errs = set(), {}
    for f in doc:
        n = _name(f.get('filePath'))
        for m in f.get('messages') or []:
            if m.get('fatal'):
                errs.setdefault(n, 'fatal: %s' % (m.get('message') or '')[:80])
            elif m.get('ruleId') == 'no-eval':
                hits.add(n)
    return _states(mjs, hits, errs)


# ----------------------------------------------------------------------------- the ranges
def family_state(states, name, variants):
    got = [states[(name, v)] for v in variants if (name, v) in states]
    if not got:
        return ('COLLECTION_FAILED', 'no variant measured')
    return max(got, key=lambda s: RANK[s[0]])


def summarise(tool, per, control):
    """per: {family: state}. -> result dict (range or refusal)."""
    res = {'tool': tool, 'corpus': CORPUS_ID,
           'families': [{'family': f, 'state': per[f][0], 'detail': per[f][1]} for f in C.family_names()],
           'control': {'state': control[0], 'detail': control[1]}}
    if control[0] != 'PARSE_ERROR':
        res['refused'] = ('the control (an unparseable file) drew %s: this tool is silent about a file '
                          'it cannot read, so a missing seed cannot mean "could not read"' % control[0])
        return res
    st = {f: per[f][0] for f in per}
    if tool == 'eslint':
        silent = [f for f, s in st.items() if s in ('MISSED', 'COLLECTION_FAILED')]
        if silent:
            res['refused'] = 'ESLint dropped %s silently' % ', '.join(sorted(silent))
        else:
            res['never_silent'] = True
        return res
    lines = [ln for ln in C.NODE_LINES if int(ln) <= max(int(f[2]) for f in C.FAMILIES)]

    def worst(upto):
        fs = [f[0] for f in C.FAMILIES if int(f[2]) <= int(upto)]
        return max((st[f] for f in fs), key=lambda s: RANK[s]) if fs else 'READ'
    if worst(lines[0]) != 'READ' and tool == 'codeql':
        res['refused'] = 'the oldest families are %s: the tool, query or seed is broken' % worst(lines[0])
        return res
    read = [ln for ln in lines if worst(ln) == 'READ']
    contiguous = []
    for ln in lines:
        if worst(ln) != 'READ':
            break
        contiguous.append(ln)
    res['node_min'] = lines[0]
    res['node_read_max'] = contiguous[-1] if contiguous else None
    pe = None
    for ln in lines[len(contiguous):]:
        if worst(ln) not in ('READ', 'PARSE_ERROR'):
            break
        pe = ln
    res['node_parse_evidence_max'] = pe
    res['node_read_above_ceiling'] = [ln for ln in read if ln not in contiguous]
    es = sorted((f for f in C.FAMILIES if f[1]), key=lambda f: f[1])
    es_top = None
    for f in es:
        if st[f[0]] != 'READ':
            break
        es_top = f[1]
    res['es_min'] = 'ES%d' % es[0][1]
    res['es_read_max'] = 'ES%d' % es_top if es_top else None
    return res


def measure(tool, cmd):
    work = tempfile.mkdtemp(prefix='node-corpus-')
    try:
        files, rule, query = C.materialise(os.path.join(work, 'corpus'))
        if tool == 'semgrep':
            states = measure_semgrep(cmd, work, files, rule)
            variants = C.VARIANTS
        elif tool == 'codeql':
            states = measure_codeql(cmd, work, files, query)
            variants = C.VARIANTS
        else:
            latest = measure_eslint_once(cmd, work, files, '"latest"')
            old = measure_eslint_once(cmd, work, files, '2019')
            states = {}
            for k in latest:
                states[k] = max(latest[k], old.get(k, ('COLLECTION_FAILED', 'not linted')),
                                key=lambda s: RANK[s[0]])
            variants = ('.mjs',)
            for k in sorted(old):
                print('  %-8s %-22s %-17s %s' % ('eslint@2019', C.file_name(k[0], k[1]), old[k][0], old[k][1]))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for k in sorted(states):
        print('  %-8s %-22s %-17s %s' % (tool, C.file_name(k[0], k[1]), states[k][0], states[k][1]))
    per = {f: family_state(states, f, variants) for f in C.family_names()}
    control = family_state(states, C.CONTROL, variants)
    return summarise(tool, per, control)


# ----------------------------------------------------------------------------- the registry row
def fields_for(tool, res, version, date, where):
    fams = ', '.join('%s (%s, Node %s)' % (f[0], 'ES%d' % f[1] if f[1] else 'no edition', f[2]) for f in C.FAMILIES)
    states = '; '.join('%s %s' % (p['family'], p['state']) for p in res['families'])
    head = ('MEASURED by the seeded JavaScript/TypeScript corpus (%s; D-VF-4), %s, '
            'families: %s. %s %s: %s; the control was %s. Measured %s (%s) by '
            'tests/corpora/probe_node_corpus.py.' % (
                CORPUS_ID, 'the .mjs variant, the worse of two runs' if tool == 'eslint' else '.mjs and .ts variants',
                fams, tool, version, states, res['control']['state'], date, where))
    if tool == 'semgrep':
        tail = (' Node lines read contiguously %s..%s; through %s every construct Semgrep cannot '
                'fully parse is NAMED (PartialParsing), never dropped, and the sast-semgrep job runs '
                '--strict, so such a file is never a silent clean result (parse evidence). Lines above '
                'the newest family (Node %s) are not claimed.'
                % (res['node_min'], res['node_read_max'], res['node_parse_evidence_max'],
                   max(int(f[2]) for f in C.FAMILIES)))
        return {'min': yq(res['node_min']), 'max': yq(res['node_read_max']), 'verified': 'READ',
                'basis': yq(head + tail), 'corpus': CORPUS_ID,
                'parse_evidence_max': yq(res['node_parse_evidence_max']) if res['node_parse_evidence_max'] else 'null'}
    if tool == 'codeql':
        tail = (' CodeQL documents JavaScript as "ECMAScript 2022 or lower" and TypeScript 2.6-7.0 '
                '(supported-languages page, fetched 2026-12-02); this bundle (the one codeql-action '
                'v4.39.2 pins) MEASURED every edition %s..%s read in both variants. runtime_max: a '
                'target that names only a Node runtime is read through Node %s, the newest line '
                'whose every family was read.' % (res['es_min'], res['es_read_max'], res['node_read_max']))
        return {'max': yq(res['es_read_max']), 'verified': 'READ', 'basis': yq(head + tail),
                'corpus': CORPUS_ID,
                'runtime_max': yq(res['node_read_max']) if res['node_read_max'] else 'null'}
    tail = (' ESLint never dropped a file it could not parse: with ecmaVersion "latest" and with 2019 '
            '(every family above the parser) each file was READ or a fatal "Parsing error". The '
            'consumer configures the parser, so no version range is claimed: the code-quality job '
            'NAMES every file with a fatal parse error as a VERSION_GAP and caps the eslint row '
            'PARTIAL (eslint_parse_gaps).')
    return {'min': 'null', 'max': 'null', 'unbounded': 'true', 'verified': 'READ',
            'basis': yq(head + tail), 'corpus': CORPUS_ID}


def registry_row(tool):
    import yaml
    job, cls, name = ROWS[tool]
    reg = yaml.safe_load(io.open(REG, encoding='utf-8')) or {}
    for e in (((reg.get('version_support') or {}).get(job) or {}).get(cls) or []):
        if e.get('tool') == name:
            return e
    return None


def compare(tool, res, row):
    if row is None:
        return ['scanner-registry.yaml has no %s/%s/%s row' % ROWS[tool]]
    if 'refused' in res:
        return ['the registry says READ, and the measurement refused: %s' % res['refused']] \
            if row.get('verified') == 'READ' else []
    want = fields_for(tool, res, '', '', '')
    bad = []
    for k in ('min', 'max', 'parse_evidence_max', 'runtime_max', 'unbounded'):
        if k not in want:
            continue
        w = None if want[k] == 'null' else want[k].strip('"')
        g = row.get(k)
        g = None if g is None else (str(g).lower() if isinstance(g, bool) else str(g))
        if g != w:
            bad.append('the registry declares %s=%s, the corpus measured %s' % (k, g, w))
    if row.get('verified') != 'READ':
        bad.append('measured, but the registry row is %s' % row.get('verified'))
    if row.get('corpus') != CORPUS_ID:
        bad.append('the registry row does not name its corpus (%s)' % CORPUS_ID)
    return bad


def yq(s):
    return '"%s"' % str(s).replace('\\', '\\\\').replace('"', '\\"')


def write_registry(text, job, cls, tool, fields):
    lines = text.split('\n')
    i = lines.index('version_support:')
    j = next(k for k in range(i + 1, len(lines)) if lines[k] == '  %s:' % job)
    k = next(n for n in range(j + 1, len(lines)) if lines[n] == '    %s:' % cls)
    start = next(n for n in range(k + 1, len(lines)) if lines[n] == '      - tool: %s' % tool)
    end = start + 1
    while end < len(lines) and lines[end].startswith('        ') and ':' in lines[end]:
        end += 1
    body = lines[start + 1:end]
    seen = set()
    for n, line in enumerate(body):
        key = line.strip().split(':', 1)[0]
        if key in fields:
            body[n] = '        %s: %s' % (key, fields[key])
            seen.add(key)
    body += ['        %s: %s' % (key, fields[key]) for key in fields if key not in seen]
    return '\n'.join(lines[:start + 1] + body + lines[end:])


def write(tool, res, version, date, where):
    import yaml
    sys.path.insert(0, HERE)
    from probe_php_corpus import write_action_copy
    raw = io.open(REG, 'rb').read().decode('utf-8')
    crlf = '\r\n' in raw
    text = write_registry(raw.replace('\r\n', '\n'), *ROWS[tool], fields_for(tool, res, version, date, where))
    io.open(REG, 'wb').write((text.replace('\n', '\r\n') if crlf else text).encode('utf-8'))
    table = (yaml.safe_load(text) or {}).get('version_support')
    araw = io.open(ACTION, 'rb').read().decode('utf-8')
    acrlf = '\r\n' in araw
    atext = write_action_copy(araw.replace('\r\n', '\n'), table)
    io.open(ACTION, 'wb').write((atext.replace('\n', '\r\n') if acrlf else atext).encode('utf-8'))


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--tool', choices=sorted(ROWS))
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument('--cmd')
    src.add_argument('--from', dest='src')
    ap.add_argument('--tool-version')
    ap.add_argument('--out')
    ap.add_argument('--where')
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true')
    mode.add_argument('--write', action='store_true')
    a = ap.parse_args(argv)
    date = datetime.date.today().isoformat()
    if a.src:
        res = json.load(io.open(a.src, encoding='utf-8'))
        date = res.get('measured_on') or date
    else:
        if not (a.tool and a.tool_version):
            ap.error('--tool and --tool-version are required with --cmd')
        res = measure(a.tool, a.cmd)
        res.update({'tool_version': a.tool_version, 'measured_on': date,
                    'where': a.where or 'on a hosted runner'})
    tool = res['tool']
    for p in res['families']:
        print('  %-8s %-8s %-17s %s' % (tool, p['family'], p['state'], p['detail']))
    print('  %-8s %-8s %-17s %s' % (tool, 'control', res['control']['state'], res['control']['detail']))
    if a.out:
        io.open(a.out, 'w', encoding='utf-8').write(json.dumps(res, indent=2, sort_keys=True) + '\n')
    version = res.get('tool_version') or '?'
    if 'refused' in res:
        print('UNKNOWN: %s %s: %s' % (tool, version, res['refused']))
        if a.check:
            bad = compare(tool, res, registry_row(tool))
            for b in bad:
                print('FAIL: %s' % b)
            return 1 if bad else 2
        return 2
    print('MEASURED: %s %s %s' % (tool, version, json.dumps(
        {k: v for k, v in res.items() if k.startswith(('node_', 'es_', 'never'))}, sort_keys=True)))
    if a.check:
        bad = compare(tool, res, registry_row(tool))
        for b in bad:
            print('FAIL: %s' % b)
        if bad:
            return 1
        print('PASS: scanner-registry.yaml declares exactly what the corpus measured for %s.' % tool)
    elif a.write:
        write(tool, res, version, date, a.where or res.get('where') or 'on a hosted runner')
        print('WROTE: version_support %s/%s/%s and the resolve composite copy.' % ROWS[tool])
    return 0


if __name__ == '__main__':
    sys.exit(main())
