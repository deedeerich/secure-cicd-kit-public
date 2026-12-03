#!/usr/bin/env python3
"""The seeded JavaScript / TypeScript corpus behind the Node rows of version_support (D-VF-4).

WHY THIS EXISTS (consumer adoption, 2026-12-02)

    A Node 24.17.0 consumer (run 46971430521) was capped PARTIAL by version fitness:
    sast-semgrep/node and code-quality/eslint were UNVERIFIED rows (VERSION_SUPPORT_UNDETERMINED for
    every target) and codeql/node read the documented "ECMAScript 2022 or lower" against the
    repository's tsconfig target ES2023 (VERSION_UNSUPPORTED). An UNVERIFIED row is never capable
    (KDEC-010) and the honest way to fill one is a seeded corpus (PIPELINE_ORDERING section 3.1;
    the PHP and Terraform corpora are the template). This is that corpus for JavaScript and
    TypeScript.

TWO AXES, ONE CORPUS

    The resolver compares a Node target two ways, so every family carries both:
      es_year   the ECMAScript edition the construct belongs to -- the codeql/node row compares
                the tsconfig target (syntax_level) against this axis
      node      the oldest MEASURED Node line whose `node --check` accepts the family's module file
                and whose predecessor line rejects it -- the sast-semgrep/node row compares the
                Node runtime version (.nvmrc, engines, volta) against this axis
    A family with es_year None (explicit resource management) has no edition the kit names yet;
    it counts on the Node axis only.

    THE FAMILIES THEMSELVES ARE MEASURED (2026-12-02, Windows x64 release binaries from
    nodejs.org, each sha256-checked against that release's SHASUMS256.txt): `node --check` on the
    .mjs file of every family under 14.21.3, 16.20.2, 18.20.8, 20.20.2, 22.23.5, 24.17.0 and
    26.14.0. NODE_CHECK below is that table; tests/prove_node_corpus.py re-checks it against the
    Node on the machine that runs it (and against every line given in KIT_NODE_LINES).
    The CONTROL is a deliberately unparseable file holding the same seed; every Node rejects it.

    Node 26 added no family: every construct the corpus holds that 26 accepts, 24 accepts too, and
    no syntax first accepted by 26 is known to the kit. A Node line ABOVE the newest family's line
    is therefore NOT claimed -- the ranges stop at 24 until a family measures 26 (risks.md R-49).

VARIANTS

    Each family is written twice: <family>.mjs (JavaScript, module goal) and <family>.ts
    (TypeScript). A family is read only when BOTH are read. .mts and .cts are deliberately NOT
    variants: Semgrep 1.178.0 does not examine them at all (measured 2026-12-02: absent from
    paths.scanned, no error) -- recorded in risks.md R-49, not hidden in a variant here.

THE SEED

    eval() of process input, AFTER the constructs, so a parser that gives up at a construct never
    reaches it. Semgrep and CodeQL are held to it with a LOCAL rule/query (no registry ruleset:
    the question is whether the PARSER read the file); ESLint with its core rule no-eval.

TEST-ONLY INPUT (KDEC-011)
    The corpus is DATA in this module, written to a temporary directory only when a probe runs.
    No .js/.ts file is committed by it (tests/prove_node_corpus.py holds that).
"""
import os

SEED = '''
// corpus seed: process input reaches eval (deliberate)
eval(process.env.CORPUS_INPUT);
'''

RULE_ID = 'corpus-node-seed'
RULE = '''rules:
  - id: corpus-node-seed
    languages: [javascript, typescript]
    severity: ERROR
    message: corpus seed reached eval()
    pattern: eval(...)
'''

# CodeQL: a query, not a rule. Every eval call the extractor put in the database.
QUERY = '''/**
 * @name Corpus seed
 * @kind problem
 * @problem.severity error
 * @id js/corpus-node-seed
 */
import javascript

from CallExpr c
where c.getCalleeName() = "eval"
select c, "corpus seed reached eval()"
'''

CONTROL = 'control-unparseable'
VARIANTS = ('.mjs', '.ts')

# Measured Node lines, oldest first (see the module docstring).
NODE_LINES = ['14', '16', '18', '20', '22', '24', '26']

# (family, es_year, node line, construct, body). Ordered by ES edition.
FAMILIES = [
    ('ES2020', 2020, '14', 'optional chaining; nullish coalescing; BigInt; import.meta', r'''
const o = { a: { b: 1 } };
const v = o?.a?.b ?? 0;
const big = 10n ** 3n;
export const meta = [import.meta.url, v, big];
'''),
    ('ES2021', 2021, '16', 'logical assignment; numeric separators', r'''
let x = null;
x ??= 1;
x ||= 2;
x &&= 3;
export const million = 1_000_000 + x;
'''),
    ('ES2022', 2022, '16', 'class fields; private methods; static blocks; ergonomic brand checks; top-level await', r'''
export class C {
  #p = 1;
  static s = 2;
  static { C.t = 3; }
  #m() { return this.#p; }
  has(o) { return #p in o; }
}
await Promise.resolve(new C().has({}));
'''),
    ('ES2023', 2023, '14', 'hashbang grammar', None),   # body built below: the hashbang must be line 1
    ('ES2024', 2024, '20', 'RegExp v flag (set notation)', r'''
const re = /[\p{L}--[a-z]]/v;
export const ok = re.test("A");
'''),
    ('ES2025', 2025, '24', 'import attributes; RegExp modifiers; duplicate named capture groups', r'''
import data from "./data.json" with { type: "json" };
const ci = /(?i:a)b/;
const dup = /(?<y>\d{4})-x|x-(?<y>\d{4})/;
export { data, ci, dup };
'''),
    ('ERM', None, '24', 'explicit resource management: using and await using', r'''
function res() { return { [Symbol.dispose]() {} }; }
export async function f() {
  using r = res();
  await using a = { async [Symbol.asyncDispose]() {} };
  return [r, a];
}
'''),
]

HASHBANG = '#!/usr/bin/env node\n'
ES2023_BODY = r'''
const arr = [3, 1, 2];
export const last = arr.findLast((n) => n > 1);
'''

# node --check on the .mjs variant, measured 2026-12-02 (see the docstring). True = accepted.
NODE_CHECK = {
    'ES2020': {'14': True, '16': True, '18': True, '20': True, '22': True, '24': True, '26': True},
    'ES2021': {'14': False, '16': True, '18': True, '20': True, '22': True, '24': True, '26': True},
    'ES2022': {'14': False, '16': True, '18': True, '20': True, '22': True, '24': True, '26': True},
    'ES2023': {'14': True, '16': True, '18': True, '20': True, '22': True, '24': True, '26': True},
    'ES2024': {'14': False, '16': False, '18': False, '20': True, '22': True, '24': True, '26': True},
    'ES2025': {'14': False, '16': False, '18': False, '20': False, '22': False, '24': True, '26': True},
    'ERM': {'14': False, '16': False, '18': False, '20': False, '22': False, '24': True, '26': True},
    CONTROL: {'14': False, '16': False, '18': False, '20': False, '22': False, '24': False, '26': False},
}


def family_names():
    return [f[0] for f in FAMILIES]


def family(name):
    for f in FAMILIES:
        if f[0] == name:
            return f
    raise KeyError(name)


def source(name):
    """-> the module text of a family (or the control), seed after the constructs."""
    if name == CONTROL:
        return 'const = = ;;; function (( {\n' + SEED
    if name == 'ES2023':
        return HASHBANG + ES2023_BODY + SEED
    return family(name)[4].lstrip('\n') + SEED


def file_name(name, variant):
    # Distinct stems: CodeQL's JavaScript extractor SKIPS a .js/.mjs file whose stem matches a .ts
    # file beside it, as that file's compiled output (measured 2026-12-02: es2020.mjs next to
    # es2020.ts was never extracted -- silently). The variants must not shadow each other.
    return '%s-%s%s' % (name.lower(), variant.lstrip('.'), variant)


def materialise(base, names=None):
    """Write every family (and the control) in both variants under `base`.
    -> ({(name, variant): path}, rule path, query path)."""
    os.makedirs(base, exist_ok=True)
    files = {}
    for name in (names or family_names()) + [CONTROL]:
        for var in VARIANTS:
            p = os.path.join(base, file_name(name, var))
            with open(p, 'w', encoding='utf-8', newline='\n') as f:
                f.write(source(name))
            files[(name, var)] = p
    with open(os.path.join(base, 'data.json'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('{}\n')
    rule = os.path.join(os.path.dirname(base.rstrip('/\\')) or base, 'corpus-rule.yml')
    with open(rule, 'w', encoding='utf-8', newline='\n') as f:
        f.write(RULE)
    query = os.path.join(os.path.dirname(base.rstrip('/\\')) or base, 'corpus-seed.ql')
    with open(query, 'w', encoding='utf-8', newline='\n') as f:
        f.write(QUERY)
    return files, rule, query
