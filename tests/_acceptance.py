"""Load scripts/acceptance_scope.py for the kit's dated gates (KDEC-076).

The gates that read a dated register (reconcile_validation, check_weakening_record, check_selftest_coverage,
prove_registry_hygiene, prove_proof_census, check_doc_currency) import the module through here. The kit's
scripts/ directory is APPENDED to the path, never put first, so a copy already on the path wins: that is
how tests/prove_acceptance_scope.py runs every gate against a mutated module and requires it to break.
"""
import os
import sys

try:
    import acceptance_scope as A  # noqa: F401
except ImportError:
    sys.path.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scripts'))
    import acceptance_scope as A  # noqa: F401
