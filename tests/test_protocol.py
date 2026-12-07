import pytest
import desktop.protocol as mod

CASES = [
    ("ptl_scheme_register", (1,)),
    ("ptl_drag_args", (1,)),
    ("ptl_quote_path", (1,)),
    ("ptl_single_forward", (1,)),
    ("ptl_whitelist", (1,)),
    ("ptl_friendly_fail", (1,)),
    ("load_protocol", (1,)),
    ("build_protocol", (1,)),
    ("render_protocol", (1,)),
    ("validate_protocol", (1,)),
    ("metrics_protocol", (1,)),
    ("audit_protocol", (1,)),
    ("fallback_protocol", (1,)),
    ("determinism_protocol", (1,)),
    ("replay_protocol", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
