from unittest.mock import patch

from app import js_lab
from app.examples import EXAMPLES
from app.engines import static, repair, providers
from app.policy import generate_local_tests
from app.evidence import _scope


def test_lab_repair_and_scope():
    files = EXAMPLES['javascript-security']['files']
    warnings = static.scan(files)['findings']
    assert {w['rule_id'] for w in warnings} == {'SC-JS-001', 'SC-JS-002', 'SC-JS-006'}
    assert all(w['auto_fixable'] for w in warnings)
    corrected = repair.propose(files, warnings)
    assert len(corrected['changes']) == 3
    assert not static.scan(corrected['files'])['findings']
    assert files['app.js'] == js_lab.SOURCE
    assert corrected['files']['tests/test_features.py'] == js_lab.FEATURES
    checks = generate_local_tests(files, warnings)
    assert _scope(checks, files)[0] == 'independent'
    checks['files'][js_lab.PATH] += '# altered'
    assert _scope(checks, files)[0] == 'policy'


def test_do_not_overwrite_custom_js():
    files = {'app.js': js_lab.SOURCE + '// custom'}
    warnings = static.scan(files)['findings']
    assert not any(w['auto_fixable'] for w in warnings)
    assert repair.propose(files, warnings)['files'] == files
    assert not generate_local_tests(files, warnings)['files']


def test_ai_lab_patch_preserves_other_files():
    files = EXAMPLES['javascript-security']['files']
    with patch.object(providers, '_call', return_value=({'code': js_lab.FIXED}, {'provider':'ollama'})) as call:
        result = providers.repair(files, [], 'ollama', 'local')
    assert result['files'] == {**files, 'app.js': js_lab.FIXED}
    assert 'calculate' in call.call_args.args[1]
    assert js_lab.FEATURES not in call.call_args.args[1]
