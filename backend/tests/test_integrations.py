"""Contract tests use mock transports, never real API keys or credits."""
import base64
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch
import httpx
from app.engines import providers, sandbox, tools


class ProviderTests(unittest.TestCase):
    def transport(self, payload, status=200, headers=None):
        self.requests = []
        def handler(request):
            self.requests.append(request)
            return httpx.Response(status, json=payload, headers=headers)
        return patch.object(providers, '_client', lambda timeout: httpx.Client(transport=httpx.MockTransport(handler)))
    def output(self):
        return {'files':[{'path':'main.py','content':"print('ok')\n"}],'explanation':'Program.'}
    def gemini(self, output):
        return {'candidates':[{'finishReason':'STOP','content':{'parts':[{'text':json.dumps(output)}]}}]}
    @patch.dict(os.environ, {'GEMINI_API_KEY':'test-secret','GEMINI_MODEL':'test-model'})
    def test_gemini_payload_and_parse(self):
        with self.transport(self.gemini(self.output())):
            result = providers.generate('Write a greeting program.')
        self.assertEqual(result['files'], {'main.py':"print('ok')\n"})
        self.assertIn('test-model:generateContent',str(self.requests[0].url))
        self.assertNotIn('test-secret',str(self.requests[0].url))
        self.assertEqual(self.requests[0].headers['x-goog-api-key'],'test-secret')
        self.assertIn('responseJsonSchema',json.loads(self.requests[0].content)['generationConfig'])
    @patch.dict(os.environ, {'OPENAI_API_KEY':'key','OPENAI_MODEL':'test-model'})
    def test_openai_responses_schema(self):
        raw={'status':'completed','output':[{'content':[{'type':'output_text','text':json.dumps(self.output())}]}]}
        with self.transport(raw):
            result=providers.generate('Write a greeting.',provider='openai')
        self.assertEqual(result['provider'],'openai')
        self.assertTrue(json.loads(self.requests[0].content)['text']['format']['strict'])
        self.assertEqual(str(self.requests[0].url),'https://api.openai.com/v1/responses')
    @patch.dict(os.environ, {'ANTHROPIC_API_KEY':'key','ANTHROPIC_MODEL':'test-model'})
    def test_claude_messages(self):
        with self.transport({'stop_reason':'end_turn','content':[{'type':'text','text':json.dumps(self.output())}]}):
            result=providers.generate('Write a greeting.',provider='claude')
        self.assertIn('main.py',result['files'])
        self.assertIn('anthropic-version',self.requests[0].headers)
    @patch.dict(os.environ, {'HF_TOKEN':'key','HF_MODEL':'org/model'})
    def test_huggingface_chat(self):
        with self.transport({'choices':[{'finish_reason':'stop','message':{'content':json.dumps(self.output())}}]}):
            result=providers.generate('Write a greeting.',provider='huggingface')
        self.assertEqual(result['model'],'org/model')
    @patch.dict(os.environ, {'OLLAMA_MODEL':'local-model'})
    def test_ollama(self):
        with self.transport({'done':True,'response':json.dumps(self.output())}):
            result=providers.generate('Write a greeting.',provider='ollama')
        self.assertEqual(result['provider'],'ollama')
    @patch.dict(os.environ, {'GEMINI_API_KEY':'secret-never-return','GEMINI_MODEL':'test-model'})
    def test_503_no_retry_no_secret(self):
        with self.transport({'error':{'message':'secret-never-return'}},503,{'Retry-After':'30'}):
            with self.assertRaises(providers.ProviderError) as err:
                providers.generate('Write a greeting.')
        self.assertEqual(len(self.requests),1)
        self.assertIn('30',str(err.exception))
        self.assertNotIn('secret-never-return',str(err.exception))
    @patch.dict(os.environ, {'GEMINI_API_KEY':'key','GEMINI_MODEL':'test-model'})
    def test_timeout_no_retry(self):
        requests=[]
        def handler(request):
            requests.append(request)
            raise httpx.ReadTimeout('private data',request=request)
        with patch.object(providers,'_client',lambda timeout:httpx.Client(transport=httpx.MockTransport(handler))):
            with self.assertRaises(providers.ProviderError) as err:
                providers.generate('Write a greeting.')
        self.assertEqual(len(requests),1)
        self.assertNotIn('private data',str(err.exception))
    @patch.dict(os.environ, {'GEMINI_API_KEY':'key','GEMINI_MODEL':'test-model'})
    def test_incomplete_never_accepted(self):
        raw=self.gemini(self.output()); raw['candidates'][0]['finishReason']='MAX_TOKENS'
        with self.transport(raw),self.assertRaises(providers.ProviderError):
            providers.generate('Write a greeting.')
    def test_output_path_traversal_rejected(self):
        for bad in ('../outside.py','/tmp/out.py','C:/out.py','a\\b.py','.env','a/../b.py'):
            output={'files':[{'path':bad,'content':'hello'}],'explanation':'x'}
            with self.subTest(path=bad),self.assertRaises(providers.ProviderError):
                providers._files_output(output)
    def test_original_tests_immutable(self):
        output={'files':[{'path':'tests/test_app.py','content':'assert True'}],'explanation':'x'}
        with self.assertRaises(providers.ProviderError):
            providers._files_output(output,original={'tests/test_app.py':'assert False'})
    def test_omitted_files_retained(self):
        original={'main.py':'old','unchanged.txt':'retain'}
        result=providers._files_output(self.output(),original=original)
        self.assertEqual(result['files']['unchanged.txt'],'retain')
        self.assertEqual(original['main.py'],'old')
    def test_generated_test_location_restricted(self):
        with self.assertRaises(providers.ProviderError): providers._files_output(self.output(),tests_only=True)
    @patch.dict(os.environ, {'GEMINI_API_KEY':'key','GEMINI_MODEL':''})
    def test_model_explicit(self):
        with self.assertRaisesRegex(providers.ProviderError,'GEMINI_MODEL'): providers.generate('Write a greeting.')
    @patch.dict(os.environ, {'GEMINI_API_KEY':'key','GEMINI_MODEL':'test-model'})
    def test_analysis_existing_location_required(self):
        f={'rule_id':'LLM001','title':'Issue','description':'details','cwe':'CWE-89','severity':'high','confidence':.8,'file':'missing.py','line':1,'evidence':'test','recommendation':'parameterize'}
        with self.transport(self.gemini({'findings':[f],'summary':'issue'})),self.assertRaisesRegex(providers.ProviderError,'nonexistent'):
            providers.analyze({'main.py':"print('hello')"},'gemini')
    @patch.dict(os.environ, {'GEMINI_API_KEY':'key','GEMINI_MODEL':'test-model'})
    def test_no_findings_is_not_security_proof(self):
        with self.transport(self.gemini({'findings':[],'summary':'No issues identified.'})):
            result=providers.analyze({'main.py':'x = 1'},'gemini')
        self.assertEqual(result['status'],'completed')
        self.assertIn('independent confirmation',result['details']['coverage'])


class DependencyTests(unittest.TestCase):
    def test_requirements_exact_ranges_urls_directives(self):
        files={'requirements.txt':'Flask==3.1.1\nrequests>=2\nfoo @ https://example.test/foo.whl\n-r private.txt\n'}
        inv,errors,_=tools.dependency_inventory(files)
        self.assertEqual(len(inv),3); self.assertEqual(sum(x['resolved'] for x in inv),1); self.assertEqual(len(errors),1)
    def test_npm_lock_beats_ranges(self):
        files={'package.json':'{"dependencies":{"lodash":"^4.0.0"}}','package-lock.json':json.dumps({'lockfileVersion':3,'packages':{'':{'name':'demo'},'node_modules/lodash':{'version':'4.17.21'},'node_modules/@x/y':{'version':'1.2.3'}}})}
        inv,errors,_=tools.dependency_inventory(files)
        self.assertEqual({x['name'] for x in inv},{'lodash','@x/y'}); self.assertTrue(all(x['resolved'] for x in inv)); self.assertFalse(errors)
    def test_invalid_manifest_not_clean(self):
        result=tools.scan_dependencies({'package-lock.json':'{bad'},online=True)
        self.assertEqual(result['status'],'error'); self.assertFalse(result['details']['coverage']['complete'])
    def test_offline_no_fake_lookup(self):
        with patch.object(tools,'_request_json') as call:
            result=tools.scan_dependencies({'requirements.txt':'Flask==0.1\n'})
        call.assert_not_called(); self.assertEqual(result['details']['vulnerability_status'],'not_checked'); self.assertEqual(result['details']['coverage']['osv_checked'],0)
        self.assertFalse(result['details']['coverage']['complete'])
    def test_osv_paginated_advisories(self):
        responses=[{'results':[{'vulns':[{'id':'GHSA-test-1'}],'next_page_token':'next'}]},{'results':[{'vulns':[{'id':'CVE-2020-1234'}]}]}]
        with patch.object(tools,'_request_json',side_effect=responses) as call:
            result=tools.scan_dependencies({'requirements.txt':'Flask==0.1\n'},online=True)
        self.assertEqual(len(result['findings']),2); self.assertEqual(call.call_count,2); self.assertEqual(result['details']['coverage']['osv_checked'],1)
    def test_osv_failure_incomplete(self):
        with patch.object(tools,'_request_json',side_effect=providers.ProviderError('offline')):
            result=tools.scan_dependencies({'requirements.txt':'Flask==0.1\n'},online=True)
        self.assertEqual(result['status'],'error'); self.assertFalse(result['details']['coverage']['complete'])
    def test_audit_needs_network_opt_in(self):
        with patch.object(tools,'_pip_audit') as audit:
            result=tools.scan_dependencies({'requirements.txt':'Flask==0.1\n'},use_pip_audit=True)
        audit.assert_not_called(); self.assertEqual(result['details']['audits'][-1]['status'],'blocked')
    def test_requested_missing_audit_reduces_coverage(self):
        with patch.object(tools, '_request_json', return_value={'results':[{}]}), patch.object(tools, '_command', return_value=None):
            result=tools.scan_dependencies({'requirements.txt':'Flask==3.1.3'}, online=True, use_pip_audit=True)
        self.assertFalse(result['details']['coverage']['complete'])
        self.assertEqual(result['details']['vulnerability_status'], 'partial')
    def test_missing_tools_skipped(self):
        with patch.object(tools,'_command',return_value=None):
            self.assertEqual(tools.run_bandit({'x.py':'eval(user)'})['status'],'skipped')
            self.assertEqual(tools.run_semgrep({'x.js':'eval(user)'})['status'],'skipped')
    def test_bounded_subprocess_output(self):
        result=tools._run_bounded([sys.executable,'-c',"print('x' * 100000)"],max_output=10000,timeout=5)
        self.assertTrue(result['truncated']); self.assertLessEqual(len(result['stdout']),10000)
    def test_json_stdout_separate_from_warnings(self):
        result=tools._run_bounded([sys.executable,'-c',"import sys; print('{}'); print('warning',file=sys.stderr)"],merge_stderr=False,timeout=5)
        self.assertEqual(json.loads(result['stdout']),{})
        self.assertIn('warning',result['stderr'])
    def test_pip_audit_network_error_reported(self):
        inv,_,_=tools.dependency_inventory({'requirements.txt':'Flask==3.1.3'})
        raw={'returncode':1,'stdout':'','stderr':'NameResolutionError: temporary failure in name resolution','timed_out':False,'truncated':False}
        with patch.object(tools,'_command',return_value=['pip-audit']),patch.object(tools,'_run_bounded',return_value=raw):
            result=tools._pip_audit(inv)
        self.assertEqual(result['status'],'error')
        self.assertIn('hostname',result['message'])
    def test_npm_config_files_separate_and_scripts_disabled(self):
        lock={'lockfileVersion':3,'packages':{'':{'dependencies':{'lodash':'4.17.20'}},'node_modules/lodash':{'version':'4.17.20'}}}
        files={'package-lock.json':json.dumps(lock)}
        inv,_,_=tools.dependency_inventory(files)
        def invoke(command,**kwargs):
            self.assertNotEqual(kwargs['env']['npm_config_userconfig'],kwargs['env']['npm_config_globalconfig'])
            self.assertIn('--ignore-scripts',command)
            self.assertFalse(kwargs['merge_stderr'])
            return {'returncode':0,'stdout':'{"vulnerabilities":{}}','stderr':'','timed_out':False,'truncated':False}
        with patch.object(tools,'_command',return_value=['npm']),patch.object(tools,'_run_bounded',side_effect=invoke):
            result=tools._npm_audit(files,inv)
        self.assertEqual(result['status'],'completed')
    def test_safe_write_rejects_escape(self):
        with tempfile.TemporaryDirectory() as tmp,self.assertRaises(ValueError): tools._safe_write(tmp,{'../escape.py':'x'})


class SandboxTests(unittest.TestCase):
    def test_no_docker_never_host_executes(self):
        with patch.object(sandbox,'capability',return_value={'available':False,'message':'Docker unavailable','image':'test'}),patch.object(sandbox,'_run_bounded') as run:
            result=sandbox.run_tests({'test_a.py':"raise RuntimeError('must not run')"})
        run.assert_not_called(); self.assertEqual(result['status'],'blocked'); self.assertEqual(result['tests_run'],0)
    def test_archive_no_traversal(self):
        with self.assertRaises(ValueError): sandbox._archive({'../outside.py':'content'})
    def invoke(self,data,timeout=False):
        output=sandbox.PREFIX+base64.b64encode(json.dumps(data).encode()).decode()
        with patch.object(sandbox,'capability',return_value={'available':True,'image':'test:1'}),patch.object(sandbox.shutil,'which',return_value='docker'),patch.object(sandbox,'_run_bounded',side_effect=[{'returncode':0,'stdout':output,'timed_out':timeout,'truncated':False},{'returncode':0}]) as run:
            result=sandbox.run_tests({'test_a.py':'def test_x(): assert True'})
        return result,run
    def test_success_and_isolation(self):
        result,run=self.invoke({'tests':3,'skipped':0,'failures':0,'errors':0,'returncode':0,'valid_report':True})
        self.assertEqual(result['status'],'passed'); self.assertEqual(result['tests_run'],3)
        command=run.call_args_list[0].args[0]
        for flag in ('--network=none','--read-only','--cap-drop=ALL','--user=10001:10001','--pull=never','--security-opt=no-new-privileges'): self.assertIn(flag,command)
        self.assertFalse(any('docker.sock' in x for x in command)); self.assertIn('input_data',run.call_args_list[0].kwargs)
        self.assertEqual(run.call_args_list[-1].args[0][1:3],['rm','--force'])
    def test_zero_tests_not_pass(self):
        result,_=self.invoke({'tests':0,'skipped':0,'failures':0,'errors':0,'returncode':0,'valid_report':True})
        self.assertEqual(result['status'],'failed')
    def test_timeout_removes_container(self):
        result,run=self.invoke({},timeout=True)
        self.assertEqual(result['status'],'failed'); self.assertEqual(run.call_args_list[-1].args[0][1:3],['rm','--force'])


if __name__=='__main__': unittest.main()
