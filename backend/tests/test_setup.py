"""Local setup contracts. All Ollama HTTP and Docker commands are mocked."""
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app import config, localsettings, setup_api
from app.engines import providers, sandbox
from app.main import create_app


def process_result(stdout="", stderr="", code=0, **extra):
    return {"stdout": stdout, "stderr": stderr, "returncode": code,
            "timed_out": False, "truncated": False, **extra}


def image_result(runner="2"):
    return process_result(json.dumps({"id": "sha256:test-image", "os": "linux", "runner": runner}))


class SetupFixture(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.data = Path(self.temp) / "data"
        self.enterContext(patch.object(config, "DATA_DIR", self.data))
        self.enterContext(patch.dict(os.environ, {"OLLAMA_MODEL": "", "OLLAMA_BASE_URL": "http://127.0.0.1:11434",
                                                "SANDBOX_IMAGE": localsettings.DEFAULT_IMAGE}))
        providers.clear_ollama_cache()
        sandbox.clear_capability_cache()
        self.addCleanup(providers.clear_ollama_cache)
        self.addCleanup(sandbox.clear_capability_cache)

    def ollama(self, models, *, code=200, error=None):
        self.requests = []

        def handler(request):
            self.requests.append(request)
            if error:
                raise error("secret error body", request=request)
            if request.url.path == "/api/generate":
                return httpx.Response(200, json={"done": True, "response": '{"ok":true}'})
            return httpx.Response(code, json={"models": models})

        return patch.object(providers, "_client",
                            lambda timeout: httpx.Client(transport=httpx.MockTransport(handler)))

    def docker(self, results):
        self.enterContext(patch.object(sandbox, "docker_executable", return_value="docker"))
        return patch.object(sandbox, "_run_bounded", side_effect=results)


class OllamaSetupTests(SetupFixture):
    def test_single_model_automatically_used_without_writing_preferences(self):
        with self.ollama([{"name": "coder:latest", "size": 2048}]):
            status = providers.ollama_status()
            capability = next(x for x in providers.capabilities() if x["id"] == "ollama")
            value, metadata = providers._call("ollama", "fixture", {"type": "object"})
        self.assertTrue(status["ready"])
        self.assertEqual(status["selection_source"], "automatic")
        self.assertEqual(capability["model"], metadata["model"])
        self.assertEqual(value, {"ok": True})
        self.assertEqual([(r.method, r.url.path) for r in self.requests],
                         [("GET", "/api/tags"), ("POST", "/api/generate")])
        self.assertFalse((self.data / "local-settings.json").exists())

    def test_multiple_models_require_selection_and_only_read_metadata(self):
        with self.ollama([{"name": "a:1"}, {"name": "b:1"}]):
            status = providers.ollama_status()
            with self.assertRaisesRegex(providers.ProviderError, "Choose an installed model"):
                providers._call("ollama", "fixture", {"type": "object"})
        self.assertEqual(status["state"], "choose_model")
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0].method, "GET")

    def test_save_is_immediate_overrides_environment_and_keeps_endpoint_binding(self):
        with patch.dict(os.environ, {"OLLAMA_MODEL": "old:1"}), self.ollama([{"name": "old:1"}, {"name": "new:1"}]):
            status = providers.select_ollama_model("new:1")
            self.assertEqual(providers.default_model("ollama"), "new:1")
            _, metadata = providers._call("ollama", "fixture", {"type": "object"})
            _, override = providers._call("ollama", "fixture", {"type": "object"}, "old:1")
            self.assertEqual(os.environ["OLLAMA_MODEL"], "old:1")
            with patch.dict(os.environ, {"OLLAMA_BASE_URL": "http://localhost:11435"}):
                self.assertEqual(providers.default_model("ollama"), "old:1")
        self.assertEqual(status["selection_source"], "saved")
        self.assertEqual(metadata["model"], "new:1")
        self.assertEqual(override["model"], "old:1")
        saved = json.loads((self.data / "local-settings.json").read_text())
        self.assertEqual(saved["ollama"], {"model": "new:1", "endpoint": "http://127.0.0.1:11434"})
        self.assertEqual(set(saved), {"version", "ollama"})

    def test_selection_must_be_installed_and_local(self):
        rows = [{"name": "local:latest"}, {"name": "remote:1", "remote_host": "https://remote.example"},
                {"name": "coder-cloud:latest"}]
        with self.ollama(rows):
            status = providers.ollama_status()
            self.assertEqual(status["model"], "local:latest")
            for name in ("missing", "remote:1", "coder-cloud:latest"):
                with self.subTest(name=name), self.assertRaises(providers.ProviderError):
                    providers.select_ollama_model(name)
            for name in ("coder-cloud:latest", "remote:1"):
                with self.subTest(name=name), self.assertRaisesRegex(providers.ProviderError, "downloaded local"):
                    providers._call("ollama", "fixture", {}, name)
        self.assertTrue(all(r.method == "GET" for r in self.requests))
        self.assertFalse((self.data / "local-settings.json").exists())

    def test_unavailable_empty_and_missing_model_are_distinct(self):
        with self.ollama([], error=httpx.ConnectError):
            status = providers.ollama_status(refresh=True)
        self.assertEqual(status["state"], "unreachable")
        self.assertFalse(status["reachable"])
        self.assertNotIn("secret", status["message"])
        with self.ollama([]):
            status = providers.ollama_status(refresh=True)
        self.assertEqual(status["state"], "no_models")
        self.assertTrue(status["reachable"])
        with patch.dict(os.environ, {"OLLAMA_MODEL": "missing:1"}), self.ollama([{"name": "other:1"}]):
            status = providers.ollama_status(refresh=True)
        self.assertEqual(status["state"], "model_missing")
        self.assertFalse(status["ready"])

    def test_bad_or_nonlocal_endpoint_does_not_auto_contact_any_server(self):
        with patch.object(providers, "_client") as client:
            for url, state in (("https://nonlocal.example", "manual_endpoint"),
                               ("http://private:secret@localhost:11434", "invalid_config"),
                               ("file:///tmp/ollama", "invalid_config"),
                               ("http://localhost:bad", "invalid_config")):
                with self.subTest(url=url), patch.dict(os.environ, {"OLLAMA_BASE_URL": url}):
                    status = providers.ollama_status(refresh=True)
                    self.assertEqual(status["state"], state)
                    self.assertNotIn("secret", status["message"])
        client.assert_not_called()

    def test_cache_reused_and_refresh_reads_changed_models(self):
        with self.ollama([{"name": "a:1"}]):
            self.assertEqual(providers.ollama_status()["model"], "a:1")
            providers.ollama_status()
            self.assertEqual(len(self.requests), 1)
        with self.ollama([{"name": "b:1"}]):
            self.assertEqual(providers.ollama_status()["model"], "a:1")
            self.assertEqual(providers.ollama_status(refresh=True)["model"], "b:1")
            self.assertEqual(len(self.requests), 1)

    def test_concurrent_probe_returns_checking_without_waiting(self):
        with patch.object(providers, "_client") as client:
            providers._OLLAMA_PROBE_LOCK.acquire()
            try:
                status = providers.ollama_status(refresh=True)
            finally:
                providers._OLLAMA_PROBE_LOCK.release()
        self.assertEqual(status["state"], "checking")
        self.assertFalse(status["ready"])
        client.assert_not_called()

    def test_invalid_oversized_and_timed_out_metadata_never_ready(self):
        for models in ({"bad": True}, [{"name": "invalid name"}], [{"name": "same"}, {"name": "same"}],
                       [{"name": "a" + str(i)} for i in range(129)]):
            with self.subTest(models=str(models)[:70]), self.ollama(models):
                self.assertEqual(providers.ollama_status(refresh=True)["state"], "service_error")
        handler = lambda request: httpx.Response(200, content=b" " * 262_145)
        with patch.object(providers, "_client", lambda timeout: httpx.Client(transport=httpx.MockTransport(handler))):
            self.assertEqual(providers.ollama_status(refresh=True)["state"], "service_error")
        with self.ollama([], error=httpx.ReadTimeout):
            self.assertEqual(providers.ollama_status(refresh=True)["state"], "unreachable")

    def test_cloud_capabilities_only_expose_presence_of_credentials(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": "secret-token", "OPENAI_MODEL": "model-id"}), self.ollama([]):
            caps = providers.capabilities()
        selected = next(c for c in caps if c["id"] == "openai")
        self.assertTrue(selected["has_key"])
        self.assertTrue(selected["configured"])
        self.assertNotIn("secret-token", json.dumps(caps))
        self.assertTrue(all(r.url.host == "127.0.0.1" for r in self.requests))

    def test_corrupt_preferences_report_warning_and_can_be_replaced(self):
        self.data.mkdir()
        (self.data / "local-settings.json").write_text("not-json")
        with self.ollama([{"name": "a:1"}]):
            self.assertTrue(providers.ollama_status()["settings_warning"])
            saved = providers.select_ollama_model("a:1")
        self.assertFalse(saved["settings_warning"])
        self.assertEqual(json.loads((self.data / "local-settings.json").read_text())["version"], 1)


class DockerSetupTests(SetupFixture):
    def test_missing_cli_does_not_spawn_any_process(self):
        with patch.object(sandbox, "docker_executable", return_value=None), patch.object(sandbox, "_run_bounded") as run:
            status = sandbox.capability()
        self.assertEqual(status["state"], "not_installed")
        self.assertFalse(status["cli_available"])
        run.assert_not_called()

    def test_stopped_permission_and_windows_engines_are_actionable(self):
        for result, state in ((process_result(stderr="Cannot connect secret", code=1), "daemon_stopped"),
                              (process_result(stderr="permission denied secret", code=1), "permission_denied"),
                              (process_result('{"Os":"windows"}'), "unsupported_platform")):
            with self.subTest(state=state), self.docker([result]) as run:
                status = sandbox.capability(refresh=True)
                self.assertEqual(status["state"], state)
                self.assertFalse(status["available"])
                self.assertNotIn("secret", status["message"])
                self.assertEqual(run.call_count, 1)

    def test_missing_image_and_older_image_are_distinguished(self):
        engine = process_result('{"Os":"linux"}')
        missing = process_result(stderr="Error: No such image", code=1)
        with self.docker([engine, missing, missing]):
            status = sandbox.capability(refresh=True)
        self.assertEqual(status["state"], "image_missing")
        self.assertTrue(status["daemon_running"])
        with self.docker([engine, missing, image_result("1")]):
            self.assertEqual(sandbox.capability(refresh=True)["state"], "stale_image")
        with patch.dict(os.environ, {"SANDBOX_IMAGE": "securecodeai-sandbox:1"}), self.docker([engine, image_result(None)]):
            self.assertEqual(sandbox.capability(refresh=True)["state"], "stale_image")

    def test_ready_uses_bounded_metadata_only_and_cache_refresh(self):
        with self.docker([process_result('{"Os":"linux"}'), image_result(),
                          process_result('{"Os":"linux"}'), image_result()]) as run:
            first = sandbox.capability()
            second = sandbox.capability()
            self.assertEqual(run.call_count, 2)
            sandbox.capability(refresh=True)
        self.assertEqual(first, second)
        self.assertTrue(first["available"])
        self.assertEqual(first["runner_version"], 2)
        self.assertEqual(run.call_count, 4)
        for call in run.call_args_list:
            self.assertIn(call.args[0][1], {"version", "image"})
            self.assertEqual(call.kwargs["timeout"], 3)
            self.assertEqual(call.kwargs["max_output"], 16000)
            self.assertFalse(call.kwargs["merge_stderr"])

    def test_partial_or_malformed_probe_is_never_ready(self):
        for result in (process_result("not-json"), process_result('{"Os":"linux"}', truncated=True),
                       process_result("", timed_out=True)):
            with self.subTest(result=result), self.docker([result]):
                self.assertFalse(sandbox.capability(refresh=True)["available"])
        with self.docker([process_result('{"Os":"linux"}'), process_result("not-json")]):
            self.assertEqual(sandbox.capability(refresh=True)["state"], "diagnostic_error")

    def test_readonly_probe_during_another_check_returns_without_waiting(self):
        with patch.object(sandbox, "docker_executable", return_value="docker"), patch.object(sandbox, "_run_bounded") as run:
            sandbox._ENGINE_PROBE_LOCK.acquire()
            try:
                state = sandbox.docker_engine(refresh=True)
            finally:
                sandbox._ENGINE_PROBE_LOCK.release()
        self.assertEqual(state["state"], "checking")
        run.assert_not_called()

    def test_successful_build_only_uses_shipped_context_and_selects_v2(self):
        engine = {"available": True, "daemon_running": True, "state": "ready", "message": "ready"}
        prepared = {**engine, "image": localsettings.DEFAULT_IMAGE}
        updates = []
        with patch.dict(os.environ, {"SANDBOX_IMAGE": "securecodeai-sandbox:1"}), \
                patch.object(sandbox, "docker_engine", return_value=engine), \
                patch.object(sandbox, "docker_executable", return_value="/known/docker"), \
                patch.object(sandbox, "_run_bounded", return_value=process_result()) as run, \
                patch.object(sandbox, "_image_details", return_value=("found", {"runner": "2"})), \
                patch.object(sandbox, "capability", return_value=prepared):
            result = setup_api._prepare_image(lambda p, m: updates.append((p, m)))
            self.assertEqual(localsettings.sandbox_image(), localsettings.DEFAULT_IMAGE)
            self.assertEqual(os.environ["SANDBOX_IMAGE"], "securecodeai-sandbox:1")
        command = run.call_args.args[0]
        self.assertEqual(command, ["/known/docker", "build", "--label", "org.securecodeai.runner=2", "--tag",
                                   "securecodeai-sandbox:2-js", "--file", str(config.PROJECT_ROOT / "sandbox/Dockerfile"),
                                   str(config.PROJECT_ROOT / "sandbox")])
        self.assertEqual(run.call_args.kwargs["timeout"], 600)
        self.assertTrue(result["docker"]["available"])
        self.assertTrue(updates)

    def test_build_failures_are_actionable_without_raw_output(self):
        for text, expected in (("no space left secret", "disk space"), ("no such host secret", "download"),
                               ("x509 certificate secret", "certificate"), ("permission denied secret", "permissions"),
                               ("No matching distribution secret", "dependency"), ("unknown secret", "setup_checks")):
            with self.subTest(text=text):
                message = setup_api._build_failure(process_result(text, code=1))
                self.assertIn(expected, message)
                self.assertNotIn("secret", message)
        with patch.object(sandbox, "docker_engine", return_value={"available": False, "message": "Open Docker Desktop"}), \
                patch.object(sandbox, "_run_bounded") as run, self.assertRaisesRegex(ValueError, "Open Docker Desktop"):
            setup_api._prepare_image(lambda *_: None)
        run.assert_not_called()


class SetupRouteTests(SetupFixture):
    def setUp(self):
        super().setUp()
        self.app = create_app("sqlite:///" + str(Path(self.temp) / "setup.db"))
        self.client = self.enterContext(TestClient(self.app))
        if config.ACCESS_TOKEN:
            self.client.headers["Authorization"] = "Bearer " + config.ACCESS_TOKEN
        self.enterContext(patch.object(sandbox, "docker_executable", return_value=None))

    def test_refresh_clears_health_and_selection_is_used_by_health(self):
        self.app.state.health_cache = (1, {"old": True})
        with self.ollama([{"name": "a:1"}, {"name": "b:1"}]):
            response = self.client.get("/api/setup?refresh=true")
            self.assertEqual(response.status_code, 200)
            self.assertIsNone(self.app.state.health_cache)
            self.assertEqual(response.json()["docker"]["state"], "not_installed")
            selected = self.client.post("/api/setup/ollama", json={"model": "b:1"})
            self.assertEqual(selected.status_code, 200, selected.text)
            self.assertEqual(selected.json()["ollama"]["model"], "b:1")
            health = self.client.get("/api/health").json()
            self.assertEqual(next(p for p in health["providers"] if p["id"] == "ollama")["model"], "b:1")
            invalid = self.client.post("/api/setup/ollama", json={"model": "unknown"})
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(providers.default_model("ollama"), "b:1")

    def test_build_is_explicit_queued_single_flight_and_body_cannot_change_command(self):
        started, release = threading.Event(), threading.Event()
        calls = []

        def prepare(update):
            calls.append(True)
            started.set()
            release.wait(5)
            return {"docker": {"available": True}, "message": "ready"}

        with patch.object(setup_api, "_prepare_image", side_effect=prepare):
            with self.ollama([]):
                self.assertEqual(self.client.get("/api/setup").status_code, 200)
            self.assertEqual(calls, [])
            try:
                response = self.client.post("/api/setup/docker", json={"command": "must not execute", "image": "other"})
                self.assertEqual(response.status_code, 202, response.text)
                self.assertTrue(started.wait(2))
                self.assertEqual(self.client.post("/api/setup/docker").status_code, 409)
            finally:
                release.set()
            # Wait for the queue, then inspect its ordinary persisted result.
            self.app.state.queue.close()
        job = self.client.get("/api/jobs/" + response.json()["id"]).json()
        self.assertEqual(job["status"], "completed")
        self.assertEqual(calls, [True])
        self.assertFalse(setup_api._BUILD_LOCK.locked())

    def test_cross_origin_setup_writes_are_rejected(self):
        with patch.object(setup_api, "_prepare_image") as prepare:
            response = self.client.post("/api/setup/docker", headers={"Origin": "https://other.example"})
        self.assertEqual(response.status_code, 403)
        prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
