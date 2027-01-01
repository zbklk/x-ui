import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from check_node import check_node, fetch, probe_config
from core import Core, PanelError
from test_panel import node


class NodeCheckTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        data, config = Path(temp.name) / "data", Path(temp.name) / "config"
        env = patch.dict(os.environ, PANEL_DATA_DIR=str(data), PANEL_CONFIG_DIR=str(config),
                         PANEL_CORE_ENGINE="sing-box", PANEL_SITE_DOMAIN="example.com", PANEL_SITE_PORT="443")
        env.start()
        self.addCleanup(env.stop)
        self.core = Core(test_mode=True)
        self.node = node()
        self.client = self.node["clients"][0]
        self.core.apply(lambda state: dict(state, nodes=[self.node]))
        self.path = config / "config.json"

    def test_local_only_and_private_output(self):
        before = self.path.read_bytes()
        output = io.StringIO()
        with patch("check_node.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as run, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(check_node(self.node["port"]), 0)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            args = call.args[0]
            self.assertIn("stdin", args)
            self.assertNotIn(self.client["secret"], str(args))
            proxy = json.loads(call.kwargs["input"])["outbounds"][0]
            self.assertEqual(proxy["server"], "::1")
            self.assertEqual(proxy["uuid"], self.client["secret"])
            self.assertEqual(proxy["tls"]["server_name"], "example.com")
            self.assertEqual(call.kwargs["stdout"], subprocess.DEVNULL)
            self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
        for secret in (self.client["secret"], self.node["private_key"], self.node["short_id"]):
            self.assertNotIn(secret, output.getvalue())
        self.assertEqual(before, self.path.read_bytes())

    def test_skip_disabled_or_nonlocal_and_detect_mismatch(self):
        config = json.loads(self.path.read_text())
        inbound = config["inbounds"][0]
        inbound["listen"] = "192.0.2.1"
        self.path.write_text(json.dumps(config))
        with self.assertRaisesRegex(PanelError, "回环"):
            probe_config(self.node["port"])
        inbound["users"].clear()
        self.path.write_text(json.dumps(config))
        with self.assertRaisesRegex(PanelError, "不一致"):
            probe_config(self.node["port"])
        self.client["enabled"] = False
        self.core.apply(lambda state: dict(state, nodes=[self.node]))
        with self.assertRaisesRegex(PanelError, "没有可用用户"):
            probe_config(self.node["port"])

    def test_domain_failure_and_timeout(self):
        output = io.StringIO()
        with patch("check_node.fetch", side_effect=[True, False, True]) as request, contextlib.redirect_stdout(output):
            self.assertEqual(check_node(self.node["port"]), 1)
        self.assertEqual(request.call_args_list[-1].args[1]["type"], "direct")
        self.assertEqual(request.call_args_list[-1].args[2], request.call_args_list[-2].args[2])
        self.assertIn("域名 HTTPS：失败", output.getvalue())
        with patch("check_node.subprocess.run", side_effect=subprocess.TimeoutExpired([], 10)):
            self.assertFalse(fetch("sing-box", {"tag": "direct", "type": "direct"}, "https://example.com/"))
