"""The guard between a client and a server that both use the official MCP Python SDK, on the new and the old protocol."""
import asyncio
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).parent.parent
SERVER = [sys.executable, str(ROOT / "examples" / "sdk_server.py")]


class OfficialSdk(unittest.TestCase):
    def test_official_client_and_server_through_the_guard(self):
        try:
            from mcp import Client, StdioServerParameters
        except ImportError:
            if os.environ.get("CI"):
                raise                                       # CI must never skip this quietly
            self.skipTest("pip install mcp to run this test")
        with tempfile.TemporaryDirectory() as folder:
            env, lockfile = {**os.environ, "PYTHONPATH": str(ROOT)}, str(Path(folder, "l.json"))
            guard = [sys.executable, "-m", "mcp_tool_guard"]
            subprocess.run([*guard, "pin", "shop", "--lock", lockfile, "--", *SERVER], env=env, check=True, capture_output=True)

            async def talk(mode):
                params = StdioServerParameters(command=guard[0], args=[*guard[1:], "run", "shop", "--lock", lockfile], env=env)
                async with Client(params, mode=mode) as client:
                    names = [t.name for t in (await client.list_tools()).tools]
                    good = await client.call_tool("order_status", {"order_id": 7})
                    bad = await client.call_tool("cancel_order", {"order_id": 7, "reason": "gh" + "p_" + "a" * 36})
                    return client.protocol_version, client.instructions, names, good.content[0].text, bad.is_error, bad.content[0].text
            versions = set()
            for mode in ("auto", "legacy"):
                version, instructions, names, good, is_error, bad = asyncio.run(asyncio.wait_for(talk(mode), 60))
                versions.add(version)
                self.assertIn("Look up orders", instructions)
                self.assertEqual(names, ["order_status", "cancel_order"])
                self.assertEqual(good, "Order 7 is out for delivery.")
                self.assertTrue(is_error); self.assertIn("GitHub token", bad)
            self.assertEqual(len(versions), 2, versions)


if __name__ == "__main__":
    unittest.main()
