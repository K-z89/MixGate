import asyncio
import importlib.util
import json
import os
import sys
import unittest

from aiohttp import web

BOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BOT_DIR not in sys.path:
    sys.path.insert(0, BOT_DIR)

_spec = importlib.util.spec_from_file_location(
    "mixgate_api",
    os.path.join(BOT_DIR, "services", "mixgate_api.py"),
)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

MixGateAPIError = _mod.MixGateAPIError
MixGateClient = _mod.MixGateClient
MixGateSecurityError = _mod.MixGateSecurityError
redact_secrets = _mod.redact_secrets


class TestMixGateAPIClient(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.expected_key = "mgapi_testsecretkey1234567890"
        self.clients = {}
        self.next_id = 100
        self.requests = []

        app = web.Application()
        app.router.add_get("/api/v1/info", self._handle_info)
        app.router.add_get("/api/v1/inbounds", self._handle_inbounds)
        app.router.add_get("/api/v1/groups", self._handle_groups)
        app.router.add_post("/api/v1/clients", self._handle_create_client)
        app.router.add_get("/api/v1/clients/{id}", self._handle_get_client)
        app.router.add_get("/api/v1/clients/by-name/{name}", self._handle_get_by_name)
        app.router.add_patch("/api/v1/clients/{id}", self._handle_update_client)
        app.router.add_post("/api/v1/clients/{id}/renew", self._handle_renew_client)
        app.router.add_get("/api/v1/clients/{id}/export", self._handle_export_client)
        app.router.add_delete("/api/v1/clients/{id}", self._handle_delete_client)

        self.runner = web.AppRunner(app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await self.site.start()
        port = self.site._server.sockets[0].getsockname()[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self.client = MixGateClient(
            base_url=self.base_url,
            api_key=self.expected_key,
            timeout_sec=5.0,
            max_retries=2,
            backoff_base=0.05,
        )

    async def asyncTearDown(self):
        await self.client.close()
        await self.runner.cleanup()

    def _check_auth(self, request: web.Request):
        key = request.headers.get("X-API-Key", "")
        if key != self.expected_key:
            return web.json_response({"error": f"unauthorized key {key}", "code": "invalid_api_key"}, status=401)
        return None

    async def _handle_info(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        return web.json_response({
            "version": "v0.8.0",
            "total_users": len(self.clients),
            "online_users": 1,
            "nodes_online": 2,
            "nodes_total": 2,
        })

    async def _handle_inbounds(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        return web.json_response({
            "inbounds": [
                {
                    "id": 1,
                    "remark": "DE-Reality",
                    "protocol": "vless",
                    "port": 443,
                    "node_name": "de-01",
                    "enabled": True,
                    "total_bytes": 0,
                    "used_bytes": 1024,
                    "expiry_time": 0,
                },
                {
                    "id": 2,
                    "remark": "NL-AWG",
                    "protocol": "amneziawg",
                    "port": 51820,
                    "node_name": "nl-01",
                    "enabled": True,
                    "total_bytes": 0,
                    "used_bytes": 2048,
                    "expiry_time": 0,
                },
            ]
        })

    async def _handle_groups(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        return web.json_response({
            "groups": [
                {"id": 10, "name": "VIP", "color": "#10b981", "default_inbound_ids": [1, 2]}
            ]
        })

    async def _handle_create_client(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        body = await request.json()
        cid = self.next_id
        self.next_id += 1
        rec = {
            "id": cid,
            "name": body["name"],
            "inbound_id": body.get("inbound_id", 1),
            "inbound_ids": body.get("inbound_ids", [body.get("inbound_id", 1)]),
            "protocol": "amneziawg" if body.get("inbound_id") == 2 else "vless",
            "sub_token": f"tok_{cid}",
            "sub_url": f"https://sub.example.com/sub/tok_{cid}",
            "enabled": body.get("enabled", True),
            "online": True,
            "online_device_count": 2,
            "online_ips": ["198.51.100.1", "198.51.100.2"],
            "traffic_limit_bytes": body.get("traffic_limit_bytes", 0),
            "traffic_used_bytes": 512,
            "upload_bytes": 128,
            "download_bytes": 384,
            "remaining_bytes": max(0, body.get("traffic_limit_bytes", 0) - 512),
            "expiry_time": body.get("expiry_time") or "2027-01-01T00:00:00Z",
            "remaining_days": 30,
        }
        self.clients[cid] = rec
        return web.json_response({"client": rec}, status=201)

    async def _handle_get_client(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        cid = int(request.match_info["id"])
        rec = self.clients.get(cid)
        if not rec:
            return web.json_response({"error": "client not found"}, status=404)
        return web.json_response({"client": rec})

    async def _handle_get_by_name(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        name = request.match_info["name"]
        for rec in self.clients.values():
            if rec["name"] == name:
                return web.json_response({"client": rec})
        return web.json_response({"error": "client not found"}, status=404)

    async def _handle_update_client(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        cid = int(request.match_info["id"])
        rec = self.clients.get(cid)
        if not rec:
            return web.json_response({"error": "client not found"}, status=404)
        body = await request.json()
        if "enabled" in body:
            rec["enabled"] = bool(body["enabled"])
        return web.json_response({"client": rec})

    async def _handle_renew_client(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        cid = int(request.match_info["id"])
        rec = self.clients.get(cid)
        if not rec:
            return web.json_response({"error": "client not found"}, status=404)
        body = await request.json()
        rec["traffic_limit_bytes"] += int(body.get("add_traffic_bytes", 0))
        rec["remaining_days"] += int(body.get("add_days", 0))
        if body.get("reset_traffic"):
            rec["traffic_used_bytes"] = 0
        rec["enabled"] = True
        return web.json_response({"client": rec})

    async def _handle_export_client(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        cid = int(request.match_info["id"])
        rec = self.clients.get(cid)
        if not rec:
            return web.json_response({"error": "client not found"}, status=404)
        wg_text = "[Interface]\nPrivateKey = AAAA\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = BBBB\nEndpoint = 1.2.3.4:51820\n"
        return web.json_response({
            "client_id": cid,
            "protocol": rec["protocol"],
            "sub_url": rec["sub_url"],
            "share_uris": [f"vless://uuid@example.com:443#{rec['name']}"],
            "conf_files": [{"label": "NL-AWG", "filename": "nl_awg.conf", "content": wg_text}],
            "wg_conf": wg_text,
            "primary_uri": rec["sub_url"],
            "qr_payloads": [{"label": "subscription", "payload": rec["sub_url"]}],
        })

    async def _handle_delete_client(self, request: web.Request):
        if err := self._check_auth(request):
            return err
        cid = int(request.match_info["id"])
        self.clients.pop(cid, None)
        return web.json_response({"status": "deleted"})

    async def test_full_client_lifecycle_and_wg_export(self):
        health = await self.client.health_check()
        self.assertEqual(health["version"], "v0.8.0")

        inbounds = await self.client.list_inbounds()
        self.assertEqual(len(inbounds), 2)
        self.assertEqual(inbounds[0]["remark"], "DE-Reality")

        groups = await self.client.list_groups()
        self.assertEqual(groups[0]["name"], "VIP")

        created = await self.client.create_client(
            name="alice_01",
            inbound_id=2,
            traffic_limit_bytes=10 * (1024 ** 3),
            max_devices=2,
        )
        cid = created["id"]
        self.assertEqual(created["name"], "alice_01")
        self.assertEqual(created["online_device_count"], 2)
        self.assertEqual(created["online_ips"], ["198.51.100.1", "198.51.100.2"])

        fetched = await self.client.get_client_by_name("alice_01")
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["id"], cid)

        renewed = await self.client.renew_client(
            cid,
            add_traffic_bytes=5 * (1024 ** 3),
            add_days=15,
            reset_traffic=True,
        )
        self.assertEqual(renewed["traffic_limit_bytes"], 15 * (1024 ** 3))
        self.assertEqual(renewed["remaining_days"], 45)
        self.assertEqual(renewed["traffic_used_bytes"], 0)

        disabled = await self.client.set_client_enabled(cid, False)
        self.assertFalse(disabled["enabled"])

        export = await self.client.get_client_export(cid)
        self.assertTrue(export["sub_url"].startswith("https://sub.example.com/sub/"))
        self.assertIn("[Interface]", export["wg_conf"])
        self.assertEqual(len(export["share_uris"]), 1)

        deleted = await self.client.delete_client(cid)
        self.assertTrue(deleted)
        self.assertIsNone(await self.client.get_client(cid))

    async def test_security_http_remote_rejected_and_secret_redacted(self):
        with self.assertRaises(MixGateSecurityError):
            MixGateClient(base_url="http://panel.example.com:8080", api_key=self.expected_key)

        with self.assertRaises(MixGateSecurityError):
            MixGateClient(
                base_url="https://panel.example.com",
                api_key=self.expected_key,
                cert_fingerprint="not-a-valid-sha256",
            )

        bad_client = MixGateClient(
            base_url=self.base_url,
            api_key="mgapi_supersecret999999",
            max_retries=1,
        )
        try:
            with self.assertRaises(MixGateAPIError) as ctx:
                await bad_client.health_check()
            self.assertNotIn("mgapi_supersecret999999", str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))
        finally:
            await bad_client.close()

        self.assertNotIn("mgapi_abc123", redact_secrets("failed with key mgapi_abc123"))


if __name__ == "__main__":
    unittest.main()
