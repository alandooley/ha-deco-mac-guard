"""Unit tests for DecoBlacklistClient over tplink_deco's API surface."""

from __future__ import annotations

import asyncio
import base64
import unittest
from typing import Any

from tests.helpers import ensure_package_loaded

ensure_package_loaded()
from custom_components.deco_mac_guard.deco_api import (  # noqa: E402
    DecoBlacklistClient,
    decode_deco_name,
    encode_deco_name,
)


class FakeTplinkApi:
    """Minimal mock matching tplink_deco.api.TplinkDecoApi internals."""

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._operation_lock = asyncio.Lock()
        self._host = "http://192.0.2.1"
        self._stok = "teststok123"
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def async_login_if_needed(self) -> None:
        return None

    def _encode_payload(self, payload: Any) -> dict[str, Any]:
        return payload

    async def _async_post(
        self, context: str, url: str, params: dict[str, Any], data: Any
    ) -> dict[str, Any]:
        self.calls.append({"context": context, "url": url, "params": params, "data": data})
        return self._responses.pop(0)

    def _decrypt_data(self, context: str, data: Any) -> dict[str, Any]:
        assert isinstance(data, dict)
        return data

    def _check_authenticated_data_error_code(self, context: str, data: dict[str, Any]) -> None:
        code = data.get("error_code", 0)
        if code not in (0, "", None):
            raise RuntimeError(f"{context} error_code={code}")

    async def _async_call_with_retry(self, func, *args):
        return await func(*args)


class TestDecoApi(unittest.IsolatedAsyncioTestCase):
    async def test_list_blocked_empty_dict_from_firmware(self) -> None:
        api = FakeTplinkApi([{"data": {"error_code": 0, "result": {"client_list": {}}}}])
        client = DecoBlacklistClient(api)
        blocked = await client.async_list_blocked()
        self.assertEqual(blocked, [])
        self.assertEqual(api.calls[0]["params"], {"form": "black_list"})
        self.assertEqual(api.calls[0]["data"], {"operation": "list"})

    async def test_list_blocked_decodes_base64_and_normalizes_mac(self) -> None:
        b64_name = base64.b64encode(b"Mystery Phone").decode("ascii")
        api = FakeTplinkApi(
            [
                {
                    "data": {
                        "error_code": 0,
                        "result": {
                            "client_list": [
                                {
                                    "mac": "02-00-5E-10-00-01",
                                    "name": b64_name,
                                    "client_type": "phone",
                                }
                            ]
                        },
                    }
                }
            ]
        )
        client = DecoBlacklistClient(api)
        blocked = await client.async_list_blocked()
        self.assertEqual(len(blocked), 1)
        self.assertEqual(blocked[0].mac, "02:00:5e:10:00:01")
        self.assertEqual(blocked[0].name, "Mystery Phone")
        self.assertEqual(blocked[0].client_type, "phone")

    async def test_block_and_unblock_handle_unencrypted_ack(self) -> None:
        api = FakeTplinkApi([{"error_code": 0}, {"error_code": 0}])
        client = DecoBlacklistClient(api)

        await client.async_block_client("02:00:5e:10:00:01", name="Guest Phone", client_type="phone")
        await client.async_unblock_client("02:00:5e:10:00:01")

        self.assertEqual(
            api.calls[0]["data"],
            {
                "operation": "block",
                "params": {
                    "client_list": [
                        {
                            "mac": "02-00-5E-10-00-01",
                            "name": encode_deco_name("Guest Phone"),
                            "client_type": "phone",
                        }
                    ]
                },
            },
        )
        self.assertEqual(
            api.calls[1]["data"],
            {
                "operation": "unblock",
                "params": {"client_list": ["02-00-5E-10-00-01"]},
            },
        )

    def test_decode_deco_name_fallback(self) -> None:
        self.assertEqual(decode_deco_name(encode_deco_name("Test")), "Test")
        self.assertEqual(decode_deco_name("Plain Name!"), "Plain Name!")
        self.assertEqual(decode_deco_name(""), "")


if __name__ == "__main__":
    unittest.main()
