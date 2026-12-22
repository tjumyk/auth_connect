"""Subprocess script: run a real login/admin flow with pydantic import blocked."""

import json
import sys

import _support as s

mock = s.start_mock_server()
try:
    client_app = s.make_client_app(mock.url)
    try:
        client = client_app.app.test_client()
        result = s.login(client, mock.url, user_id=1)
        assert result.callback_response.status_code == 302, result.callback_response.status_code
        response = client.get("/protected")
        assert response.status_code == 200, (response.status_code, response.data[:300])
        data = response.get_json()
        assert data["uid"] == 1, data
        assert data["user"]["id"] == 1, data
        assert "admin" in [g["name"] for g in data["user"]["groups"]], data
        admin_response = client.get("/admin")
        assert admin_response.status_code == 200, admin_response.status_code
        print(json.dumps({"ok": True, "pydantic_loaded": "pydantic" in sys.modules}))
    finally:
        client_app.cleanup()
finally:
    mock.stop()
