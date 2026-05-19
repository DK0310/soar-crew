#!/usr/bin/env python
import base64
import hashlib
import json
import os
import ssl
import sys
import time
import warnings
from typing import Any
from urllib import parse, request
from urllib.error import HTTPError, URLError

from datetime import datetime

from latest_ai_development.crew import LatestAiDevelopment

warnings.filterwarnings("ignore", category=SyntaxWarning, module="pysbd")

# This main file is intended to be a way for you to run your
# crew locally, so refrain from adding unnecessary logic into this file.
# Replace with inputs you want to test with, it will automatically
# interpolate any tasks and agents information


def _default_alert() -> dict:
    return {
        "id": "demo-alert-001",
        "@timestamp": datetime.utcnow().isoformat() + "Z",
        "rule": {"level": 10, "description": "Multiple failed login attempts from external IP"},
        "source": {"ip": "45.9.148.12"},
        "destination": {"ip": "10.0.0.20"},
        "event_type": "authentication_failed",
        "message": "Potential brute force behavior detected by Wazuh.",
    }


def _security_inputs() -> dict:
    raw_alert_value = os.getenv("SEC_AGENT_ALERT_JSON", "").strip()
    if raw_alert_value:
        try:
            raw_alert = json.loads(raw_alert_value)
        except json.JSONDecodeError as exc:
            raise Exception("SEC_AGENT_ALERT_JSON must be valid JSON.") from exc
    else:
        raw_alert = _default_alert()

    return {
        "current_year": str(datetime.now().year),
        "raw_alert": json.dumps(raw_alert, ensure_ascii=False),
        "alert_frequency_count": int(os.getenv("SEC_AGENT_ALERT_FREQUENCY_COUNT", "5")),
        "log_file_path": os.getenv("SEC_AGENT_LOG_FILE_PATH", "knowledge\\user_preference.txt"),
        "ollama_model": os.getenv("OLLAMA_MODEL", "llama3.1:8b"),
    }


_WAZUH_CACHED_TOKEN: str | None = None


def _wazuh_headers() -> dict[str, str]:
    token = os.getenv("WAZUH_API_TOKEN", "").strip()
    user = os.getenv("WAZUH_API_USER", "").strip()
    password = os.getenv("WAZUH_API_PASSWORD", "").strip()
    headers: dict[str, str] = {}
    if not token and not _WAZUH_CACHED_TOKEN and user and password:
        _refresh_wazuh_token()
    auth_token = token or _WAZUH_CACHED_TOKEN
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    elif user and password:
        raw = f"{user}:{password}".encode("utf-8")
        headers["Authorization"] = f"Basic {base64.b64encode(raw).decode('ascii')}"
    return headers


def _wazuh_base_url() -> str:
    base_url = os.getenv("WAZUH_API_URL", "").rstrip("/")
    if not base_url:
        raise Exception("WAZUH_API_URL is not configured.")
    prefix = os.getenv("WAZUH_API_PREFIX", "").strip()
    if prefix:
        if not prefix.startswith("/"):
            prefix = f"/{prefix}"
        base_url = f"{base_url}{prefix.rstrip('/')}"
    return base_url


def _parse_wazuh_payload(raw: str) -> dict[str, Any]:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise Exception("Wazuh API response is not valid JSON.") from exc
    if not isinstance(payload, dict):
        raise Exception("Wazuh API response must be a JSON object.")
    return payload


def _wazuh_request_raw(base_url: str, endpoint: str, params: dict[str, Any] | None) -> str:
    query = parse.urlencode(params or {})
    url = f"{base_url}{endpoint}"
    if query:
        url = f"{url}?{query}"
    verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "false").lower() in ("1", "true", "yes")
    context = None if verify_ssl else ssl._create_unverified_context()
    req = request.Request(url, headers=_wazuh_headers(), method="GET")
    with request.urlopen(req, timeout=15, context=context) as response:
        return response.read().decode("utf-8")


def _refresh_wazuh_token() -> None:
    global _WAZUH_CACHED_TOKEN

    base_url = os.getenv("WAZUH_API_URL", "").rstrip("/")
    if not base_url:
        raise Exception("WAZUH_API_URL is not configured.")
    user = os.getenv("WAZUH_API_USER", "").strip()
    password = os.getenv("WAZUH_API_PASSWORD", "").strip()
    if not user or not password:
        return

    url = f"{base_url}/security/user/authenticate"
    raw = f"{user}:{password}".encode("utf-8")
    headers = {"Authorization": f"Basic {base64.b64encode(raw).decode('ascii')}"}
    verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "false").lower() in ("1", "true", "yes")
    context = None if verify_ssl else ssl._create_unverified_context()
    req = request.Request(url, headers=headers, method="POST")
    try:
        with request.urlopen(req, timeout=15, context=context) as response:
            payload = response.read().decode("utf-8")
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise Exception(f"Wazuh auth error {exc.code}: {body}") from exc
    except URLError as exc:
        raise Exception(f"Wazuh auth connection error: {exc.reason}") from exc

    data = _parse_wazuh_payload(payload).get("data", {})
    token = data.get("token") if isinstance(data, dict) else None
    if not token:
        raise Exception("Wazuh auth response did not include a token.")
    _WAZUH_CACHED_TOKEN = token


def _wazuh_get_json(endpoint: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    base_url = _wazuh_base_url()
    try:
        raw = _wazuh_request_raw(base_url, endpoint, params)
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        if exc.code == 401 and not os.getenv("WAZUH_API_TOKEN"):
            _WAZUH_CACHED_TOKEN = None
            _refresh_wazuh_token()
            raw = _wazuh_request_raw(base_url, endpoint, params)
            return _parse_wazuh_payload(raw)
        if exc.code == 404 and not os.getenv("WAZUH_API_PREFIX"):
            for prefix in ("/api/v4", "/v4"):
                candidate = f"{os.getenv('WAZUH_API_URL', '').rstrip('/')}{prefix}"
                try:
                    raw = _wazuh_request_raw(candidate, endpoint, params)
                except HTTPError as inner:
                    if inner.code == 404:
                        continue
                    inner_body = inner.read().decode("utf-8", errors="replace")
                    raise Exception(f"Wazuh API error {inner.code}: {inner_body}") from inner
                os.environ["WAZUH_API_PREFIX"] = prefix
                return _parse_wazuh_payload(raw)
            raise Exception(
                "Wazuh API returned 404. Tried prefixes /api/v4 and /v4. "
                "Set WAZUH_API_PREFIX to the correct base path."
            ) from exc
        raise Exception(f"Wazuh API error {exc.code}: {body}") from exc
    except URLError as exc:
        raise Exception(f"Wazuh API connection error: {exc.reason}") from exc
    return _parse_wazuh_payload(raw)


def _latest_alert() -> dict[str, Any] | None:
    endpoint = os.getenv("WAZUH_ALERTS_ENDPOINT", "/alerts").strip()
    if not endpoint.startswith("/"):
        endpoint = f"/{endpoint}"
    payload = _wazuh_get_json(endpoint, params={"limit": 1, "sort": "-timestamp"})
    data = payload.get("data", {}) if isinstance(payload.get("data", {}), dict) else {}
    items = data.get("affected_items", []) if isinstance(data.get("affected_items", []), list) else []
    return items[0] if items else None


def _alert_fingerprint(alert: dict[str, Any]) -> str:
    canonical = json.dumps(alert, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def run():
    """
    Run the crew.
    """
    inputs = _security_inputs()

    try:
        LatestAiDevelopment().crew().kickoff(inputs=inputs)
    except Exception as e:
        raise Exception(f"An error occurred while running the crew: {e}")


def train():
    """
    Train the crew for a given number of iterations.
    """
    inputs = _security_inputs()
    try:
        LatestAiDevelopment().crew().train(n_iterations=int(sys.argv[1]), filename=sys.argv[2], inputs=inputs)

    except Exception as e:
        raise Exception(f"An error occurred while training the crew: {e}")

def replay():
    """
    Replay the crew execution from a specific task.
    """
    try:
        LatestAiDevelopment().crew().replay(task_id=sys.argv[1])

    except Exception as e:
        raise Exception(f"An error occurred while replaying the crew: {e}")

def test():
    """
    Test the crew execution and returns the results.
    """
    inputs = _security_inputs()

    try:
        LatestAiDevelopment().crew().test(n_iterations=int(sys.argv[1]), eval_llm=sys.argv[2], inputs=inputs)

    except Exception as e:
        raise Exception(f"An error occurred while testing the crew: {e}")

def run_with_trigger():
    """
    Run the crew with trigger payload.
    """
    if len(sys.argv) < 2:
        raise Exception("No trigger payload provided. Please provide JSON payload as argument.")

    try:
        trigger_payload = json.loads(sys.argv[1])
    except json.JSONDecodeError:
        raise Exception("Invalid JSON payload provided as argument")

    inputs = _security_inputs()
    inputs["crewai_trigger_payload"] = trigger_payload

    try:
        result = LatestAiDevelopment().crew().kickoff(inputs=inputs)
        return result
    except Exception as e:
        raise Exception(f"An error occurred while running the crew with trigger: {e}")


def watch():
    """
    Watch Wazuh alerts and trigger the crew when a new alert arrives.
    """
    interval = float(os.getenv("SEC_AGENT_WATCH_INTERVAL", "10"))
    last_fingerprint: str | None = None

    while True:
        alert = _latest_alert()
        if alert:
            fingerprint = _alert_fingerprint(alert)
            if fingerprint != last_fingerprint:
                inputs = _security_inputs()
                inputs["raw_alert"] = json.dumps(alert, ensure_ascii=False)
                LatestAiDevelopment().crew().kickoff(inputs=inputs)
                last_fingerprint = fingerprint
        time.sleep(interval)
