from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
from pathlib import Path
from typing import Any, Literal, Type
from urllib import parse, request
from urllib.error import HTTPError, URLError

from crewai.tools import BaseTool
from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parents[3]
ENV_PATH = PROJECT_ROOT / ".env"
SHARED_STATE_PATH = PROJECT_ROOT / ".shared_state.json"
LOCAL_VECTOR_STORE_PATH = PROJECT_ROOT / "data" / "vector_store.json"


def _load_env_file(path: Path = ENV_PATH) -> None:
    if not path.exists():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _json_dumps(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _json_loads(text: str, field_name: str) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{field_name} must be a valid JSON object string.") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{field_name} must be a JSON object.")
    return value


def _read_json_file(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}.") from exc


def _write_json_file(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_json_dumps(data), encoding="utf-8")


def _http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    timeout: int = 15,
    verify_ssl: bool = True,
) -> dict[str, Any]:
    query = parse.urlencode(params or {})
    full_url = f"{url}?{query}" if query else url
    req = request.Request(full_url, headers=headers or {}, method="GET")
    context = None if verify_ssl else ssl._create_unverified_context()
    try:
        with request.urlopen(req, timeout=timeout, context=context) as response:
            raw = response.read().decode("utf-8")
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise ValueError(f"HTTP {exc.code} from {url}: {body}") from exc
    except URLError as exc:
        raise ValueError(f"Cannot reach {url}: {exc.reason}") from exc
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Expected JSON response from {url}.") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"Expected JSON object response from {url}.")
    return payload


def _http_post_json(
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 30,
) -> dict[str, Any]:
    data = json.dumps(payload or {}).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    req_headers.update(headers or {})
    req = request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with request.urlopen(req, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise ValueError(f"HTTP {exc.code} from {url}: {body}") from exc
    except URLError as exc:
        raise ValueError(f"Cannot reach {url}: {exc.reason}") from exc
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Expected JSON response from {url}.") from exc
    if not isinstance(body, dict):
        raise ValueError(f"Expected JSON object response from {url}.")
    return body


def _get_nested(data: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        current: Any = data
        valid = True
        for part in path.split("."):
            if not isinstance(current, dict) or part not in current:
                valid = False
                break
            current = current[part]
        if valid and current is not None:
            return current
    return None


def _event_text(data: dict[str, Any]) -> str:
    return _json_dumps(data).lower()


def _is_internal_ip(ip_value: str) -> bool:
    ip = ipaddress.ip_address(ip_value)
    return bool(
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    )


def _resolve_project_path(path: str) -> Path:
    p = Path(path)
    resolved = p.resolve() if p.is_absolute() else (PROJECT_ROOT / p).resolve()
    if PROJECT_ROOT not in resolved.parents and resolved != PROJECT_ROOT:
        raise ValueError("Path must stay inside project root.")
    return resolved


def _tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-zA-Z0-9_.-]+", text.lower()))


_load_env_file()


class RuleEngineInput(BaseModel):
    alert_json: str = Field(..., description="Raw alert JSON object.")
    mode: Literal["risk", "whitelist", "frequency"] = Field(default="risk")
    frequency_count: int = Field(default=1, ge=0)
    frequency_window_minutes: int = Field(default=60, ge=1)


class RuleEngineTool(BaseTool):
    name: str = "RuleEngine"
    description: str = "Deterministic risk, whitelist, and alert-frequency engine."
    args_schema: Type[BaseModel] = RuleEngineInput

    def _run(
        self,
        alert_json: str,
        mode: Literal["risk", "whitelist", "frequency"] = "risk",
        frequency_count: int = 1,
        frequency_window_minutes: int = 60,
    ) -> str:
        alert = _json_loads(alert_json, "alert_json")
        if mode == "risk":
            return self._risk(alert)
        if mode == "whitelist":
            return self._whitelist(alert)
        return self._frequency(alert, frequency_count, frequency_window_minutes)

    def _risk(self, alert: dict[str, Any]) -> str:
        score = 0
        reasons: list[str] = []

        severity = _get_nested(alert, "rule.level", "severity")
        if isinstance(severity, (int, float)):
            if severity >= 12:
                score += 70
                reasons.append("severity >= 12")
            elif severity >= 8:
                score += 45
                reasons.append("severity >= 8")
            elif severity >= 4:
                score += 25
                reasons.append("severity >= 4")
            else:
                score += 10
                reasons.append("severity < 4")

        text = _event_text(alert)
        high_words = (
            "ransomware",
            "lateral movement",
            "privilege escalation",
            "command and control",
            "c2",
            "exfiltration",
            "backdoor",
        )
        medium_words = ("brute force", "password spray", "port scan", "failed login", "phishing")
        if any(word in text for word in high_words):
            score += 30
            reasons.append("matched high-risk keyword")
        elif any(word in text for word in medium_words):
            score += 15
            reasons.append("matched medium-risk keyword")

        src_ip = _get_nested(alert, "source.ip", "srcip", "data.srcip")
        if isinstance(src_ip, str):
            try:
                if not _is_internal_ip(src_ip):
                    score += 10
                    reasons.append("external source ip")
            except ValueError:
                reasons.append("invalid source ip format")

        score = min(score, 100)
        risk_level = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
        return _json_dumps({"risk_level": risk_level, "risk_score": score, "reasons": reasons})

    def _whitelist(self, alert: dict[str, Any]) -> str:
        allow_ips = {
            item.strip() for item in os.getenv("RULE_WHITELIST_IPS", "").split(",") if item.strip()
        }
        allow_domains = {
            item.strip().lower()
            for item in os.getenv("RULE_WHITELIST_DOMAINS", "").split(",")
            if item.strip()
        }
        matches: list[dict[str, str]] = []
        ip_value = _get_nested(alert, "source.ip", "srcip", "data.srcip")
        if isinstance(ip_value, str) and ip_value in allow_ips:
            matches.append({"type": "ip", "value": ip_value})
        domain_value = _get_nested(alert, "domain", "destination.domain", "data.domain")
        if isinstance(domain_value, str) and domain_value.lower() in allow_domains:
            matches.append({"type": "domain", "value": domain_value.lower()})
        return _json_dumps({"whitelisted": bool(matches), "matches": matches})

    def _frequency(
        self,
        alert: dict[str, Any],
        frequency_count: int,
        frequency_window_minutes: int,
    ) -> str:
        threshold = int(os.getenv("ALERT_FATIGUE_THRESHOLD", "20"))
        alert_name = _get_nested(alert, "rule.description", "title", "event_type")
        return _json_dumps(
            {
                "alert_name": alert_name,
                "frequency_count": frequency_count,
                "window_minutes": frequency_window_minutes,
                "threshold": threshold,
                "alert_fatigue": frequency_count >= threshold,
            }
        )


class SecurityIncidentFormatterInput(BaseModel):
    alert_json: str = Field(..., description="Raw alert JSON object.")
    source_system: str = Field(default="wazuh")


class SecurityIncidentFormatterTool(BaseTool):
    name: str = "SecurityIncidentFormatterTool"
    description: str = "Normalize raw alert into common incident schema."
    args_schema: Type[BaseModel] = SecurityIncidentFormatterInput

    def _run(self, alert_json: str, source_system: str = "wazuh") -> str:
        alert = _json_loads(alert_json, "alert_json")
        canonical = json.dumps(alert, sort_keys=True, ensure_ascii=False)
        incident_id = _get_nested(alert, "id", "alert_id")
        if not isinstance(incident_id, str) or not incident_id.strip():
            incident_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]

        text = _event_text(alert)
        ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))
        domains = sorted(set(re.findall(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", text)))
        hashes = sorted(set(re.findall(r"\b[a-f0-9]{32,64}\b", text)))

        normalized = {
            "incident_id": incident_id,
            "source_system": source_system,
            "timestamp": _get_nested(alert, "@timestamp", "timestamp", "time"),
            "title": _get_nested(alert, "rule.description", "title", "event_type", "message"),
            "message": _get_nested(alert, "message", "full_log", "rule.description"),
            "source": {
                "ip": _get_nested(alert, "source.ip", "srcip", "data.srcip"),
                "host": _get_nested(alert, "host.name", "agent.name", "hostname"),
                "user": _get_nested(alert, "user.name", "data.user", "agent.name"),
            },
            "destination": {"ip": _get_nested(alert, "destination.ip", "dstip", "data.dstip")},
            "indicators": {"ips": ips, "domains": domains, "hashes": hashes},
            "raw_event": alert,
        }
        return _json_dumps(normalized)


class MITREAttackMappingInput(BaseModel):
    event_json: str = Field(..., description="Alert/incident JSON object.")
    include_mitigation: bool = Field(default=False)


class MITREAttackMappingTool(BaseTool):
    name: str = "MITREAttackMappingTool"
    description: str = "Deterministically map event patterns to MITRE ATT&CK techniques."
    args_schema: Type[BaseModel] = MITREAttackMappingInput

    _MAPPINGS: list[dict[str, Any]] = [
        {
            "keywords": ("brute force", "failed login", "password spray"),
            "technique_id": "T1110",
            "technique_name": "Brute Force",
            "tactic": "Credential Access",
            "mitigation": "Use MFA and account lockout.",
        },
        {
            "keywords": ("scan", "port scan", "service discovery", "recon"),
            "technique_id": "T1595",
            "technique_name": "Active Scanning",
            "tactic": "Reconnaissance",
            "mitigation": "Rate-limit probes and monitor scans.",
        },
        {
            "keywords": ("c2", "command and control", "beacon"),
            "technique_id": "T1071",
            "technique_name": "Application Layer Protocol",
            "tactic": "Command and Control",
            "mitigation": "Filter outbound traffic and sinkhole domains.",
        },
        {
            "keywords": ("powershell", "script interpreter", "shell"),
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "tactic": "Execution",
            "mitigation": "Restrict script execution policies.",
        },
        {
            "keywords": ("exfiltration", "data leak"),
            "technique_id": "T1041",
            "technique_name": "Exfiltration Over C2 Channel",
            "tactic": "Exfiltration",
            "mitigation": "Use DLP and monitor outbound anomalies.",
        },
    ]

    def _run(self, event_json: str, include_mitigation: bool = False) -> str:
        event = _json_loads(event_json, "event_json")
        text = _event_text(event)
        matches: list[dict[str, str]] = []
        seen: set[str] = set()
        for row in self._MAPPINGS:
            if any(word in text for word in row["keywords"]):
                if row["technique_id"] in seen:
                    continue
                seen.add(row["technique_id"])
                item = {
                    "technique_id": row["technique_id"],
                    "technique_name": row["technique_name"],
                    "tactic": row["tactic"],
                }
                if include_mitigation:
                    item["mitigation"] = row["mitigation"]
                matches.append(item)
        return _json_dumps({"mitre_techniques": matches})


class ThreatIntelAPIInput(BaseModel):
    ip: str = Field(..., description="IP address to enrich.")
    include_virustotal: bool = Field(default=True)
    include_abuseipdb: bool = Field(default=True)


class ThreatIntelAPITool(BaseTool):
    name: str = "ThreatIntelAPITool"
    description: str = "Classify IP and enrich from VirusTotal + AbuseIPDB."
    args_schema: Type[BaseModel] = ThreatIntelAPIInput

    def _run(
        self,
        ip: str,
        include_virustotal: bool = True,
        include_abuseipdb: bool = True,
    ) -> str:
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError("ip must be a valid IPv4/IPv6 value.") from exc
        classification = "internal" if _is_internal_ip(str(parsed)) else "external"
        output: dict[str, Any] = {"ip": str(parsed), "classification": classification}
        if classification == "internal":
            output["note"] = "Internal IP detected; skipped external intel lookup."
            return _json_dumps(output)

        timeout = int(os.getenv("THREAT_INTEL_TIMEOUT", "15"))
        vt_key = os.getenv("VT_API_KEY", "").strip()
        abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

        if include_virustotal:
            if not vt_key:
                output["virustotal"] = {"configured": False, "error": "VT_API_KEY is missing."}
            else:
                response = _http_get_json(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{parsed}",
                    headers={"x-apikey": vt_key},
                    timeout=timeout,
                )
                attrs = response.get("data", {}).get("attributes", {})
                output["virustotal"] = {
                    "configured": True,
                    "reputation": attrs.get("reputation"),
                    "last_analysis_stats": attrs.get("last_analysis_stats"),
                    "country": attrs.get("country"),
                    "as_owner": attrs.get("as_owner"),
                }

        if include_abuseipdb:
            if not abuse_key:
                output["abuseipdb"] = {"configured": False, "error": "ABUSEIPDB_API_KEY is missing."}
            else:
                response = _http_get_json(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": abuse_key, "Accept": "application/json"},
                    params={"ipAddress": str(parsed), "maxAgeInDays": "90"},
                    timeout=timeout,
                )
                data = response.get("data", {})
                output["abuseipdb"] = {
                    "configured": True,
                    "abuse_confidence_score": data.get("abuseConfidenceScore"),
                    "total_reports": data.get("totalReports"),
                    "country_code": data.get("countryCode"),
                    "usage_type": data.get("usageType"),
                    "domain": data.get("domain"),
                }

        return _json_dumps(output)


class OllamaLLMInput(BaseModel):
    prompt: str = Field(..., description="Prompt content for local Ollama model.")
    system_instruction: str | None = Field(default=None)
    model: str | None = Field(default=None)
    temperature: float = Field(default=0.2, ge=0.0, le=2.0)


class OllamaLLMTool(BaseTool):
    name: str = "OllamaLLM"
    description: str = "Local Ollama synthesis/reasoning tool using OLLAMA_BASE_URL."
    args_schema: Type[BaseModel] = OllamaLLMInput

    def _run(
        self,
        prompt: str,
        system_instruction: str | None = None,
        model: str | None = None,
        temperature: float = 0.2,
    ) -> str:
        base_url = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
        model_name = (model or os.getenv("OLLAMA_MODEL", "llama3.1:8b")).strip()
        timeout = int(os.getenv("OLLAMA_TIMEOUT", "120"))
        payload: dict[str, Any] = {
            "model": model_name,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": temperature},
        }
        if system_instruction:
            payload["system"] = system_instruction

        response = _http_post_json(f"{base_url}/api/generate", payload=payload, timeout=timeout)
        output = response.get("response")
        if not isinstance(output, str) or not output.strip():
            raise ValueError(
                "Ollama response does not include `response` text. "
                "Make sure Ollama is running and model is available."
            )
        return _json_dumps({"model": model_name, "output": output})


class VectorStoreInput(BaseModel):
    operation: Literal["upsert", "search", "clear"] = Field(default="search")
    incident_id: str | None = Field(default=None)
    text: str | None = Field(default=None)
    metadata_json: str = Field(default="{}")
    query: str | None = Field(default=None)
    top_k: int = Field(default=3, ge=1, le=50)


class VectorStoreTool(BaseTool):
    name: str = "VectorStore"
    description: str = "Vector store over Chroma Cloud with local deterministic fallback."
    args_schema: Type[BaseModel] = VectorStoreInput

    def _run(
        self,
        operation: Literal["upsert", "search", "clear"] = "search",
        incident_id: str | None = None,
        text: str | None = None,
        metadata_json: str = "{}",
        query: str | None = None,
        top_k: int = 3,
    ) -> str:
        metadata = _json_loads(metadata_json, "metadata_json")
        backend = os.getenv("VECTOR_STORE_BACKEND", "local").strip().lower()

        if backend == "chroma_cloud":
            try:
                return self._run_chroma_cloud(operation, incident_id, text, metadata, query, top_k)
            except Exception as exc:
                local = self._run_local(operation, incident_id, text, metadata, query, top_k)
                fallback = _json_loads(local, "fallback_local_result")
                fallback["warning"] = f"Chroma Cloud unavailable, used local fallback: {exc}"
                return _json_dumps(fallback)
        return self._run_local(operation, incident_id, text, metadata, query, top_k)

    def _run_chroma_cloud(
        self,
        operation: Literal["upsert", "search", "clear"],
        incident_id: str | None,
        text: str | None,
        metadata: dict[str, Any],
        query: str | None,
        top_k: int,
    ) -> str:
        try:
            import chromadb
        except ImportError as exc:
            raise ValueError("chromadb package is required for VECTOR_STORE_BACKEND=chroma_cloud.") from exc

        api_key = os.getenv("CHROMA_API_KEY", "").strip()
        tenant = os.getenv("CHROMA_TENANT", "").strip()
        database = os.getenv("CHROMA_DATABASE", "").strip()
        collection_name = os.getenv("CHROMA_COLLECTION", "security-incidents").strip()
        if not api_key or not tenant or not database:
            raise ValueError("CHROMA_API_KEY, CHROMA_TENANT, and CHROMA_DATABASE are required.")

        cloud_ctor = getattr(chromadb, "CloudClient", None)
        if cloud_ctor is None:
            raise ValueError("Installed chromadb does not expose CloudClient.")

        client = cloud_ctor(api_key=api_key, tenant=tenant, database=database)
        collection = client.get_or_create_collection(name=collection_name)

        if operation == "upsert":
            if not incident_id or not text:
                raise ValueError("incident_id and text are required for upsert.")
            collection.upsert(ids=[incident_id], documents=[text], metadatas=[metadata])
            return _json_dumps({"status": "upserted", "id": incident_id, "backend": "chroma_cloud"})

        if operation == "search":
            if not query:
                raise ValueError("query is required for search.")
            result = collection.query(query_texts=[query], n_results=top_k)
            ids = result.get("ids", [[]])
            docs = result.get("documents", [[]])
            metas = result.get("metadatas", [[]])
            dists = result.get("distances", [[]])
            rows: list[dict[str, Any]] = []
            for idx, item_id in enumerate(ids[0] if ids else []):
                distance = (dists[0][idx] if dists and dists[0] and idx < len(dists[0]) else None)
                score = None if distance is None else round(max(0.0, 1.0 - float(distance)), 4)
                rows.append(
                    {
                        "id": item_id,
                        "score": score,
                        "text": docs[0][idx] if docs and docs[0] and idx < len(docs[0]) else "",
                        "metadata": metas[0][idx] if metas and metas[0] and idx < len(metas[0]) else {},
                    }
                )
            return _json_dumps({"backend": "chroma_cloud", "query": query, "results": rows, "count": len(rows)})

        if operation == "clear":
            existing = collection.get(include=[])
            ids = existing.get("ids", []) if isinstance(existing, dict) else []
            if ids:
                collection.delete(ids=ids)
            return _json_dumps({"status": "cleared", "backend": "chroma_cloud", "deleted_ids": len(ids)})

        raise ValueError(f"Unsupported operation: {operation}")

    def _run_local(
        self,
        operation: Literal["upsert", "search", "clear"],
        incident_id: str | None,
        text: str | None,
        metadata: dict[str, Any],
        query: str | None,
        top_k: int,
    ) -> str:
        local_path = _resolve_project_path(os.getenv("VECTOR_STORE_PATH", str(LOCAL_VECTOR_STORE_PATH)))
        docs = _read_json_file(local_path, default=[])
        if not isinstance(docs, list):
            raise ValueError("Local vector store file must contain an array.")

        if operation == "clear":
            _write_json_file(local_path, [])
            return _json_dumps({"status": "cleared", "backend": "local", "path": str(local_path)})

        if operation == "upsert":
            if not incident_id or not text:
                raise ValueError("incident_id and text are required for upsert.")
            docs = [doc for doc in docs if isinstance(doc, dict) and doc.get("id") != incident_id]
            docs.append({"id": incident_id, "text": text, "metadata": metadata})
            _write_json_file(local_path, docs)
            return _json_dumps(
                {"status": "upserted", "backend": "local", "id": incident_id, "path": str(local_path)}
            )

        if not query:
            raise ValueError("query is required for search.")
        query_tokens = _tokenize(query)
        scored: list[dict[str, Any]] = []
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            content = str(doc.get("text", ""))
            tokens = _tokenize(content)
            if not tokens or not query_tokens:
                score = 0.0
            else:
                score = len(tokens & query_tokens) / len(tokens | query_tokens)
            if score > 0:
                scored.append(
                    {
                        "id": doc.get("id"),
                        "score": round(score, 4),
                        "text": content,
                        "metadata": doc.get("metadata", {}),
                    }
                )
        scored.sort(key=lambda row: row["score"], reverse=True)
        return _json_dumps(
            {
                "backend": "local",
                "query": query,
                "results": scored[:top_k],
                "count": len(scored),
                "path": str(local_path),
            }
        )


class WazuhClientInput(BaseModel):
    endpoint: str = Field(default="/alerts")
    query_params_json: str = Field(default="{}")


class WazuhClientTool(BaseTool):
    name: str = "WazuhClient"
    description: str = "Query Wazuh API for timeline and incident context."
    args_schema: Type[BaseModel] = WazuhClientInput

    def _run(self, endpoint: str = "/alerts", query_params_json: str = "{}") -> str:
        base_url = os.getenv("WAZUH_API_URL", "").rstrip("/")
        if not base_url:
            raise ValueError("WAZUH_API_URL is not configured.")
        params = _json_loads(query_params_json, "query_params_json")
        token = os.getenv("WAZUH_API_TOKEN", "").strip()
        user = os.getenv("WAZUH_API_USER", "").strip()
        password = os.getenv("WAZUH_API_PASSWORD", "").strip()
        verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "false").lower() in ("1", "true", "yes")
        headers: dict[str, str] = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif user and password:
            credentials = f"{user}:{password}".encode("utf-8")
            headers["Authorization"] = f"Basic {base64.b64encode(credentials).decode('ascii')}"

        payload = _http_get_json(
            f"{base_url}{endpoint}",
            headers=headers,
            params=params,
            timeout=15,
            verify_ssl=verify_ssl,
        )
        return _json_dumps(payload)


class FileReadInput(BaseModel):
    path: str = Field(..., description="File path under project root.")
    start_line: int = Field(default=1, ge=1)
    end_line: int = Field(default=200, ge=1)


class FileReadTool(BaseTool):
    name: str = "FileReadTool"
    description: str = "Read forensic log files safely with line range."
    args_schema: Type[BaseModel] = FileReadInput

    def _run(self, path: str, start_line: int = 1, end_line: int = 200) -> str:
        resolved = _resolve_project_path(path)
        if not resolved.exists() or not resolved.is_file():
            raise ValueError(f"File not found: {resolved}")
        if end_line < start_line:
            raise ValueError("end_line must be >= start_line.")
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
        start = start_line - 1
        end = min(end_line, len(lines))
        return "\n".join(f"{line_no + 1}. {lines[line_no]}" for line_no in range(start, end))


class SharedStateInput(BaseModel):
    operation: Literal["get", "set", "delete", "list"] = Field(default="get")
    key: str | None = Field(default=None)
    value: str | None = Field(default=None)


class SharedStateTool(BaseTool):
    name: str = "SharedState"
    description: str = "Shared JSON state store for cross-agent context."
    args_schema: Type[BaseModel] = SharedStateInput

    def _run(
        self,
        operation: Literal["get", "set", "delete", "list"] = "get",
        key: str | None = None,
        value: str | None = None,
    ) -> str:
        state = _read_json_file(SHARED_STATE_PATH, default={})
        if not isinstance(state, dict):
            raise ValueError("Shared state content must be a JSON object.")

        if operation == "list":
            return _json_dumps(state)
        if not key:
            raise ValueError("key is required for get/set/delete.")
        if operation == "get":
            return _json_dumps({"key": key, "value": state.get(key)})
        if operation == "set":
            state[key] = value
            _write_json_file(SHARED_STATE_PATH, state)
            return _json_dumps({"status": "updated", "key": key, "value": value})
        if operation == "delete":
            existed = key in state
            if existed:
                del state[key]
                _write_json_file(SHARED_STATE_PATH, state)
            return _json_dumps({"status": "deleted" if existed else "missing", "key": key})
        raise ValueError(f"Unsupported operation: {operation}")


TOOL_REGISTRY: dict[str, BaseTool] = {
    "RuleEngine": RuleEngineTool(),
    "SecurityIncidentFormatterTool": SecurityIncidentFormatterTool(),
    "MITREAttackMappingTool": MITREAttackMappingTool(),
    "ThreatIntelAPITool": ThreatIntelAPITool(),
    "OllamaLLM": OllamaLLMTool(),
    "GeminiLLM": OllamaLLMTool(),
    "VectorStore": VectorStoreTool(),
    "WazuhClient": WazuhClientTool(),
    "FileReadTool": FileReadTool(),
    "SharedState": SharedStateTool(),
}


def get_tool_registry() -> dict[str, BaseTool]:
    return TOOL_REGISTRY.copy()


def get_all_tools() -> list[BaseTool]:
    return list(TOOL_REGISTRY.values())
