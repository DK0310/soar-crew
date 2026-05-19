from __future__ import annotations

import os
from typing import Any

from crewai import Agent, Crew, LLM, Process, Task
from crewai.agents.agent_builder.base_agent import BaseAgent
from crewai.project import CrewBase, agent, crew, task, tool
from crewai.tools import BaseTool

from latest_ai_development.tools import get_tool_registry


@CrewBase
class LatestAiDevelopment:
    """SOC multi-layer crew."""

    agents_config = "config/agents.yaml"
    tasks_config = "config/tasks.yaml"

    agents: list[BaseAgent]
    tasks: list[Task]

    def _tool_registry(self) -> dict[str, Any]:
        return get_tool_registry()

    def _agent_llm(self) -> LLM:
        model_name = os.getenv("OLLAMA_MODEL", "llama3.1:8b").strip()
        base_url = os.getenv("OLLAMA_HOST", os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")).rstrip("/")
        if not base_url.endswith("/v1"):
            base_url = f"{base_url}/v1"
        api_key = os.getenv("OLLAMA_API_KEY", "ollama")
        return LLM(model=f"ollama/{model_name}", base_url=base_url, api_key=api_key)

    def _resolve_tools(self, task_key: str) -> list[Any]:
        configured_tools = self.tasks_config[task_key].get("tools", [])
        if configured_tools and isinstance(configured_tools, list):
            if all(isinstance(item, BaseTool) for item in configured_tools):
                return configured_tools

        registry = self._tool_registry()
        resolved: list[BaseTool] = []
        for tool_name in configured_tools:
            if isinstance(tool_name, str) and tool_name in registry:
                resolved.append(registry[tool_name])
        if not resolved:
            raise ValueError(f"No valid tools resolved for task '{task_key}'.")
        return resolved

    def _tool_names_for_task(self, task_key: str) -> list[str]:
        configured_tools = self.tasks_config[task_key].get("tools", [])
        names: list[str] = []
        for item in configured_tools:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, BaseTool):
                names.append(item.name)
        return names

    @tool
    def RuleEngine(self) -> BaseTool:
        return self._tool_registry()["RuleEngine"]

    @tool
    def SecurityIncidentFormatterTool(self) -> BaseTool:
        return self._tool_registry()["SecurityIncidentFormatterTool"]

    @tool
    def MITREAttackMappingTool(self) -> BaseTool:
        return self._tool_registry()["MITREAttackMappingTool"]

    @tool
    def ThreatIntelAPITool(self) -> BaseTool:
        return self._tool_registry()["ThreatIntelAPITool"]

    @tool
    def OllamaLLM(self) -> BaseTool:
        return self._tool_registry()["OllamaLLM"]

    @tool
    def GeminiLLM(self) -> BaseTool:
        return self._tool_registry()["GeminiLLM"]

    @tool
    def VectorStore(self) -> BaseTool:
        return self._tool_registry()["VectorStore"]

    @tool
    def WazuhClient(self) -> BaseTool:
        return self._tool_registry()["WazuhClient"]

    @tool
    def FileReadTool(self) -> BaseTool:
        return self._tool_registry()["FileReadTool"]

    @tool
    def SharedState(self) -> BaseTool:
        return self._tool_registry()["SharedState"]

    def _task_config(self, task_key: str) -> dict[str, Any]:
        raw: dict[str, Any] = dict(self.tasks_config[task_key])
        tool_names = self._tool_names_for_task(task_key)
        raw.pop("tools", None)
        raw["tools"] = self._resolve_tools(task_key)

        layer = raw.pop("layer", None)
        rationale = raw.pop("design_rationale", None)
        run_condition = raw.pop("run_condition", None)
        requires_approval = raw.pop("requires_approval", None)
        external_api_access = raw.pop("external_api_access", None)

        notes: list[str] = []
        if layer:
            notes.append(f"Layer: {layer}")
        if run_condition:
            notes.append(
                f"Run condition: {run_condition}. If condition is not met, return "
                "a structured SKIPPED response with reason."
            )
        if requires_approval is not None:
            notes.append(f"requires_approval: {requires_approval}")
        if external_api_access is not None:
            notes.append(f"external_api_access: {external_api_access}")
        if rationale:
            notes.append(f"Design rationale: {rationale}")

        if notes:
            raw["description"] = f"{raw['description']}\n\n" + "\n".join(f"- {note}" for note in notes)

        if tool_names:
            raw["expected_output"] = (
                f"{raw['expected_output']}\n\nRequired tools to use: {', '.join(tool_names)}."
            )
        return raw

    @agent
    def triage_analyst(self) -> Agent:
        return Agent(
            config=self.agents_config["triage_analyst"],  # type: ignore[index]
            llm=self._agent_llm(),
            tools=self._resolve_tools("triage_alert_processing"),
            verbose=True,
        )

    @agent
    def threat_intel_analyst(self) -> Agent:
        return Agent(
            config=self.agents_config["threat_intel_analyst"],  # type: ignore[index]
            llm=self._agent_llm(),
            tools=self._resolve_tools("threat_intel_enrichment"),
            verbose=True,
        )

    @agent
    def incident_responder(self) -> Agent:
        return Agent(
            config=self.agents_config["incident_responder"],  # type: ignore[index]
            llm=self._agent_llm(),
            tools=self._resolve_tools("incident_response_planning"),
            verbose=True,
        )

    @agent
    def forensic_investigator(self) -> Agent:
        return Agent(
            config=self.agents_config["forensic_investigator"],  # type: ignore[index]
            llm=self._agent_llm(),
            tools=self._resolve_tools("forensic_investigation"),
            verbose=True,
        )

    @agent
    def false_positive_reviewer(self) -> Agent:
        return Agent(
            config=self.agents_config["false_positive_reviewer"],  # type: ignore[index]
            llm=self._agent_llm(),
            tools=self._resolve_tools("false_positive_review"),
            verbose=True,
        )

    @agent
    def soc_leader(self) -> Agent:
        return Agent(
            config=self.agents_config["soc_leader"],  # type: ignore[index]
            llm=self._agent_llm(),
            tools=self._resolve_tools("soc_leader_synthesis"),
            verbose=True,
        )

    @task
    def triage_alert_processing(self) -> Task:
        return Task(config=self._task_config("triage_alert_processing"))

    @task
    def false_positive_review(self) -> Task:
        return Task(config=self._task_config("false_positive_review"))

    @task
    def threat_intel_enrichment(self) -> Task:
        return Task(config=self._task_config("threat_intel_enrichment"))

    @task
    def forensic_investigation(self) -> Task:
        return Task(config=self._task_config("forensic_investigation"))

    @task
    def incident_response_planning(self) -> Task:
        return Task(config=self._task_config("incident_response_planning"))

    @task
    def soc_leader_synthesis(self) -> Task:
        return Task(config=self._task_config("soc_leader_synthesis"))

    @crew
    def crew(self) -> Crew:
        """Build and run SOC crew pipeline."""
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True,
        )
