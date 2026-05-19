# LatestAiDevelopment Crew

Welcome to the LatestAiDevelopment Crew project, powered by [crewAI](https://crewai.com). This template is designed to help you set up a multi-agent AI system with ease, leveraging the powerful and flexible framework provided by crewAI. Our goal is to enable your agents to collaborate effectively on complex tasks, maximizing their collective intelligence and capabilities.

## Installation

Ensure you have Python >=3.10 <3.14 installed on your system. This project uses [UV](https://docs.astral.sh/uv/) for dependency management and package handling, offering a seamless setup and execution experience.

First, if you haven't already, install uv:

```bash
pip install uv
```

Next, navigate to your project directory and install the dependencies:

(Optional) Lock the dependencies and install them by using the CLI command:
```bash
crewai install
```
### Customizing

**Add your runtime settings into `.env`**:
- `OLLAMA_BASE_URL`, `OLLAMA_MODEL` (for local LLM)
- `VT_API_KEY`
- `ABUSEIPDB_API_KEY`
- `WAZUH_API_URL` (+ `WAZUH_API_USER`/`WAZUH_API_PASSWORD` or `WAZUH_API_TOKEN`)
- `CHROMA_API_KEY`, `CHROMA_TENANT`, `CHROMA_DATABASE`, `CHROMA_COLLECTION`

- Modify `src/latest_ai_development/config/agents.yaml` to define your agents
- Modify `src/latest_ai_development/config/tasks.yaml` to define your tasks
- Modify `src/latest_ai_development/crew.py` to add your own logic, tools and specific args
- Modify `src/latest_ai_development/main.py` to add custom inputs for your agents and tasks

## Running the Project

To kickstart your crew of AI agents and begin task execution, run this from the root folder of your project:

```bash
$ crewai run
```

This command initializes the SOC multi-layer crew and executes:
1. triage + normalization + MITRE mapping
2. false-positive review
3. threat intel enrichment
4. forensic investigation (with HIGH-risk skip logic instruction)
5. incident response planning
6. SOC leader synthesis

Optional runtime inputs can be passed through environment variables:
- `SEC_AGENT_ALERT_JSON` (JSON string)
- `SEC_AGENT_ALERT_FREQUENCY_COUNT` (integer)
- `SEC_AGENT_LOG_FILE_PATH` (relative/absolute file path inside project)

### Auto-run on new Wazuh alerts

Run a lightweight poller that calls the crew whenever a new alert arrives:

```bash
$ uv run watch
```

Optional env tuning:
- `SEC_AGENT_WATCH_INTERVAL` (seconds, default 10)

## Understanding Your Crew

The latest-ai-development Crew is composed of multiple AI agents, each with unique roles, goals, and tools. These agents collaborate on a series of tasks, defined in `config/tasks.yaml`, leveraging their collective skills to achieve complex objectives. The `config/agents.yaml` file outlines the capabilities and configurations of each agent in your crew.

## Support

For support, questions, or feedback regarding the LatestAiDevelopment Crew or crewAI.
- Visit our [documentation](https://docs.crewai.com)
- Reach out to us through our [GitHub repository](https://github.com/joaomdmoura/crewai)
- [Join our Discord](https://discord.com/invite/X4JWnZnxPb)
- [Chat with our docs](https://chatg.pt/DWjSBZn)

Let's create wonders together with the power and simplicity of crewAI.
