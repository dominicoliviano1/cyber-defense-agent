"""Planners turn a goal ("scan my network") into a Plan of tool calls.

- ``LLMPlanner`` asks a local Ollama model for JSON matching the Plan schema,
  validates it, retries once with the error, then falls back to rules.
- ``RulePlanner`` is deterministic keyword matching, so the agent still works
  when the small model fails or Ollama is not running.

A plan is only a proposal: every step still goes through ``Policy``.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from typing import Any, Literal

import httpx
import psutil
from pydantic import BaseModel, Field, ValidationError

from cda.config import Scope, ScopeError
from cda.models import Plan, ToolCall
from cda.tools.base import Tool
from cda.util.validation import IPAddress, IPNetwork, parse_ip, parse_target

OLLAMA_TIMEOUT = 180.0  # first call loads the model into RAM, which is slow on a laptop CPU
Chat = Callable[[list[dict[str, str]], dict[str, Any]], str]


class PlannerError(RuntimeError):
    """The model was unreachable or its output was not a valid plan."""


class PlanResult(BaseModel):
    plan: Plan
    source: Literal["llm", "llm_retry", "rules"]
    errors: list[str] = Field(default_factory=list)  # why the LLM attempts failed
    removed: list[ToolCall] = Field(default_factory=list)  # duplicate steps dropped


# --- validation -----------------------------------------------------------------


def plan_schema(registry: dict[str, Tool]) -> dict[str, Any]:
    """The Plan JSON schema, with ``tool`` restricted to registered tool names."""
    schema = Plan.model_json_schema()
    schema["$defs"]["ToolCall"]["properties"]["tool"]["enum"] = sorted(registry)
    return schema


def validate_plan(text: str, registry: dict[str, Tool]) -> Plan:
    """Parse model output into a Plan. Raises ``PlannerError`` explaining what is wrong."""
    try:
        plan = Plan.model_validate_json(text)
    except ValidationError as exc:
        raise PlannerError(_short_error(exc)) from exc
    for i, step in enumerate(plan.steps, start=1):
        tool = registry.get(step.tool)
        if tool is None:
            raise PlannerError(f"step {i}: unknown tool {step.tool!r}")
        try:
            tool.validate(step.args)
        except ValidationError as exc:
            raise PlannerError(f"step {i} ({step.tool}): {_short_error(exc)}") from exc
    return plan


def _short_error(exc: ValidationError) -> str:
    """Compact error text: short enough to feed back to a small model."""
    parts = []
    for err in exc.errors()[:3]:
        where = ".".join(str(p) for p in err["loc"]) or "input"
        parts.append(f"{where}: {err['msg']}")
    return "; ".join(parts)


# --- prompt -----------------------------------------------------------------------


def _describe_args(schema: dict[str, Any]) -> str:
    props = schema.get("properties", {})
    if not props:
        return "{}"
    parts = []
    for name, spec in props.items():
        kind = "|".join(f'"{v}"' for v in spec["enum"]) if "enum" in spec else spec.get("type", "")
        if "$ref" in spec:  # Literal fields are emitted as a reference to an enum definition
            ref = schema["$defs"][spec["$ref"].split("/")[-1]]
            kind = "|".join(f'"{v}"' for v in ref["enum"])
        parts.append(f'"{name}": {kind}')
    return "{" + ", ".join(parts) + "}"


def system_prompt(registry: dict[str, Tool], home_network: IPNetwork | None) -> str:
    net = str(home_network) if home_network else "unknown (ask the user for a CIDR)"
    example_net = str(home_network) if home_network else "192.168.1.0/24"
    tools = "\n".join(
        f"- {t.name} ({t.risk}): {t.description} "
        f"args: {_describe_args(t.args_schema.model_json_schema())}"
        for t in registry.values()
    )
    return f"""You plan security checks for a Windows PC and its local network.
Reply with JSON only: {{"reasoning_summary": "...", "steps": [{{"tool": "...", "args": {{...}}}}]}}
Tools (use only these, with exactly these args):
{tools}
Rules: use at most 5 steps; prefer read tools; only block an IP the user names;
reasoning_summary under 300 characters. The local network is {net}.
Example goal "scan my network": {{"reasoning_summary": "Scan the local network for open ports.", "steps": [{{"tool": "nmap_scan", "args": {{"target": "{example_net}", "profile": "top_ports"}}}}]}}
Example goal "check this pc": {{"reasoning_summary": "List listening ports and firewall rules.", "steps": [{{"tool": "list_listening_ports", "args": {{}}}}, {{"tool": "list_firewall_rules", "args": {{}}}}]}}"""  # noqa: E501


# --- Ollama -----------------------------------------------------------------------


class OllamaClient:
    def __init__(
        self,
        url: str,
        model: str,
        timeout: float = OLLAMA_TIMEOUT,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.model = model
        self._http = httpx.Client(base_url=url, timeout=timeout, transport=transport)

    def chat(self, messages: list[dict[str, str]], schema: dict[str, Any]) -> str:
        """One non-streaming chat call with structured output. Returns the reply text."""
        body = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": schema,
            "options": {"temperature": 0.1, "num_ctx": 4096},  # small context saves RAM
        }
        try:
            response = self._http.post("/api/chat", json=body)
            response.raise_for_status()
            return str(response.json()["message"]["content"])
        except httpx.HTTPStatusError as exc:
            raise PlannerError(
                f"Ollama error {exc.response.status_code}: {exc.response.text}"
            ) from exc
        except httpx.HTTPError as exc:
            raise PlannerError(f"cannot reach Ollama at {self._http.base_url}: {exc}") from exc
        except (ValueError, KeyError, TypeError) as exc:
            raise PlannerError(f"unexpected reply from Ollama: {exc}") from exc


class LLMPlanner:
    def __init__(
        self,
        chat: Chat,
        registry: dict[str, Tool],
        fallback: RulePlanner,
        home_network: IPNetwork | None = None,
    ) -> None:
        self.chat = chat
        self.registry = registry
        self.fallback = fallback
        self.home_network = home_network

    def plan(self, goal: str) -> PlanResult:
        messages = [
            {"role": "system", "content": system_prompt(self.registry, self.home_network)},
            {"role": "user", "content": goal},
        ]
        schema = plan_schema(self.registry)
        errors: list[str] = []
        for source in ("llm", "llm_retry"):
            try:
                text = self.chat(messages, schema)
            except PlannerError as exc:
                errors.append(str(exc))
                break  # Ollama is down or broken: retrying will not help
            try:
                plan = validate_plan(text, self.registry)
                return PlanResult(plan=plan, source=source, errors=errors)
            except PlannerError as exc:
                errors.append(str(exc))
                messages += [
                    {"role": "assistant", "content": text},
                    {
                        "role": "user",
                        "content": f"That plan was invalid: {exc}. Reply with corrected JSON only.",
                    },  # noqa: E501
                ]
        result = self.fallback.plan(goal)
        return result.model_copy(update={"errors": errors})


# --- home network -----------------------------------------------------------------


def pick_home_network(
    adapters: Iterable[tuple[str, str]],
    gateways: set[IPAddress],
    scope: Scope,
    max_addresses: int,
) -> IPNetwork | None:
    """The in-scope network of the adapter that holds a default gateway.

    Networks larger than ``max_addresses`` shrink to the /24 around this PC's IP.
    """
    for address, netmask in adapters:
        try:
            network = ipaddress.ip_network(f"{address}/{netmask}", strict=False)
        except ValueError:
            continue
        if not any(gw in network for gw in gateways):
            continue
        if network.num_addresses > max_addresses:
            network = ipaddress.ip_network(f"{address}/24", strict=False)
        try:
            return scope.check(network)
        except ScopeError:
            continue
    return None


def detect_home_network(scope: Scope, max_addresses: int) -> IPNetwork | None:
    """Read this PC's IPv4 adapters and gateway; None if it cannot be determined."""
    from cda.tools.firewall import default_gateways  # Windows route table reader
    from cda.util.proc import ProcError

    adapters = [
        (a.address, a.netmask)
        for addrs in psutil.net_if_addrs().values()
        for a in addrs
        if a.family == 2 and a.netmask  # 2 = AF_INET (IPv4)
    ]
    try:
        gateways = default_gateways()
    except (RuntimeError, ProcError):
        return None
    return pick_home_network(adapters, gateways, scope, max_addresses)


# --- rule-based planner --------------------------------------------------------------

PC_WORDS = ("this pc", "this computer", "my pc", "my computer", "this machine", "this laptop")
SCAN_WORDS = (
    "scan",
    "scanning",
    "network",
    "device",
    "devices",
    "host",
    "hosts",
    "port",
    "ports",
    "discover",
    "lan",
)
DISCOVER_WORDS = (
    "discover",
    "device",
    "devices",
    "host",
    "hosts",
    "who is",
    "what is on",
    "what's on",
)


def _targets(goal: str) -> list[str]:
    """Every IP or CIDR mentioned in the goal, as typed (minus trailing punctuation)."""
    found = []
    for token in re.split(r"[\s,;]+", goal):
        token = token.strip(".()[]'\"")
        try:
            parse_target(token)
        except ValueError:
            continue
        found.append(token)
    return found


class RulePlanner:
    def __init__(self, home_network: IPNetwork | None) -> None:
        self.home_network = home_network

    def plan(self, goal: str) -> PlanResult:
        g = goal.lower()
        targets = _targets(goal)
        steps: list[ToolCall] = []
        notes: list[str] = []

        if _has(g, ["unblock"]):
            notes.append("Unblocking is done by undoing the recorded block, not by a new plan.")
        elif _has(g, ["block"]):
            ips = [t for t in targets if "/" not in t and _is_ip(t)]
            steps += [ToolCall(tool="block_ip", args={"ip": ip}) for ip in ips]
            notes.append(f"Block {', '.join(ips)}." if ips else "Name the IP address to block.")
        else:
            if _has(g, PC_WORDS):
                steps += [
                    ToolCall(tool="list_listening_ports", args={}),
                    ToolCall(tool="list_firewall_rules", args={}),
                ]
                notes.append("List this PC's listening ports and firewall rules.")
            if _has(g, SCAN_WORDS) or targets:
                profile = "top_ports"
                if _has(g, DISCOVER_WORDS):
                    profile = "discover"
                if _has(g, ["service", "services", "version", "versions"]):
                    profile = "services"
                scan_targets = targets or ([str(self.home_network)] if self.home_network else [])
                steps += [
                    ToolCall(tool="nmap_scan", args={"target": t, "profile": profile})
                    for t in scan_targets
                ]
                notes.append(
                    f"Scan {', '.join(scan_targets)} ({profile})."
                    if scan_targets
                    else "Could not detect the local network; name a CIDR to scan."
                )
        if not notes:
            notes.append("Goal not recognised. Try 'scan my network' or 'check this pc'.")
        plan = Plan(reasoning_summary=" ".join(notes)[:300], steps=steps[:20])
        return PlanResult(plan=plan, source="rules")


def _has(text: str, words: Iterable[str]) -> bool:
    """Whole-word match, so "plan" does not count as "lan"."""
    return any(re.search(rf"\b{re.escape(w)}\b", text) for w in words)


def _is_ip(text: str) -> bool:
    try:
        parse_ip(text)
    except ValueError:
        return False
    return True
