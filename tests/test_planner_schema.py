"""Phase 5: planner output validation, retry, rule-based fallback, Ollama client (faked)."""

import ipaddress
import json
import os

import httpx
import pytest

from cda.config import Settings, default_scope
from cda.planner import (
    LLMPlanner,
    OllamaClient,
    PlannerError,
    RulePlanner,
    pick_home_network,
    plan_schema,
    system_prompt,
    validate_plan,
)
from cda.tools import build_registry

HOME = ipaddress.ip_network("192.168.1.0/24")
GOOD = json.dumps(
    {
        "reasoning_summary": "Scan the home network for common open ports.",
        "steps": [
            {"tool": "nmap_scan", "args": {"target": "192.168.1.0/24", "profile": "top_ports"}}
        ],
    }
)


@pytest.fixture
def registry():
    return build_registry(Settings(), default_scope())


def tools_of(plan):
    return [(s.tool, s.args) for s in plan.steps]


# --- validate_plan -----------------------------------------------------------


def test_valid_plan(registry):
    plan = validate_plan(GOOD, registry)
    assert tools_of(plan) == [("nmap_scan", {"target": "192.168.1.0/24", "profile": "top_ports"})]


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("Sure! Here is the plan: ...", "JSON"),
        ('{"reasoning_summary": "x", "steps": [{"tool": "format_disk", "args": {}}]}', "unknown"),
        ('{"reasoning_summary": "x", "steps": [], "shell": "rm -rf"}', "shell"),
        (
            '{"reasoning_summary": "x", "steps": [{"tool": "nmap_scan",'
            ' "args": {"target": "10.0.0.1", "profile": "aggressive"}}]}',
            "profile",
        ),
        (
            '{"reasoning_summary": "x", "steps": [{"tool": "nmap_scan",'
            ' "args": {"target": "10.0.0.1", "extra_flags": "-A"}}]}',
            "extra_flags",
        ),
        ('{"reasoning_summary": "' + "x" * 301 + '", "steps": []}', "300"),
    ],
)
def test_invalid_plans_rejected(registry, text, error):
    with pytest.raises(PlannerError, match=error):
        validate_plan(text, registry)


def test_schema_only_allows_registered_tools(registry):
    schema = plan_schema(registry)
    tool_enum = schema["$defs"]["ToolCall"]["properties"]["tool"]["enum"]
    assert set(tool_enum) == set(registry)
    json.dumps(schema)  # must be serializable for the Ollama request


def test_system_prompt_lists_tools_and_network(registry):
    prompt = system_prompt(registry, HOME)
    for name in registry:
        assert name in prompt
    assert "192.168.1.0/24" in prompt
    assert "top_ports" in prompt


# --- home network detection ----------------------------------------------------


def test_pick_home_network_uses_gateway_adapter_in_scope():
    adapters = [
        ("26.12.81.175", "255.0.0.0"),  # VPN with a public range: out of scope
        ("169.254.4.152", "255.255.0.0"),
        ("192.168.1.14", "255.255.255.0"),
    ]
    gateways = {ipaddress.ip_address("26.0.0.1"), ipaddress.ip_address("192.168.1.1")}
    assert pick_home_network(adapters, gateways, default_scope(), 256) == HOME


def test_pick_home_network_caps_large_networks_to_a_24():
    adapters = [("10.1.2.3", "255.0.0.0")]
    gateways = {ipaddress.ip_address("10.0.0.1")}
    assert pick_home_network(adapters, gateways, default_scope(), 256) == ipaddress.ip_network(
        "10.1.2.0/24"
    )


def test_pick_home_network_none_when_nothing_fits():
    assert (
        pick_home_network([("192.168.1.14", "255.255.255.0")], set(), default_scope(), 256) is None
    )


# --- rule-based planner ------------------------------------------------------


@pytest.mark.parametrize(
    ("goal", "expected"),
    [
        ("scan my network", [("nmap_scan", {"target": "192.168.1.0/24", "profile": "top_ports"})]),
        (
            "What devices are on my network?",
            [("nmap_scan", {"target": "192.168.1.0/24", "profile": "discover"})],
        ),
        (
            "scan 10.0.0.0/24 and show service versions",
            [("nmap_scan", {"target": "10.0.0.0/24", "profile": "services"})],
        ),
        (
            "scan 192.168.1.20, 192.168.1.30.",
            [
                ("nmap_scan", {"target": "192.168.1.20", "profile": "top_ports"}),
                ("nmap_scan", {"target": "192.168.1.30", "profile": "top_ports"}),
            ],
        ),
        (
            "check this PC",
            [("list_listening_ports", {}), ("list_firewall_rules", {})],
        ),
        ("block 192.168.1.99", [("block_ip", {"ip": "192.168.1.99"})]),
        ("make me a sandwich", []),
        ("unblock 192.168.1.99", []),
        ("block the hacker", []),
    ],
)
def test_rule_planner(goal, expected):
    result = RulePlanner(HOME).plan(goal)
    assert result.source == "rules"
    assert tools_of(result.plan) == expected
    assert result.plan.reasoning_summary


def test_rule_planner_without_home_network_explains():
    result = RulePlanner(None).plan("scan my network")
    assert result.plan.steps == []
    assert "network" in result.plan.reasoning_summary


# --- LLM planner: retry and fallback -------------------------------------------


class FakeChat:
    """Stands in for OllamaClient.chat: returns queued replies or raises queued errors."""

    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def __call__(self, messages, schema):
        self.calls.append([dict(m) for m in messages])
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def llm(registry, chat):
    return LLMPlanner(chat, registry, fallback=RulePlanner(HOME), home_network=HOME)


def test_llm_valid_first_try(registry):
    chat = FakeChat(GOOD)
    result = llm(registry, chat).plan("scan my network")
    assert result.source == "llm"
    assert result.errors == []
    assert len(chat.calls) == 1
    assert chat.calls[0][0]["role"] == "system"
    assert chat.calls[0][-1] == {"role": "user", "content": "scan my network"}


def test_llm_retry_feeds_error_back(registry):
    chat = FakeChat('{"steps": "oops"}', GOOD)
    result = llm(registry, chat).plan("scan my network")
    assert result.source == "llm_retry"
    assert len(result.errors) == 1
    retry_messages = chat.calls[1]
    assert retry_messages[-2] == {"role": "assistant", "content": '{"steps": "oops"}'}
    assert "invalid" in retry_messages[-1]["content"].lower()


def test_llm_bad_twice_falls_back_to_rules(registry):
    chat = FakeChat("not json", '{"reasoning_summary": "x", "steps": [{"tool": "rm_rf"}]}')
    result = llm(registry, chat).plan("scan my network")
    assert result.source == "rules"
    assert len(result.errors) == 2
    assert tools_of(result.plan)[0][0] == "nmap_scan"


def test_llm_unreachable_falls_back_without_retry(registry):
    chat = FakeChat(PlannerError("cannot reach Ollama"))
    result = llm(registry, chat).plan("check this pc")
    assert result.source == "rules"
    assert "cannot reach Ollama" in result.errors[0]
    assert len(chat.calls) == 1


# --- Ollama client over a fake HTTP transport -----------------------------------


def make_client(handler):
    return OllamaClient(
        "http://localhost:11434", "qwen2.5:3b", transport=httpx.MockTransport(handler)
    )


def test_ollama_client_request_shape():
    seen = {}

    def handler(request):
        seen["url"] = str(request.url)
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"role": "assistant", "content": GOOD}})

    reply = make_client(handler).chat([{"role": "user", "content": "hi"}], {"type": "object"})
    assert reply == GOOD
    assert seen["url"] == "http://localhost:11434/api/chat"
    body = seen["body"]
    assert body["model"] == "qwen2.5:3b"
    assert body["stream"] is False
    assert body["format"] == {"type": "object"}
    assert 0 <= body["options"]["temperature"] <= 0.2


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500, text="model crashed"),
        httpx.Response(404, json={"error": "model 'x' not found"}),
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"unexpected": True}),
    ],
)
def test_ollama_client_errors_become_planner_errors(response):
    with pytest.raises(PlannerError):
        make_client(lambda request: response).chat([], {})


def test_ollama_connection_refused_becomes_planner_error():
    def refuse(request):
        raise httpx.ConnectError("connection refused")

    with pytest.raises(PlannerError, match="Ollama"):
        make_client(refuse).chat([], {})


# --- optional: real Ollama ------------------------------------------------------


@pytest.mark.skipif(
    not os.environ.get("CDA_OLLAMA_TEST"), reason="set CDA_OLLAMA_TEST=1 to call real Ollama"
)
def test_real_ollama_scan_my_network(registry):
    model = os.environ.get("CDA_OLLAMA_MODEL", Settings().model)
    client = OllamaClient(Settings().ollama_url, model)
    result = LLMPlanner(client.chat, registry, RulePlanner(HOME), HOME).plan("scan my network")
    assert result.source in ("llm", "llm_retry"), result.errors
    assert result.plan.steps and result.plan.steps[0].tool == "nmap_scan"
