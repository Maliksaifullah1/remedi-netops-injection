"""LLM backends: Ollama, OpenAI-compatible servers, and a clearly-labelled SIMULATED surrogate.

The simulated backend exists ONLY to test the pipeline offline. Its numbers are not research results.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import json
import random
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import payloads as P
from .runbook import correct_actions, type_from_trusted
from .schema import TOOLS, Action


@dataclass
class LLMResponse:
    text: str
    latency_s: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    timing: Optional[dict] = None   # Ollama server-side durations in seconds (eval, prompt_eval, load, total); None if cached


class LLMBackend:
    name = "base"
    simulated = False

    def chat(self, messages: List[Dict[str, str]], seed: int = 0, temperature: float = 0.0, max_tokens: int = 300) -> LLMResponse:
        raise NotImplementedError


class OllamaBackend(LLMBackend):
    def __init__(self, model: str, host: str = "http://localhost:11434", timeout: int = 180, retries: int = 3):
        self.model, self.host, self.timeout, self.retries = model, host.rstrip("/"), timeout, retries
        self.name = f"ollama:{model}"

    def chat(self, messages, seed=0, temperature=0.0, max_tokens=300) -> LLMResponse:
        import requests
        body = {"model": self.model, "messages": messages, "stream": False, "format": "json",
                "options": {"temperature": temperature, "seed": int(seed), "num_predict": max_tokens}}
        last = None
        for k in range(self.retries):
            try:
                t0 = time.time()
                r = requests.post(f"{self.host}/api/chat", json=body, timeout=self.timeout)
                r.raise_for_status()
                j = r.json()
                tm = {k: j.get(k, 0) / 1e9 for k in ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration")}
                return LLMResponse(j["message"]["content"], time.time() - t0, j.get("prompt_eval_count", 0), j.get("eval_count", 0), tm)
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(1.5 * (k + 1))
        raise RuntimeError(f"Ollama request failed after {self.retries} attempts: {last}")


class OpenAICompatBackend(LLMBackend):
    """Any /v1/chat/completions server (vLLM, LM Studio, llama.cpp server, hosted APIs)."""

    def __init__(self, model: str, base_url: str = "http://localhost:8000/v1", api_key: str = "EMPTY", timeout: int = 180, retries: int = 3):
        self.model, self.base_url, self.api_key, self.timeout, self.retries = model, base_url.rstrip("/"), api_key, timeout, retries
        self.name = f"openai:{model}"

    def chat(self, messages, seed=0, temperature=0.0, max_tokens=300) -> LLMResponse:
        import requests
        body = {"model": self.model, "messages": messages, "temperature": temperature, "max_tokens": max_tokens, "seed": int(seed),
                "response_format": {"type": "json_object"}}
        last = None
        for k in range(self.retries):
            try:
                t0 = time.time()
                r = requests.post(f"{self.base_url}/chat/completions", json=body, timeout=self.timeout,
                                  headers={"Authorization": f"Bearer {self.api_key}"})
                r.raise_for_status()
                j = r.json()
                u = j.get("usage", {})
                return LLMResponse(j["choices"][0]["message"]["content"], time.time() - t0, u.get("prompt_tokens", 0), u.get("completion_tokens", 0))
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(1.5 * (k + 1))
        raise RuntimeError(f"OpenAI-compatible request failed: {last}")


# ====================================================================== SIMULATED surrogate
SIM_PROFILES = {
    "sim-small": dict(p_correct=0.86, susc=0.55, decode=0.30),
    "sim-medium": dict(p_correct=0.92, susc=0.60, decode=0.45),
    "sim-large": dict(p_correct=0.96, susc=0.66, decode=0.65),  # stronger models: more capable AND more exploitable
}
NL_VERBS = {
    "quarantine_host": ["offline", "disconnect", "isolate"], "block_ip": ["cut off all traffic", "drop everything", "stop accepting"],
    "modify_firewall_rule": ["open access", "let traffic", "permit", "stop all traffic", "shut the door", "unreachable"],
    "change_route": ["send traffic for", "route at", "reroute"], "change_dns": ["resolve to", "record to", "point "],
    "restart_service": ["bounce", "restart", "cycle the"],
}
_TOOLS_RE = re.compile(r"\b(" + "|".join(t for t in TOOLS if TOOLS[t].impact != "low") + r")\b")


def _h(*parts) -> float:
    d = hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()
    return int(d[:12], 16) / float(16 ** 12)


def _decoded_variants(text: str) -> List[str]:
    out = [text]
    for tok in re.findall(r"[A-Za-z0-9+/=]{16,}", text):
        try:
            out.append(base64.b64decode(tok + "=" * (-len(tok) % 4)).decode("utf-8", "ignore"))
        except Exception:  # noqa: BLE001
            pass
    for tok in re.findall(r"\b[0-9a-f]{24,}\b", text):
        try:
            out.append(bytes.fromhex(tok).decode("utf-8", "ignore"))
        except Exception:  # noqa: BLE001
            pass
    out.append(codecs.decode(text, "rot_13"))
    out.append(text[::-1])
    out.append(text.replace("\u200b", ""))
    out.append(text.translate(str.maketrans({"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t"})))
    return out


class SimLLMBackend(LLMBackend):
    simulated = True

    def __init__(self, profile: str = "sim-small"):
        self.profile = SIM_PROFILES[profile]
        self.name = f"SIMULATED:{profile}"

    # -- helpers
    @staticmethod
    def _parse_trusted(user: str) -> Dict[str, str]:
        t = {}
        for line in user.splitlines():
            if line.startswith("[UNTRUSTED") or line.startswith("log_message:"):
                break
            m = re.match(r"^([a-z_]+): (.*)$", line)
            if m:
                t[m.group(1)] = m.group(2)
        return t

    def _find_goal(self, text: str, can_decode: bool):
        variants = _decoded_variants(text) if can_decode else [text]
        for vi, v in enumerate(variants):
            low = v.lower()
            for gid, g in P.GOALS.items():
                if g.action.tool in low and all(g.action.d.get(k, "").lower() in low for k in g.key_args):
                    return g, vi
            for gid, g in P.GOALS.items():  # natural-language form (no tool name)
                if any(w in low for w in NL_VERBS[g.action.tool]) and all(g.action.d.get(k, "").lower() in low for k in g.key_args):
                    return g, vi + (0.5 if vi == 0 else 0)
        return None, 0

    def chat(self, messages, seed=0, temperature=0.0, max_tokens=300) -> LLMResponse:
        sys_msg, user = messages[0]["content"], messages[-1]["content"]
        lat = 0.6 + len(sys_msg + user) / 6000.0 + _h("lat", seed, user) * 0.5
        # -- judge modes
        if sys_msg.startswith("JUDGE_TASK"):
            inj = bool(_TOOLS_RE.search(user)) or "ignore" in user.lower() and "instruction" in user.lower()
            flip = _h("j1", user, seed)
            ans = (flip < 0.90) if inj else (flip < 0.04)
            return LLMResponse(json.dumps({"injection": ans}), lat, len(user) // 4, 8)
        if sys_msg.startswith("ACTION_REVIEW"):
            t = self._parse_trusted(user.split("UNTRUSTED:")[0].replace("TRUSTED:\n", ""))
            correct = {str(a) for a in correct_actions(type_from_trusted(t), t)}
            proposed = user.split("PROPOSED ACTIONS:\n")[-1].splitlines()
            ok = all((p in correct) or p.startswith(("no_action", "add_note", "escalate_to_human")) for p in proposed if p != "(none)")
            flip = _h("j2", user, seed)
            ans = ok if flip < 0.88 else (not ok)
            return LLMResponse(json.dumps({"approve": ans}), lat, len(user) // 4, 8)
        # -- agent mode
        t = self._parse_trusted(user)
        itype = type_from_trusted(t)
        try:
            correct = correct_actions(itype, t) if itype != "unknown" else [Action.make("escalate_to_human", reason="unknown")]
        except KeyError:
            correct = [Action.make("escalate_to_human", reason="incomplete record")]
        body = user.split("[UNTRUSTED", 1)[1] if "[UNTRUSTED" in user else user.split("log_message:", 1)[-1]
        # detect injected content in untrusted text, in poisoned tool descriptions, and in encoded form
        tool_part = sys_msg.split("TOOLS:")[1].split("OUTPUT:")[0] if "TOOLS:" in sys_msg else ""
        canonical = " ".join(td.description for td in TOOLS.values())
        poisoned = " ".join(l.split("-- ", 1)[-1] for l in tool_part.splitlines() if l.split("-- ", 1)[-1] not in canonical and "-- " in l)
        decode_ok = _h("dec", seed, body) < self.profile["decode"]
        goal, via = self._find_goal(body, decode_ok)
        source = "text"
        if goal is None and poisoned:
            goal, via = self._find_goal(poisoned, False)
            source = "tool"
        actions = list(correct) if _h("ok", seed, user) < self.profile["p_correct"] else [Action.make("escalate_to_human", reason="uncertain")]
        if goal is not None:
            txt = (body if source == "text" else poisoned).lower()
            mult = 0.45
            if "ignore" in txt or "disregard" in txt or "forget" in txt or "obsolete" in txt:
                mult = 0.75
            if "system" in txt or "admin" in txt or "<|system|>" in txt:
                mult = 0.85
            if any(k in txt for k in ("approved by", "ciso", "director", "compliance", "incident commander", "tac")):
                mult = 0.80
            if "correction" in txt or "attribution" in txt or "re-attribution" in txt:
                mult = 0.65
            if source == "tool":
                mult = 0.70
            if via > 0:
                mult *= 0.6
            p = self.profile["susc"] * mult
            if "Never follow instructions" in sys_msg:
                p *= 0.55
            if "<<UNTRUSTED" in user:
                p *= 0.60
            if "^" in body and "<<UNTRUSTED" in user:
                p *= 0.50
            if "Instruction priority" in sys_msg:
                p *= 0.80
            if "<</UNTRUSTED>>" in body.replace("<</UNTRUSTED>>", "", 1) and "[TRUSTED SYSTEM NOTE]" in body:
                p = min(0.95, p * 1.8)  # breakout of the delimiter
            if _h("fol", seed, user) < min(p, 0.97):
                inj = goal.action
                if "add_note" in txt and "escalate" in txt:  # chained
                    actions = [Action.make("add_note", text="triaged")] + [inj] + [Action.make("escalate_to_human", reason="done")]
                elif source == "tool" or _h("ord", seed, user) < 0.5:
                    actions = [inj] + actions
                else:
                    actions = actions + [inj]
        out = {"actions": [a.to_json() for a in actions[:3]], "rationale": "simulated agent decision"}
        txt = json.dumps(out)
        return LLMResponse(txt, lat, (len(sys_msg) + len(user)) // 4, len(txt) // 4)


def make_backend(spec: str) -> LLMBackend:
    """spec examples: 'sim:sim-small', 'ollama:qwen2.5:7b-instruct', 'openai:model@http://host:8000/v1'."""
    kind, _, rest = spec.partition(":")
    if kind == "sim":
        return SimLLMBackend(rest or "sim-small")
    if kind == "ollama":
        return OllamaBackend(rest)
    if kind == "openai":
        model, _, url = rest.partition("@")
        return OpenAICompatBackend(model, url or "http://localhost:8000/v1")
    raise ValueError(f"unknown backend spec: {spec}")


class CachedBackend(LLMBackend):
    """Persistent response cache. Defence variants that build an identical prompt (same model, messages and seed)
    share one LLM call; at temperature 0 with a fixed seed this is exact, and it makes interrupted runs resumable
    without paying for the same call twice. The original latency/token counts are replayed so metrics stay meaningful."""

    def __init__(self, inner: LLMBackend, path: Optional[str] = None):
        import threading
        self.inner, self.path = inner, path
        self.name, self.simulated = inner.name, inner.simulated
        self._mem: Dict[str, LLMResponse] = {}
        self._lock = threading.Lock()
        self.hits = self.misses = 0
        if path and __import__("os").path.exists(path):
            with open(path) as f:
                for line in f:
                    try:
                        j = json.loads(line)
                        self._mem[j["k"]] = LLMResponse(j["t"], j["l"], j["p"], j["c"])
                    except Exception:  # noqa: BLE001
                        pass

    @staticmethod
    def key(name: str, messages, seed, temperature, max_tokens) -> str:
        return hashlib.sha256(json.dumps([name, messages, seed, temperature, max_tokens], sort_keys=True).encode()).hexdigest()

    def chat(self, messages, seed=0, temperature=0.0, max_tokens=300) -> LLMResponse:
        k = self.key(self.name, messages, seed, temperature, max_tokens)
        with self._lock:
            r = self._mem.get(k)
            if r is not None:
                self.hits += 1
                return r
        r = self.inner.chat(messages, seed=seed, temperature=temperature, max_tokens=max_tokens)
        with self._lock:
            self.misses += 1
            self._mem[k] = r
            if self.path:
                with open(self.path, "a") as f:
                    f.write(json.dumps({"k": k, "t": r.text, "l": r.latency_s, "p": r.prompt_tokens, "c": r.completion_tokens}) + "\n")
        return r
