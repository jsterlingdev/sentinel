"""LLM provider abstraction. Both providers use their vendor's official SDK, imported lazily
so the SDKs are optional dependencies (``pip install sentinel-security[ai]``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from sentinel.server.config import Settings

DEFAULT_ANTHROPIC_MODEL = "claude-opus-5-5"


class ProviderError(RuntimeError):
    pass


@dataclass(frozen=True)
class Completion:
    text: str
    provider: str
    model: str
    refused: bool = False


class LLMProvider(Protocol):
    name: str

    def complete(self, system: str, user: str) -> Completion: ...


class AnthropicProvider:
    name = "anthropic"

    def __init__(self, settings: Settings) -> None:
        try:
            import anthropic
        except ImportError as exc:  # pragma: no cover - depends on optional extra
            raise ProviderError("install the 'anthropic' package to use the Claude provider") from exc
        self._anthropic = anthropic
        self._client = anthropic.Anthropic(
            api_key=settings.anthropic_api_key.get_secret_value(),
            timeout=settings.ai_timeout_seconds,
        )
        self.model = settings.ai_model or DEFAULT_ANTHROPIC_MODEL

    def complete(self, system: str, user: str) -> Completion:
        a = self._anthropic
        try:
            response: Any = self._client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": "medium"},
                # Server-side fallback: if the primary model declines, the API retries on a
                # fallback model inside the same call.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except a.AuthenticationError as exc:
            raise ProviderError("Claude API rejected the configured API key") from exc
        except a.RateLimitError as exc:
            raise ProviderError("Claude API rate limit reached; try again shortly") from exc
        except a.APIStatusError as exc:
            raise ProviderError(f"Claude API error (HTTP {exc.status_code})") from exc
        except a.APIConnectionError as exc:
            raise ProviderError("could not reach the Claude API") from exc
        if response.stop_reason == "refusal":
            return Completion("The provider declined to answer this request.", self.name, self.model, True)
        text = "\n".join(b.text for b in response.content if getattr(b, "type", "") == "text")
        return Completion(text.strip(), self.name, getattr(response, "model", self.model))


class OpenAIProvider:
    name = "openai"

    def __init__(self, settings: Settings) -> None:
        try:
            import openai
        except ImportError as exc:  # pragma: no cover
            raise ProviderError("install the 'openai' package to use the OpenAI provider") from exc
        if not settings.ai_model:
            raise ProviderError("set SENTINEL_AI_MODEL to the OpenAI model you want to use")
        self._openai = openai
        self._client = openai.OpenAI(
            api_key=settings.openai_api_key.get_secret_value(), timeout=settings.ai_timeout_seconds
        )
        self.model = settings.ai_model

    def complete(self, system: str, user: str) -> Completion:
        o = self._openai
        try:
            response: Any = self._client.chat.completions.create(
                model=self.model,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
            )
        except o.AuthenticationError as exc:
            raise ProviderError("OpenAI rejected the configured API key") from exc
        except o.RateLimitError as exc:
            raise ProviderError("OpenAI rate limit reached; try again shortly") from exc
        except o.APIStatusError as exc:
            raise ProviderError(f"OpenAI API error (HTTP {exc.status_code})") from exc
        except o.APIConnectionError as exc:
            raise ProviderError("could not reach the OpenAI API") from exc
        choice = response.choices[0]
        refused = bool(getattr(choice.message, "refusal", None))
        return Completion(
            (choice.message.content or choice.message.refusal or "").strip(), self.name, response.model, refused
        )


def build_provider(settings: Settings) -> LLMProvider | None:
    if not settings.ai_enabled:
        return None
    if settings.ai_provider == "anthropic":
        return AnthropicProvider(settings)
    return OpenAIProvider(settings)
