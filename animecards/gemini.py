"""Server-side Gemini BFF client for episode deck generation & mining."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable
import urllib.error
import urllib.request

from .config import Config

LOGGER = logging.getLogger(__name__)

_MODEL_RE = re.compile(r"^[a-zA-Z0-9._-]{1,64}$")
_MAX_GEMINI_RESPONSE_BYTES = 2 * 1024 * 1024

STANDARD_STAGES: tuple[dict[str, str], ...] = (
    {
        "label": "Opening & Early Scenes",
        "promptPart": (
            "Batch 1 of 3: opening narration, title/intro, and early scenes"
        ),
    },
    {
        "label": "Mid-Episode",
        "promptPart": (
            "Batch 2 of 3: middle scenes, character interactions, and rising "
            "action"
        ),
    },
    {
        "label": "Climax & Ending",
        "promptPart": (
            "Batch 3 of 3: climax, emotional peak, resolution, and ending scenes"
        ),
    },
)

DEEP_STAGES: tuple[dict[str, str], ...] = (
    {
        "label": "Cold Open & Title",
        "promptPart": (
            "Batch 1 of 6: cold open, opening narration, and title sequence"
        ),
    },
    {
        "label": "School & Daily Life",
        "promptPart": (
            "Batch 2 of 6: school, morning routine, and daily life scenes"
        ),
    },
    {
        "label": "Early Encounter/Park",
        "promptPart": (
            "Batch 3 of 6: early encounter, park, or key meeting scene"
        ),
    },
    {
        "label": "Mid-Episode Turning Point",
        "promptPart": (
            "Batch 4 of 6: mid-episode turning point, conflict, and rising "
            "tension"
        ),
    },
    {
        "label": "Climax & Emotional Peak",
        "promptPart": "Batch 5 of 6: climax and emotional peak scene",
    },
    {
        "label": "Ending & Outro",
        "promptPart": "Batch 6 of 6: resolution, ending scene, and outro",
    },
)


def get_stages(depth: str) -> tuple[dict[str, str], ...]:
  return DEEP_STAGES if depth == "deep" else STANDARD_STAGES


def safe_parse_json_array(raw_text: str) -> list[dict[str, Any]]:
  """Safely extracts a list of vocab card dicts from Gemini text output."""
  if not raw_text:
    return []
  cleaned = re.sub(r"```json\s*", "", str(raw_text), flags=re.IGNORECASE)
  cleaned = re.sub(r"```\s*", "", cleaned).strip()
  try:
    direct = json.loads(cleaned)
    if isinstance(direct, list):
      return [item for item in direct if isinstance(item, dict)]
  except json.JSONDecodeError:
    pass

  arr_match = re.search(r"\[[\s\S]*\]", cleaned)
  if arr_match:
    try:
      extracted = json.loads(arr_match.group(0))
      if isinstance(extracted, list):
        return [item for item in extracted if isinstance(item, dict)]
    except json.JSONDecodeError:
      pass

  items: list[dict[str, Any]] = []
  for match in re.finditer(r"\{[^{}]*\}", cleaned):
    try:
      obj = json.loads(match.group(0))
      if isinstance(obj, dict) and (obj.get("ja") or obj.get("romaji")):
        items.append(obj)
    except json.JSONDecodeError:
      continue
  return items


class GeminiError(Exception):
  """User-safe Gemini integration error (never leaks raw keys/internals)."""

  def __init__(self, message: str, status_code: int = 502) -> None:
    super().__init__(message)
    self.status_code = status_code


class GeminiClient:
  """Server-side Gemini API proxy keeping API keys off client browsers."""

  def __init__(
      self,
      config: Config,
      transport: Callable[[str], list[dict[str, Any]]] | None = None,
  ) -> None:
    self._config = config
    self._transport = transport

  @property
  def is_configured(self) -> bool:
    return bool(self._config.gemini_api_key) or self._transport is not None

  def _call_json(self, prompt: str) -> list[dict[str, Any]]:
    if self._transport is not None:
      return self._transport(prompt)

    api_key = self._config.gemini_api_key
    if not api_key:
      raise GeminiError(
          "Gemini API key is not configured on the server. "
          "Set the GEMINI_API_KEY environment variable.",
          status_code=503,
      )

    model = self._config.gemini_model
    if not _MODEL_RE.fullmatch(model):
      raise GeminiError("Invalid GEMINI_MODEL server configuration.", 500)

    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/"
        f"{model}:generateContent"
    )
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }).encode("utf-8")

    # Pass API key via header rather than URL query parameter to keep keys out
    # of URL logs and proxies.
    req = urllib.request.Request(
        url=url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
    )
    try:
      with urllib.request.urlopen(req, timeout=45) as resp:
        raw = resp.read(_MAX_GEMINI_RESPONSE_BYTES + 1)
        if len(raw) > _MAX_GEMINI_RESPONSE_BYTES:
          raise GeminiError("Gemini response exceeded size limit.", 502)
        data = json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
      LOGGER.warning("Gemini API returned HTTP %s", exc.code)
      if exc.code in (401, 403):
        raise GeminiError(
            "Server Gemini API key was rejected by Google AI.", 502
        ) from exc
      if exc.code == 429:
        raise GeminiError(
            "Gemini API rate limit reached. Please wait a moment and retry.",
            429,
        ) from exc
      raise GeminiError(
          "Gemini generation failed upstream. Please try again.", 502
      ) from exc
    except urllib.error.URLError as exc:
      LOGGER.warning("Gemini API network error: %s", type(exc).__name__)
      raise GeminiError(
          "Could not reach Gemini API from server. Check network connectivity.",
          502,
      ) from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
      raise GeminiError("Invalid JSON response from Gemini API.", 502) from exc

    try:
      text = data["candidates"][0]["content"]["parts"][0]["text"]
    except (KeyError, IndexError, TypeError) as exc:
      raise GeminiError("Gemini returned an empty candidate response.", 502) from exc

    return safe_parse_json_array(text)

  def generate_stage(
      self,
      anime: str,
      episode: int,
      depth: str,
      stage_index: int,
      existing_ja: list[str],
  ) -> tuple[str, list[dict[str, Any]]]:
    stages = get_stages(depth)
    if stage_index < 0 or stage_index >= len(stages):
      raise GeminiError("Invalid generation stage index.", 400)
    stage = stages[stage_index]
    exclude = ", ".join(w for w in existing_ja[-90:] if w)
    exclude_clause = f" Do NOT repeat these words: {exclude}." if exclude else ""
    prompt = (
        f"Generate 25-30 unique chronological Japanese vocabulary flashcards "
        f'from the anime "{anime}" Episode {episode} covering '
        f"{stage['promptPart']}.{exclude_clause} "
        "Return ONLY a valid JSON array of objects with exact keys: "
        "ja, romaji, phonetic, meaning, mnemonic, exampleJa, exampleRomaji, "
        "exampleEn, audioNote, scene."
    )
    items = self._call_json(prompt)
    default_scene = f"{stage_index + 1} • {stage['label']}"
    return default_scene, items

  def mine_sentences(
      self,
      anime: str,
      episode: int,
      existing_words: list[dict[str, Any]],
  ) -> list[dict[str, Any]]:
    sentences = [
        str(w.get("exampleJa") or "").strip()
        for w in existing_words
        if w.get("exampleJa")
    ]
    if not sentences:
      return []
    existing_ja = ", ".join(
        str(w.get("ja") or "").strip() for w in existing_words if w.get("ja")
    )
    prompt = (
        "You are a Japanese vocabulary extractor. Below are existing flashcard "
        f'words and their Japanese example sentences from "{anime}" Episode '
        f"{episode}.\n"
        "Extract important supporting Japanese words (nouns, verbs, adjectives, "
        "adverbs — EXCLUDE basic particles like は/が/を/に/で/の/も/と/へ/から/まで/ね/よ) "
        "that appear in the example sentences but do NOT already exist in the "
        "existing words list.\n\n"
        f"Existing words (DO NOT repeat these):\n{existing_ja}\n\n"
        f"Example sentences to scan:\n{chr(10).join(sentences[:180])}\n\n"
        "Return ONLY a valid JSON array of new flashcard objects with exact "
        "keys: ja, romaji, phonetic, meaning, mnemonic, exampleJa, "
        "exampleRomaji, exampleEn, audioNote, scene. "
        'Use "Sentence Mine" as the scene value.'
    )
    items = self._call_json(prompt)
    for item in items:
      item["scene"] = "Sentence Mine"
    return items

  def extract_subtitles(
      self, anime: str, episode: int, transcript: str
  ) -> list[dict[str, Any]]:
    prompt = (
        "Extract up to 40 useful chronological Japanese vocabulary words from "
        f'this subtitle transcript for "{anime}" Episode {episode}. '
        "Return ONLY a valid JSON array of objects with exact keys: "
        "ja, romaji, phonetic, meaning, mnemonic, exampleJa, exampleRomaji, "
        "exampleEn, audioNote, scene.\n\n"
        f"Transcript:\n{transcript[:12000]}"
    )
    return self._call_json(prompt)
