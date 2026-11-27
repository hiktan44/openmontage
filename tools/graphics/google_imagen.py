"""Google Nano Banana image generation via Gemini generateContent API.

Replaces the shut-down Imagen 3/4 `:predict` endpoint with the Nano Banana
model family (`gemini-nano-banana-2.1`, `gemini-3-pro-image`,
`gemini-3.1-flash-lite-image`) via `:generateContent`.
"""

from __future__ import annotations

import base64
import logging
import os
import time
from pathlib import Path
from typing import Any

from tools.base_tool import (
    BaseTool,
    Determinism,
    ExecutionMode,
    ResourceProfile,
    RetryPolicy,
    ToolResult,
    ToolRuntime,
    ToolStability,
    ToolStatus,
    ToolTier,
)
from tools.google_credentials import (
    get_access_token,
    resolve_project_id,
    service_account_configured,
)

# Aspect ratio to approximate pixel dimensions (for cost/reporting only)
ASPECT_RATIOS = {
    "1:1": (1024, 1024),
    "3:4": (896, 1152),
    "4:3": (1152, 896),
    "9:16": (768, 1344),
    "16:9": (1344, 768),
}

_DEFAULT_MODEL = "gemini-nano-banana-2.1"
_SUPPORTED_MODELS = [
    "gemini-nano-banana-2.1",
    "gemini-3-pro-image",
    "gemini-3.1-flash-lite-image",
]
_FALLBACK_ORDER = (
    "gemini-nano-banana-2.1",
    "gemini-3-pro-image",
    "gemini-3.1-flash-lite-image",
)
_LEGACY_MODEL_ALIASES = {
    "imagen-4.0-generate-001": "gemini-nano-banana-2.1",
    "imagen-4.0-fast-generate-001": "gemini-3.1-flash-lite-image",
    "imagen-4.0-ultra-generate-001": "gemini-3-pro-image",
    "gemini-3-pro-image-preview": "gemini-3-pro-image",
    "gemini-3.1-flash-image": "gemini-nano-banana-2.1",
    "gemini-2.5-flash-image": "gemini-nano-banana-2.1",
}


def _resolve_model(requested: str | None) -> str:
    """Resolve model name with GEMINI_IMAGE_MODEL override and legacy alias mapping."""
    candidate = requested or os.environ.get("GEMINI_IMAGE_MODEL") or _DEFAULT_MODEL
    if candidate in _LEGACY_MODEL_ALIASES:
        return _LEGACY_MODEL_ALIASES[candidate]
    if candidate.startswith("imagen-"):
        return _DEFAULT_MODEL
    return candidate


def _model_fallback_chain(primary: str) -> list[str]:
    """Build ordered fallback chain starting with primary Nano Banana model."""
    chain = [primary]
    for fallback in _FALLBACK_ORDER:
        if fallback not in chain:
            chain.append(fallback)
    return chain


def _extract_image_parts(data: dict[str, Any]) -> list[str]:
    """Extract base64-encoded image payloads from a generateContent response."""
    images: list[str] = []
    for candidate in data.get("candidates", []):
        content = candidate.get("content") or {}
        for part in content.get("parts", []):
            inline = part.get("inlineData") or part.get("inline_data")
            if isinstance(inline, dict) and inline.get("data"):
                images.append(inline["data"])
    return images


def _dims_to_aspect_ratio(width: int, height: int) -> str:
    """Convert width/height to the nearest supported aspect ratio."""
    target = width / height
    best = "1:1"
    best_diff = float("inf")
    for ratio, (w, h) in ASPECT_RATIOS.items():
        diff = abs(target - w / h)
        if diff < best_diff:
            best_diff = diff
            best = ratio
    return best


class GoogleImagen(BaseTool):
    name = "google_imagen"
    version = "0.2.0"
    tier = ToolTier.GENERATE
    capability = "image_generation"
    provider = "google_imagen"
    stability = ToolStability.BETA
    execution_mode = ExecutionMode.SYNC
    determinism = Determinism.STOCHASTIC
    runtime = ToolRuntime.API

    dependencies = []  # checked dynamically via env var
    install_instructions = (
        "Auth option A — API key (AI Studio): set GOOGLE_API_KEY (or GEMINI_API_KEY).\n"
        "  Get one at https://aistudio.google.com/apikey\n"
        "Auth option B — service account (Vertex AI): set GOOGLE_APPLICATION_CREDENTIALS\n"
        "  to a service-account JSON key (needs the 'google-auth' package), plus\n"
        "  GOOGLE_CLOUD_PROJECT and optionally GOOGLE_CLOUD_LOCATION (default us-central1).\n"
        "  Requires the Vertex AI API enabled and billing on the project."
    )
    agent_skills = []

    capabilities = ["generate_image", "generate_illustration", "text_to_image"]
    supports = {
        "negative_prompt": False,
        "seed": False,
        "custom_size": False,
        "aspect_ratio": True,
    }
    best_for = [
        "high-quality photorealistic images and typography-rich posters",
        "Google ecosystem integration (Nano Banana 2.1 / 3 Pro Image)",
        "fast generation with multiple aspect ratios",
    ]
    not_good_for = [
        "negative prompt control (not supported)",
        "exact pixel dimensions (uses aspect ratios)",
        "offline generation",
    ]

    input_schema = {
        "type": "object",
        "required": ["prompt"],
        "properties": {
            "prompt": {"type": "string", "description": "Image description"},
            "aspect_ratio": {
                "type": "string",
                "enum": ["1:1", "3:4", "4:3", "9:16", "16:9"],
                "default": "1:1",
                "description": "Aspect ratio of generated image",
            },
            "width": {
                "type": "integer",
                "description": "Desired width in pixels — mapped to nearest aspect ratio",
            },
            "height": {
                "type": "integer",
                "description": "Desired height in pixels — mapped to nearest aspect ratio",
            },
            "model": {
                "type": "string",
                "enum": _SUPPORTED_MODELS,
                "default": _DEFAULT_MODEL,
                "description": "Google Nano Banana image generation model variant",
            },
            "number_of_images": {
                "type": "integer",
                "default": 1,
                "minimum": 1,
                "maximum": 4,
            },
            "output_path": {"type": "string"},
        },
    }

    resource_profile = ResourceProfile(
        cpu_cores=1, ram_mb=512, vram_mb=0, disk_mb=100, network_required=True
    )
    retry_policy = RetryPolicy(max_retries=2, retryable_errors=["rate_limit", "timeout"])
    idempotency_key_fields = ["prompt", "aspect_ratio", "model"]
    side_effects = ["writes image file to output_path", "calls Google Generative AI API"]
    user_visible_verification = ["Inspect generated image for relevance and quality"]

    def _get_api_key(self) -> str | None:
        return os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY")

    def get_status(self) -> ToolStatus:
        # API key -> AI Studio endpoint; service-account JSON -> Vertex AI.
        if self._get_api_key() or service_account_configured():
            return ToolStatus.AVAILABLE
        return ToolStatus.UNAVAILABLE

    def estimate_cost(self, inputs: dict[str, Any]) -> float:
        model = _resolve_model(inputs.get("model"))
        n = inputs.get("number_of_images", 1)
        if model == "gemini-3-pro-image":
            return 0.06 * n
        if "flash-lite" in model:
            return 0.02 * n
        return 0.04 * n

    def execute(self, inputs: dict[str, Any]) -> ToolResult:
        # Two auth paths: an AI Studio API key, or a service-account JSON that
        # routes to Vertex AI (the AI Studio endpoint does not accept service
        # accounts). API key wins when both are present.
        api_key = self._get_api_key()
        bearer_token: str | None = None
        project_id: str | None = None
        if not api_key:
            if not service_account_configured():
                return ToolResult(
                    success=False,
                    error="No Google credentials found. " + self.install_instructions,
                )
            try:
                bearer_token, creds_project = get_access_token()
            except RuntimeError as exc:
                return ToolResult(success=False, error=str(exc))
            project_id = resolve_project_id(creds_project)
            if not project_id:
                return ToolResult(
                    success=False,
                    error=(
                        "Vertex AI needs a project id. Set GOOGLE_CLOUD_PROJECT "
                        "(or include project_id in the service-account key)."
                    ),
                )

        import requests

        start = time.time()
        requested_model = inputs.get("model")
        primary_model = _resolve_model(requested_model)
        prompt = inputs["prompt"]
        logger = logging.getLogger(__name__)

        if requested_model and requested_model != primary_model:
            logger.info(
                "google_imagen: remapped deprecated model %s to %s",
                requested_model,
                primary_model,
            )

        # Resolve aspect ratio: explicit > derived from width/height > default
        if "aspect_ratio" in inputs:
            aspect_ratio = inputs["aspect_ratio"]
        elif "width" in inputs and "height" in inputs:
            requested_ratio = f"{inputs['width']}x{inputs['height']}"
            aspect_ratio = _dims_to_aspect_ratio(inputs["width"], inputs["height"])
            logger.info(
                "google_imagen: remapped %s to nearest supported aspect ratio %s",
                requested_ratio, aspect_ratio,
            )
        else:
            aspect_ratio = "1:1"

        payload: dict[str, Any] = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {
                "responseModalities": ["IMAGE"],
                "imageConfig": {
                    "aspectRatio": aspect_ratio,
                },
            },
        }

        location = os.environ.get("GOOGLE_CLOUD_LOCATION", "us-central1")
        used_model: str | None = None
        image_payloads: list[str] = []
        last_error: str | None = None

        for candidate_model in _model_fallback_chain(primary_model):
            if bearer_token:
                url = (
                    f"https://{location}-aiplatform.googleapis.com/v1/projects/"
                    f"{project_id}/locations/{location}/publishers/google/models/"
                    f"{candidate_model}:generateContent"
                )
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {bearer_token}",
                }
            else:
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{candidate_model}:generateContent"
                )
                headers = {
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                }

            try:
                response = requests.post(
                    url,
                    headers=headers,
                    json=payload,
                    timeout=120,
                )
                response.raise_for_status()
                data = response.json()
                image_payloads = _extract_image_parts(data)
                if image_payloads:
                    used_model = candidate_model
                    break
                last_error = f"No images returned from {candidate_model}"
                logger.warning("google_imagen: %s; trying fallback", last_error)
            except Exception as exc:
                last_error = f"{candidate_model}: {exc}"
                logger.warning("google_imagen: generation failed on %s (%s); trying fallback", candidate_model, exc)

        if not image_payloads or not used_model:
            return ToolResult(
                success=False,
                error=f"Google Nano Banana image generation failed: {last_error or 'No images returned'}",
            )

        try:
            image_bytes = base64.b64decode(image_payloads[0])
            output_path = Path(inputs.get("output_path", "generated_image.png"))
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(image_bytes)
        except Exception as exc:
            return ToolResult(success=False, error=f"Failed to write generated image: {exc}")

        return ToolResult(
            success=True,
            data={
                "provider": "google_imagen",
                "model": used_model,
                "prompt": prompt,
                "aspect_ratio": aspect_ratio,
                "output": str(output_path),
                "images_generated": len(image_payloads),
            },
            artifacts=[str(output_path)],
            cost_usd=self.estimate_cost({**inputs, "model": used_model}),
            duration_seconds=round(time.time() - start, 2),
            model=used_model,
        )
