"""Per-request Ollama options shared by Analyze and Copilot."""

import os


def chat_options(*, temperature: float, num_predict: int) -> dict:
    options = {"temperature": temperature, "num_ctx": 4096, "num_predict": num_predict}
    layers = os.getenv("SENTINEL_GPU_LAYERS", "").strip()
    if layers:
        if not layers.isdecimal() or int(layers) > 1024:
            raise ValueError("SENTINEL_GPU_LAYERS must be blank or between 0 and 1024")
        options["num_gpu"] = int(layers)
    return options
