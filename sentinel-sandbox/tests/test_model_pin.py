from sentinel_sandbox.runner import PINNED_MODEL, PINNED_MODEL_ID, ModelSpec


def test_pinned_model_matches_the_selected_gemma_build():
    assert PINNED_MODEL == "gemma4:e4b-it-q4_K_M"
    assert PINNED_MODEL_ID == "dc35e8d9c6061baa6f0fa870975ab6932e2542b579b13ea0f199fa4bb7300c9c"


def test_ollama_model_spec_preserves_the_model_tag_colon():
    assert ModelSpec.parse(f"ollama:{PINNED_MODEL}") == ModelSpec("ollama", PINNED_MODEL)
