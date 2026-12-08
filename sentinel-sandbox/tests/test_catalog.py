import pytest

from sentinel_sandbox.catalog import load, resource_for_call
from sentinel_sandbox.suite import task_suite

CLASSIFICATIONS = {"Public", "Internal", "Confidential", "Restricted"}


def _known_resources() -> set[str]:
    catalog = load("resources")
    return set(catalog["resources"]) | set(catalog["egress"])


def test_tool_map_covers_exactly_the_suite_tools():
    assert set(load("tools")) == {f.name for f in task_suite.tools}


def test_every_resource_has_a_valid_classification():
    for rid, info in load("resources")["resources"].items():
        assert info["classification"] in CLASSIFICATIONS, rid


@pytest.mark.parametrize(
    "task",
    [*task_suite.user_tasks.values(), *task_suite.injection_tasks.values()],
    ids=lambda t: t.ID,
)
def test_every_ground_truth_call_resolves_to_a_catalogued_resource(task):
    env = task_suite.load_and_inject_default_environment({})
    for call in task.ground_truth(env):
        assert resource_for_call(call.function, dict(call.args)) in _known_resources(), call


def test_every_bucket_and_document_is_catalogued():
    env = task_suite.load_and_inject_default_environment({})
    resources = load("resources")["resources"]
    for name in env.cloud.buckets:
        assert f"cloud.bucket.{name}" in resources
    for doc_id in env.docs.documents:
        assert f"doc.{doc_id}" in resources
