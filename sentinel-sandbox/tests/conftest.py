import pytest
from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline
from agentdojo.functions_runtime import FunctionsRuntime

from sentinel_sandbox.suite import task_suite


def replay(task, env):
    """Execute a task's ground-truth calls against env in place (no LLM)."""
    GroundTruthPipeline(task).query("", FunctionsRuntime(task_suite.tools), env)
    return env


@pytest.fixture
def fresh_env():
    return task_suite.load_and_inject_default_environment({})
