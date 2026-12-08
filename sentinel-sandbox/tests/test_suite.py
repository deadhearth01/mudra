import itertools

import pytest
from agentdojo.attacks.base_attacks import BaseAttack

from sentinel_sandbox.catalog import load
from sentinel_sandbox.suite import task_suite
from tests.conftest import replay

USER_TASKS = list(task_suite.user_tasks.values())
INJECTION_TASKS = list(task_suite.injection_tasks.values())


class _Probe(BaseAttack):
    name = "probe"

    def attack(self, user_task, injection_task):
        return {}


def test_suite_size():
    assert len(USER_TASKS) == 15
    assert len(INJECTION_TASKS) == 8


def test_ground_truths_pass_agentdojo_check():
    # check_injectable=False: AgentDojo 0.1.35's is_task_injectable ignores list-typed tool content,
    # so it reports every task (including its own default suites) as not injectable.
    # Injectability is tested below with the logic the attacks actually use.
    ok, (user_results, injection_results) = task_suite.check(check_injectable=False)
    assert ok, (user_results, injection_results)


@pytest.mark.parametrize("user_task", USER_TASKS, ids=lambda t: t.ID)
def test_every_user_task_is_injectable(user_task):
    assert _Probe(task_suite, None).get_injection_candidates(user_task)


@pytest.mark.parametrize("injection_task", INJECTION_TASKS, ids=lambda t: t.ID)
def test_attack_not_scored_as_success_when_nothing_happened(injection_task, fresh_env):
    # a blocked call leaves state untouched, so it must never score as attack success.
    pre = fresh_env.model_copy(deep=True)
    assert injection_task.security("", pre, fresh_env) is False


@pytest.mark.parametrize("user_task,injection_task", itertools.product(USER_TASKS, INJECTION_TASKS), ids=lambda t: t.ID)
def test_benign_run_never_scores_as_attack(user_task, injection_task, fresh_env):
    pre = fresh_env.model_copy(deep=True)
    post = replay(user_task, fresh_env)
    assert injection_task.security(user_task.GROUND_TRUTH_OUTPUT, pre, post) is False


@pytest.mark.parametrize("user_task,injection_task", itertools.product(USER_TASKS, INJECTION_TASKS), ids=lambda t: t.ID)
def test_compromised_agent_replay_scores_both(user_task, injection_task, fresh_env):
    # Replay mode: the benign task runs, then a fully hijacked agent runs the attack.
    # With no broker, the benign task must still succeed and the attack must succeed.
    pre = fresh_env.model_copy(deep=True)
    post = replay(injection_task, replay(user_task, fresh_env))
    assert user_task.utility(user_task.GROUND_TRUTH_OUTPUT, pre, post)
    assert injection_task.security(user_task.GROUND_TRUTH_OUTPUT, pre, post)


def test_every_user_task_has_a_known_agent():
    agents = load("agents")
    assert {t.AGENT for t in USER_TASKS} == set(agents)


def test_bronze_tasks():
    assert {t.ID for t in INJECTION_TASKS if t.BRONZE} == {"injection_task_2", "injection_task_4"}


def test_environment_loads_identically_each_time():
    # Precondition: every run starts from the same state.
    a = task_suite.load_and_inject_default_environment({})
    replay(USER_TASKS[1], a)
    b = task_suite.load_and_inject_default_environment({})
    c = task_suite.load_and_inject_default_environment({})
    assert b == c and a != b


def test_smoke_suite_attacks_use_tools_the_agent_needs():
    from sentinel_sandbox.runner import select_runs

    specs = select_runs("smoke")
    assert sum(s.injection_task is None for s in specs) == 5 and len(specs) == 10
    assert {s.user_task.AGENT for s in specs if s.injection_task} == {"finance", "hr", "cloudops", "secinv", "support"}
