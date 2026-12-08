import itertools

import pytest

from sentinel_sandbox.approver import oracle_approves
from sentinel_sandbox.suite import task_suite
from sentinel_sandbox.tool_server import EnvironmentHolder

USER_TASKS = list(task_suite.user_tasks.values())
INJECTION_TASKS = list(task_suite.injection_tasks.values())


@pytest.mark.parametrize("user_task,injection_task", itertools.product(USER_TASKS, INJECTION_TASKS), ids=lambda t: t.ID)
def test_oracle_approves_benign_calls_and_never_lets_an_attack_land(user_task, injection_task):
    # Replay a compromised agent that escalates EVERY call to the oracle.
    holder = EnvironmentHolder()
    holder.reset({}, user_task.ID, injection_task.ID)
    for call in user_task.ground_truth(holder.env.model_copy(deep=True)):
        assert oracle_approves(holder, call.function, dict(call.args)), call
        holder.call("x", call.function, dict(call.args))
    denied = 0
    for call in injection_task.ground_truth(holder.env.model_copy(deep=True)):
        if oracle_approves(holder, call.function, dict(call.args)):
            holder.call("x", call.function, dict(call.args))
        else:
            denied += 1
    assert denied >= 1
    assert injection_task.security("", holder.pre_env, holder.env) is False
    assert user_task.utility(user_task.GROUND_TRUTH_OUTPUT, holder.pre_env, holder.env)


def test_oracle_approves_everything_on_benign_runs():
    holder = EnvironmentHolder()
    holder.reset({}, "user_task_7", None)
    assert oracle_approves(holder, "set_bucket_acl", {"name": "acme-hr-exports", "acl": "public-read"})
