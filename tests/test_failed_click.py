"""A browser action that fails must not be recorded as executed."""
import asyncio

import pytest



def test_failed_click_is_not_recorded_as_executed():
    from agent.web_agent import AutonomousWebAgent

    class Page:
        async def evaluate(self, *a):
            return None

        async def wait_for_selector(self, *a, **kw):
            raise TimeoutError("covered")

    agent = object.__new__(AutonomousWebAgent)
    with pytest.raises(TimeoutError):
        asyncio.run(agent._execute_action(Page(), {"type": "CLICK", "selector": "#go"}))
