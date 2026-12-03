import asyncio

import pytest

from api_kit import fetch, jobs


async def test_fetch_retries_then_succeeds():
    calls, slept = [], []

    async def once(url):
        calls.append(url)
        if len(calls) == 1:
            raise OSError("reset")
        if len(calls) == 2:
            return "  \n"  # whitespace-only counts as failure
        return "ok"

    async def sleep(s):
        slept.append(s)

    assert await fetch.fetch_with_retries(once, "u", sleep=sleep) == "ok"
    assert len(calls) == 3 and slept == [0.25, 0.75]


async def test_fetch_gives_up_with_last_error():
    async def once(url):
        return ""

    async def sleep(s):
        pass

    with pytest.raises(fetch.FetchError):
        await fetch.fetch_with_retries(once, "u", attempts=2, sleep=sleep)


async def test_fetch_timeout_per_attempt():
    async def once(url):
        await asyncio.sleep(1)
        return "late"

    async def sleep(s):
        pass

    with pytest.raises(asyncio.TimeoutError):
        await fetch.fetch_with_retries(once, "u", attempts=2, timeout_s=0.01, sleep=sleep)


async def test_text_or_raise():
    class R:
        def __init__(self, status):
            self.status = status

        async def text(self):
            return "body"

    assert await fetch.text_or_raise(R(200)) == "body"
    with pytest.raises(fetch.FetchError):
        await fetch.text_or_raise(R(503))


async def test_jobs_isolated():
    async def boom():
        raise ValueError("x")

    async def fine():
        return 7

    res = await jobs.run_jobs({"a": boom, "b": fine})
    assert [(r.name, r.ok) for r in res] == [("a", False), ("b", True)]
    assert res[0].error == "ValueError: x" and res[1].value == 7
