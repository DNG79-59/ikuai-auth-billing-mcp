"""Test transport that supplies the common iKuai login handshake."""

import httpx


def authenticated_transport(handler):
    async def wrapped(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/Action/login":
            return httpx.Response(
                200,
                json={"Result": 10000},
                headers={"set-cookie": "ikuai_sid=test-session; Path=/"},
            )
        return await handler(request)

    return httpx.MockTransport(wrapped)
