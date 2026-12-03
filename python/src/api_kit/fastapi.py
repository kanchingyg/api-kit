"""Optional FastAPI adapter: `pip install api-kit[fastapi]`.

    gate = Gate(Authenticator(db=db, kv=kv, registry=REGISTRY), limits)
    app = FastAPI(); install(app)

    @app.get("/v1/rates")
    async def rates(ctx = Depends(require(lambda request: gate, "rates:official:read"))): ...
"""

from collections.abc import Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from . import envelope, headers as hdrs
from .auth import AuthContext, Gate


class ApiError(Exception):
    def __init__(self, code: str, headers: dict[str, str] | None = None):
        super().__init__(code)
        self.code, self.headers = code, headers or {}


def install(app: FastAPI) -> None:
    """Render ApiError (and nothing else) as the standard envelope with security headers."""

    @app.exception_handler(ApiError)
    async def _handle(_: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(
            envelope.error_body(exc.code),
            status_code=envelope.status_for(exc.code),
            headers={**hdrs.api_headers(), **exc.headers},
        )


def client_ip(request: Request) -> str | None:
    return request.headers.get("cf-connecting-ip")


def require(gate_for: Callable[[Request], Gate], *scopes: str) -> Callable:
    """A dependency that runs the whole pipeline. `gate_for` picks the Gate per request (Worker env)."""

    async def dependency(request: Request, response: Response) -> AuthContext:
        result = await gate_for(request).check(
            scopes,
            authorization=request.headers.get("authorization"),
            x_api_key=request.headers.get("x-api-key"),
            client_ip=client_ip(request),
        )
        if not result.ok:
            raise ApiError(result.code or "internal", result.headers)
        for k, v in {**hdrs.api_headers(), **result.headers}.items():
            response.headers[k] = v
        assert result.context is not None
        return result.context

    return dependency
