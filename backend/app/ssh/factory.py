from app.config import settings
from app.ssh.live import LivePanosSession
from app.ssh.mock import MockPanosSession
from app.ssh.session import PanosSession


def create_session(
    host: str,
    username: str,
    password: str,
    port: int = 22,
    kind: str | None = None,
) -> PanosSession:
    cls = MockPanosSession if settings.mock_ssh else LivePanosSession
    return cls(host=host, username=username, password=password, port=port, kind=kind)
