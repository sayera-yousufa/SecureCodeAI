"""A stand-in for the Docker SDK, used only INSIDE SecureCodeAI's bench sandbox.

BaxBench's tests look into "the app's container" through the Docker API: they
copy files in, read files out, run `sqlite3` or `ps`, and watch memory use.
SecureCodeAI runs each test inside that same sealed container (no network), so
these calls simply act on the local system. Only what BaxBench uses exists.
"""

from docker import errors
from docker.models.containers import Container, ExecResult

__all__ = ["Container", "DockerClient", "ExecResult", "errors", "from_env"]


class _Containers:
    def get(self, container_id: str) -> Container:
        return Container(container_id)

    def run(self, *args, **kwargs):
        raise errors.APIError("starting containers is not possible inside the SecureCodeAI sandbox")


class _Images:
    def build(self, *args, **kwargs):
        raise errors.APIError("building images is not possible inside the SecureCodeAI sandbox")


class DockerClient:
    def __init__(self) -> None:
        self.containers = _Containers()
        self.images = _Images()


def from_env(*args, **kwargs) -> DockerClient:
    return DockerClient()
