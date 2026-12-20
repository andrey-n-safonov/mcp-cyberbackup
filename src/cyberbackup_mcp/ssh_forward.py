import asyncio
import os
import tempfile
from contextlib import suppress
from pathlib import Path
from urllib.parse import urlsplit


class SSHForward:
    """Forward one API endpoint through OpenSSH for the life of the MCP server."""

    def __init__(self, ssh_host: str, api_url: str):
        url = urlsplit(api_url)
        if url.scheme not in {"http", "https"} or not url.hostname:
            raise ValueError("Cyber Backup url must be an HTTP(S) URL with a hostname")
        host = url.hostname
        self.destination = f"[{host}]" if ":" in host else host
        self.port = url.port or (443 if url.scheme == "https" else 80)
        self.ssh_host = ssh_host
        self.lock = asyncio.Lock()
        self.directory = None
        self.process = None

    async def socket_path(self) -> str:
        async with self.lock:
            if self.process is not None and self.process.returncode is None:
                return str(Path(self.directory.name) / "api.sock")

            await self.close()
            self.directory = tempfile.TemporaryDirectory(prefix="cyberbackup-ssh-", dir="/tmp")
            path = Path(self.directory.name) / "api.sock"
            env = {key: value for key, value in os.environ.items() if not key.startswith("CYBERBACKUP_")}
            try:
                self.process = await asyncio.create_subprocess_exec(
                    "ssh", "-N", "-T", "-S", "none",
                    "-o", "BatchMode=yes",
                    "-o", "StrictHostKeyChecking=yes",
                    "-o", "ExitOnForwardFailure=yes",
                    "-o", "ConnectTimeout=5",
                    "-o", "ServerAliveInterval=15",
                    "-o", "ServerAliveCountMax=2",
                    "-L", f"{path}:{self.destination}:{self.port}",
                    "--", self.ssh_host,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    env=env,
                )
                async with asyncio.timeout(8):
                    while not path.is_socket():
                        if self.process.returncode is not None:
                            raise ConnectionError(f"SSH forwarding via {self.ssh_host} failed ({self.process.returncode})")
                        await asyncio.sleep(0.05)
                return str(path)
            except BaseException:
                await self.close()
                raise

    async def close(self) -> None:
        if self.process is not None and self.process.returncode is None:
            with suppress(ProcessLookupError):
                self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 2)
            except TimeoutError:
                with suppress(ProcessLookupError):
                    self.process.kill()
                await self.process.wait()
        self.process = None
        if self.directory is not None:
            self.directory.cleanup()
            self.directory = None
