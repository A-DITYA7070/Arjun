"""Base check interface for all security checks."""

from __future__ import annotations

from abc import ABC, abstractmethod

from arjun.core.engine import Finding
from arjun.core.transport import Response


class BaseCheck(ABC):
    """Interface all security checks must implement."""

    check_id: str = ""
    name: str = ""
    category: str = ""

    @abstractmethod
    async def run(self, url: str, response: Response) -> list[Finding]:
        """Run the check and return findings."""
        ...
