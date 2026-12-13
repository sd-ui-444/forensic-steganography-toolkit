
from abc import ABC, abstractmethod
from pathlib import Path


class FormatPlugin(ABC):
    """
    Common interface that every format-specific plugin must follow.
    """

    @abstractmethod
    def can_handle(self, file_path: str | Path) -> bool:
        pass

    @abstractmethod
    def analyze(self, file_path: str | Path) -> dict:
        pass

    @abstractmethod
    def embed(self, carrier_path, payload_path, output_path, password=None):
        pass

    @abstractmethod
    def extract(self, carrier_path, output_path, password=None):
        pass
