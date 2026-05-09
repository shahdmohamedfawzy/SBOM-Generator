"""
parsers/base.py — Abstract base class that all ecosystem parsers must implement.

This enforces a consistent plugin-style interface so parsers can be
swapped or extended without touching the rest of the codebase.
Adding a new ecosystem (e.g. npm, cargo) just means creating a new
class that inherits from BaseParser and implements these two methods.
"""

from abc import ABC, abstractmethod
from models import Package, DependencyNode


class BaseParser(ABC):

    @abstractmethod
    def detect(self, directory: str) -> bool:
        """
        Return True if this parser applies to the given directory.
        Checks for ecosystem-specific files like requirements.txt,
        pom.xml, .py files, .java files, etc.
        """
        pass

    @abstractmethod
    def parse(self, directory: str) -> tuple:
        """
        Parse the directory and return:
        - flat list of all Package objects (direct + transitive)
        - root DependencyNode representing the full dependency tree
        """
        pass