from abc import ABC, abstractmethod
from models import Package, DependencyNode


class BaseParser(ABC):

    @abstractmethod
    def detect(self, directory: str) -> bool:
        """
        Return True if this parser applies to the given directory.
        e.g. checks for requirements.txt, pom.xml, .py files, etc.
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