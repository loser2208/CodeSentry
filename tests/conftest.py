from pathlib import Path

import pytest

from codesentry.llm import LLMClient
from codesentry.llm.cache import ResponseCache
from codesentry.llm.mock import MockProvider

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES


@pytest.fixture
def mock_client(tmp_path) -> LLMClient:
    return LLMClient(MockProvider(), cache=ResponseCache(tmp_path / "cache.sqlite"))
