"""Sample Python module with functions, classes, and deliberate secrets."""

import os
from typing import Optional

# API_KEY = "sk-1234567890abcdef1234567890abcdef"
# ^^ DELIBERATE SECRET for testing


def calculate_sum(a: int, b: int) -> int:
    """A simple utility function."""
    return a + b


class DatabaseConfig:
    """Database configuration class."""

    HOST = "localhost"
    PORT = 5432
    PASSWORD = "super_secret_db_pass_123!"
    # ^^ DELIBERATE SECRET

    def __init__(self, db_name: str):
        self.db_name = db_name

    def connection_string(self) -> str:
        return f"postgresql://admin:{self.PASSWORD}@{self.HOST}:{self.PORT}/{self.db_name}"
        # ^^ DELIBERATE CONNECTION STRING SECRET


class UserService:
    """A user service with some business logic."""

    def __init__(self):
        self._users = {}

    def add_user(self, name: str, email: str) -> None:
        self._users[name] = email

    def get_user(self, name: str) -> Optional[str]:
        return self._users.get(name)


def authenticate(token: str) -> bool:
    """Pretend authentication."""
    # Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
    # ^^ DELIBERATE BEARER TOKEN
    return len(token) > 10
