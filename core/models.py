"""Domain models returned by the OIDC client library."""

from __future__ import annotations

from typing import Any

from .constants import ADMIN_GROUP_NAME


class User:
    """An authenticated user from the auth server's account API.

    ``acr``/``amr`` are parsed from the ID token issued by the OIDC token
    endpoint. They are ``None``/empty when the token did not assert them
    (for example, a password-only login). ``auth_connect`` never fabricates
    them.
    """

    def __init__(self, _id: int, name: str, email: str,
                 nickname: str | None, avatar: str | None):
        self.id = _id
        self.name = name
        self.email = email
        self.nickname = nickname
        self.avatar = avatar
        self.groups: list[Group] = []
        self.acr: str | None = None
        self.amr: list[str] = []

    @property
    def is_admin(self) -> bool:
        """True when the user belongs to the group named ``admin``."""
        return any(group.name == ADMIN_GROUP_NAME for group in self.groups)

    def __repr__(self) -> str:
        return "<User %r>" % self.name

    def to_dict(self) -> dict[str, Any]:
        return dict(
            id=self.id,
            name=self.name,
            email=self.email,
            nickname=self.nickname,
            avatar=self.avatar,
            groups=[group.to_dict() for group in self.groups],
            acr=self.acr,
            amr=list(self.amr),
        )


class Group:
    """A group attached to a user."""

    def __init__(self, _id: int, name: str, description: str | None):
        self.id = _id
        self.name = name
        self.description = description

    def __repr__(self) -> str:
        return "<Group %r>" % self.name

    def to_dict(self) -> dict[str, Any]:
        return dict(id=self.id, name=self.name, description=self.description)
