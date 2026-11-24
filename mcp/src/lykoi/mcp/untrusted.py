# SPDX-License-Identifier: AGPL-3.0-or-later
"""Text from monitored systems, wrapped before a model reads it (ADR 0005, ADR 0018).

The API marks every field that can hold text from a source (a hostname, an alert, a
page title) with ``x-lykoi-untrusted``. This module reads the API's own OpenAPI schema
and wraps those values as ``{"untrusted": value}``, so a new marked field is covered
without a change here. A response it cannot map to a schema, or a free-form object, is
wrapped whole: when in doubt, it is data.
"""

import re
from typing import Any

MARK = "x-lykoi-untrusted"
KEY = "untrusted"


def wrap(value: Any) -> dict[str, Any]:
    return {KEY: value}


class Schema:
    """The API's OpenAPI schema, for the responses the MCP server reads."""

    def __init__(self, openapi: dict[str, Any]) -> None:
        self._components: dict[str, Any] = (openapi.get("components") or {}).get("schemas") or {}
        self._responses: list[tuple[re.Pattern[str], dict[str, Any]]] = []
        for path, item in (openapi.get("paths") or {}).items():
            content = ((item.get("get") or {}).get("responses") or {}).get("200", {}).get(
                "content"
            ) or {}
            schema = (content.get("application/json") or {}).get("schema")
            if schema is not None:
                pattern = re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(path))
                self._responses.append((re.compile(f"^{pattern}$"), schema))

    def marks(self) -> int:
        """How many fields the schema marks as untrusted, to check it was understood."""
        return _count(self._components)

    def response(self, path: str, value: Any) -> Any:
        """A GET response with every untrusted value wrapped."""
        for pattern, schema in self._responses:
            if pattern.match(path):
                return self._walk(value, schema, depth=0)
        return wrap(value)

    def _resolve(self, schema: dict[str, Any]) -> dict[str, Any]:
        seen = 0
        while "$ref" in schema and seen < 20:
            name = str(schema["$ref"]).rsplit("/", 1)[-1]
            schema = {
                **self._components.get(name, {}),
                **{k: v for k, v in schema.items() if k != "$ref"},
            }
            seen += 1
        return schema

    def _walk(self, value: Any, schema: dict[str, Any], depth: int) -> Any:
        if value is None:
            return None
        if depth > 40:
            return wrap(value)
        schema = self._resolve(schema)
        if schema.get(MARK):
            return wrap(value)
        for key in ("anyOf", "oneOf", "allOf"):
            options = [self._resolve(o) for o in schema.get(key) or []]
            if any(o.get(MARK) for o in options):
                return wrap(value)
            fitting = [o for o in options if _fits(value, o)]
            if fitting:
                return self._walk(value, fitting[0], depth + 1)
        if isinstance(value, dict):
            properties: dict[str, Any] = schema.get("properties") or {}
            extra = schema.get("additionalProperties")
            if not properties and not isinstance(extra, dict):
                return wrap(value)  # free-form: whatever a source put there
            return {
                k: self._walk(
                    v, properties.get(k) or (extra if isinstance(extra, dict) else {}), depth + 1
                )
                for k, v in value.items()
            }
        if isinstance(value, list):
            items = schema.get("items")
            if not isinstance(items, dict):
                return wrap(value)
            return [self._walk(v, items, depth + 1) for v in value]
        if isinstance(value, str) and not schema:
            return wrap(value)  # a string the schema says nothing about
        return value


def _fits(value: Any, schema: dict[str, Any]) -> bool:
    kind = schema.get("type")
    if kind == "null":
        return value is None
    if isinstance(value, dict):
        return kind == "object" or "properties" in schema or "additionalProperties" in schema
    if isinstance(value, list):
        return kind == "array"
    if isinstance(value, bool):
        return kind == "boolean"
    if isinstance(value, int | float):
        return kind in ("integer", "number")
    if isinstance(value, str):
        return kind == "string" or "enum" in schema or "const" in schema
    return False


def _count(node: Any) -> int:
    if isinstance(node, dict):
        return int(bool(node.get(MARK))) + sum(_count(v) for v in node.values())
    if isinstance(node, list):
        return sum(_count(v) for v in node)
    return 0
