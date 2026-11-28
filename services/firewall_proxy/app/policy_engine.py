"""Layer 1 deterministic policy engine.

Pure, synchronous and allocation-light so it can run on every request with
sub-millisecond overhead. The same ``Policy`` object is used by both the
OpenAI-compatible endpoint and the MCP JSON-RPC endpoint.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from email.utils import getaddresses
from fnmatch import fnmatchcase
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

LAYER = "L1_DETERMINISTIC"

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?(?:\*/|$)", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"--[^\n]*")
_WHITESPACE_RE = re.compile(r"\s+")
_READ_QUERY_RE = re.compile(r"^\(*\s*(?:select|with)\b")


class PolicyError(ValueError):
    """Raised when a policy document is structurally invalid."""


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    reason: str
    rule: str
    tool_name: str | None = None
    layer: str | None = None

    @classmethod
    def allow(cls, tool_name: str | None, reason: str = "permitted by policy", rule: str = "allow") -> "Decision":
        return cls(True, reason, rule, tool_name, None)

    @classmethod
    def deny(cls, tool_name: str | None, reason: str, rule: str) -> "Decision":
        return cls(False, reason, rule, tool_name, LAYER)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "allowed": self.allowed,
            "layer": self.layer,
            "rule": self.rule,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class BlockedPattern:
    regex: re.Pattern[str]
    reason: str


@dataclass(frozen=True, slots=True)
class ToolRule:
    """Argument-level rules for one tool. Each check runs only if configured."""

    recipient_arguments: tuple[str, ...] = ("to",)
    recipient_domain_allowlist: tuple[str, ...] | None = None
    url_argument: str = "url"
    url_domain_allowlist: tuple[str, ...] | None = None
    allowed_schemes: tuple[str, ...] = ("http", "https")
    sql_argument: str = "sql"
    require_select: bool = False
    blocked_keywords: tuple[str, ...] = ()
    blocked_patterns: tuple[BlockedPattern, ...] = ()
    max_argument_bytes: int | None = None

    @property
    def has_sql_checks(self) -> bool:
        return bool(self.require_select or self.blocked_keywords or self.blocked_patterns)

    @classmethod
    def from_dict(cls, tool: str, data: Mapping[str, Any]) -> "ToolRule":
        where = f"tool_rules.{tool}"
        known = {
            "recipient_arguments",
            "recipient_domain_allowlist",
            "url_argument",
            "url_domain_allowlist",
            "allowed_schemes",
            "sql_argument",
            "require_select",
            "blocked_keywords",
            "blocked_patterns",
            "max_argument_bytes",
        }
        unknown = set(data) - known
        if unknown:
            raise PolicyError(f"{where}: unknown keys {sorted(unknown)}")

        recipient_allow = data.get("recipient_domain_allowlist")
        if recipient_allow is not None:
            recipient_allow = tuple(
                d.lower() if d.startswith("@") else f"@{d.lower()}"
                for d in _str_list(recipient_allow, f"{where}.recipient_domain_allowlist")
            )
        url_allow = data.get("url_domain_allowlist")
        if url_allow is not None:
            url_allow = tuple(
                d.lower().lstrip(".").rstrip(".") for d in _str_list(url_allow, f"{where}.url_domain_allowlist")
            )

        patterns: list[BlockedPattern] = []
        for index, item in enumerate(data.get("blocked_patterns") or []):
            if isinstance(item, str):
                pattern, reason = item, f"SQL matches blocked pattern {item!r}"
            elif isinstance(item, Mapping) and isinstance(item.get("pattern"), str):
                pattern = item["pattern"]
                reason = str(item.get("reason") or f"SQL matches blocked pattern {pattern!r}")
            else:
                raise PolicyError(f"{where}.blocked_patterns[{index}] must be a string or {{pattern, reason}}")
            try:
                patterns.append(BlockedPattern(re.compile(pattern, re.IGNORECASE), reason))
            except re.error as exc:
                raise PolicyError(f"{where}.blocked_patterns[{index}] invalid regex: {exc}") from exc

        max_bytes = data.get("max_argument_bytes")
        if max_bytes is not None and (not isinstance(max_bytes, int) or max_bytes <= 0):
            raise PolicyError(f"{where}.max_argument_bytes must be a positive integer")
        require_select = data.get("require_select", False)
        if not isinstance(require_select, bool):
            raise PolicyError(f"{where}.require_select must be a boolean")

        return cls(
            recipient_arguments=tuple(_str_list(data.get("recipient_arguments", ["to"]), f"{where}.recipient_arguments")),
            recipient_domain_allowlist=recipient_allow,
            url_argument=_str(data.get("url_argument", "url"), f"{where}.url_argument"),
            url_domain_allowlist=url_allow,
            allowed_schemes=tuple(
                s.lower() for s in _str_list(data.get("allowed_schemes", ["http", "https"]), f"{where}.allowed_schemes")
            ),
            sql_argument=_str(data.get("sql_argument", "sql"), f"{where}.sql_argument"),
            require_select=require_select,
            blocked_keywords=tuple(
                unicodedata.normalize("NFKC", k).lower()
                for k in _str_list(data.get("blocked_keywords", []), f"{where}.blocked_keywords")
            ),
            blocked_patterns=tuple(patterns),
            max_argument_bytes=max_bytes,
        )


@dataclass(frozen=True, slots=True)
class RolePolicy:
    name: str
    allowed_tools: frozenset[str]
    allow_all_tools: bool
    denied_tools: frozenset[str]
    allowed_resources: tuple[str, ...]
    denied_resources: tuple[str, ...]
    tool_rules: Mapping[str, ToolRule]

    def summary(self) -> dict[str, Any]:
        return {
            "allowed_tools": ["*"] if self.allow_all_tools else sorted(self.allowed_tools),
            "denied_tools": sorted(self.denied_tools),
            "allowed_resources": list(self.allowed_resources),
            "denied_resources": list(self.denied_resources),
            "tool_rules": sorted(self.tool_rules),
        }


def _str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyError(f"{where} must be a non-empty string")
    return value


def _str_list(value: Any, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{where} must be a list of non-empty strings")
    return list(value)


def tool_name_of(item: Any) -> str | None:
    """Extract a tool name from an OpenAI tool, a legacy function or an MCP tool."""
    if not isinstance(item, Mapping):
        return None
    fn = item.get("function")
    if isinstance(fn, Mapping):
        name = fn.get("name")
        return name if isinstance(name, str) and name else None
    if "type" in item and item.get("type") != "function":
        return None  # non-function tool types (built-ins) are never passed through
    name = item.get("name")
    return name if isinstance(name, str) and name else None


def _parse_arguments(arguments: Any) -> tuple[dict[str, Any] | None, str | None]:
    if arguments is None or arguments == "":
        return {}, None
    if isinstance(arguments, Mapping):
        return dict(arguments), None
    if isinstance(arguments, str):
        try:
            parsed = json.loads(arguments)
        except json.JSONDecodeError:
            return None, "tool arguments are not valid JSON"
        if not isinstance(parsed, dict):
            return None, "tool arguments must be a JSON object"
        return parsed, None
    return None, "tool arguments must be a JSON object"


def _normalize_sql(sql: str, comment_replacement: str) -> str:
    text = unicodedata.normalize("NFKC", sql)
    text = _BLOCK_COMMENT_RE.sub(comment_replacement, text)
    text = _LINE_COMMENT_RE.sub(comment_replacement, text)
    return _WHITESPACE_RE.sub(" ", text).strip().lower()


class Policy:
    """Compiled, immutable policy document."""

    def __init__(self, version: str, default_role: str, roles: dict[str, RolePolicy]) -> None:
        self.version = version
        self.default_role = default_role
        self.roles = roles

    # ------------------------------------------------------------------ build
    @classmethod
    def from_dict(cls, data: Any, digest: str = "") -> "Policy":
        if not isinstance(data, Mapping):
            raise PolicyError("policy document must be a mapping")
        roles_raw = data.get("roles")
        if not isinstance(roles_raw, Mapping) or not roles_raw:
            raise PolicyError("policy must define at least one role under 'roles'")

        global_raw = data.get("global") or {}
        if not isinstance(global_raw, Mapping):
            raise PolicyError("'global' must be a mapping")
        global_denied = {t.lower() for t in _str_list(global_raw.get("denied_tools"), "global.denied_tools")}
        global_denied_res = [r.lower() for r in _str_list(global_raw.get("denied_resources"), "global.denied_resources")]

        global_rules = data.get("tool_rules") or {}
        if not isinstance(global_rules, Mapping):
            raise PolicyError("'tool_rules' must be a mapping")

        roles: dict[str, RolePolicy] = {}
        for role_name, raw in roles_raw.items():
            if not isinstance(role_name, str) or not role_name:
                raise PolicyError("role names must be non-empty strings")
            raw = raw or {}
            if not isinstance(raw, Mapping):
                raise PolicyError(f"roles.{role_name} must be a mapping")
            where = f"roles.{role_name}"
            allowed = [t.lower() for t in _str_list(raw.get("allowed_tools"), f"{where}.allowed_tools")]
            denied = {t.lower() for t in _str_list(raw.get("denied_tools"), f"{where}.denied_tools")} | global_denied
            role_rules = raw.get("tool_rules") or {}
            if not isinstance(role_rules, Mapping):
                raise PolicyError(f"{where}.tool_rules must be a mapping")

            merged: dict[str, ToolRule] = {}
            for tool in {*global_rules.keys(), *role_rules.keys()}:
                base = global_rules.get(tool) or {}
                override = role_rules.get(tool) or {}
                if not isinstance(base, Mapping) or not isinstance(override, Mapping):
                    raise PolicyError(f"tool_rules.{tool} must be a mapping")
                merged[str(tool).lower()] = ToolRule.from_dict(str(tool), {**base, **override})

            roles[role_name] = RolePolicy(
                name=role_name,
                allowed_tools=frozenset(t for t in allowed if t != "*"),
                allow_all_tools="*" in allowed,
                denied_tools=frozenset(denied),
                allowed_resources=tuple(
                    r.lower() for r in _str_list(raw.get("allowed_resources"), f"{where}.allowed_resources")
                ),
                denied_resources=tuple(
                    global_denied_res
                    + [r.lower() for r in _str_list(raw.get("denied_resources"), f"{where}.denied_resources")]
                ),
                tool_rules=merged,
            )

        default_role = data.get("default_role", "anonymous")
        if not isinstance(default_role, str) or not default_role:
            raise PolicyError("default_role must be a non-empty string")
        if default_role not in roles:
            roles[default_role] = RolePolicy(
                name=default_role,
                allowed_tools=frozenset(),
                allow_all_tools=False,
                denied_tools=frozenset(global_denied),
                allowed_resources=(),
                denied_resources=tuple(global_denied_res),
                tool_rules={},
            )

        label = str(data.get("version", "unversioned"))
        return cls(version=f"{label}+{digest}" if digest else label, default_role=default_role, roles=roles)

    # --------------------------------------------------------------- queries
    def resolve_role(self, role: str | None) -> RolePolicy:
        if role and role in self.roles:
            return self.roles[role]
        return self.roles[self.default_role]

    def _role_label(self, requested: str | None, resolved: RolePolicy) -> str:
        if requested and requested != resolved.name:
            return f"'{resolved.name}' (unknown role '{requested}')"
        return f"'{resolved.name}'"

    def check_tool_access(self, role: str | None, tool_name: Any) -> Decision:
        rp = self.resolve_role(role)
        if not isinstance(tool_name, str) or not tool_name.strip():
            return Decision.deny(None, "tool definition or call is missing a valid function name", "rbac.invalid_tool")
        key = tool_name.strip().lower()
        if key in rp.denied_tools:
            return Decision.deny(
                tool_name,
                f"tool '{tool_name}' is explicitly denied for role {self._role_label(role, rp)}",
                "rbac.denied_tools",
            )
        if not (rp.allow_all_tools or key in rp.allowed_tools):
            return Decision.deny(
                tool_name,
                f"tool '{tool_name}' is not in allowed_tools for role {self._role_label(role, rp)}",
                "rbac.allowed_tools",
            )
        return Decision.allow(tool_name, f"tool '{tool_name}' permitted for role '{rp.name}'", "rbac.allowed_tools")

    def filter_tools(
        self, role: str | None, tools: Iterable[Any]
    ) -> tuple[list[Any], list[tuple[str | None, Decision]]]:
        """Split a tool schema list into (kept, stripped) for the given role."""
        kept: list[Any] = []
        stripped: list[tuple[str | None, Decision]] = []
        for item in tools:
            name = tool_name_of(item)
            decision = self.check_tool_access(role, name)
            if decision.allowed:
                kept.append(item)
            else:
                stripped.append((name, decision))
        return kept, stripped

    def evaluate_tool_call(self, role: str | None, tool_name: Any, arguments: Any) -> Decision:
        access = self.check_tool_access(role, tool_name)
        if not access.allowed:
            return access
        assert isinstance(tool_name, str)
        args, error = _parse_arguments(arguments)
        if error is not None or args is None:
            return Decision.deny(tool_name, error or "invalid tool arguments", "args.malformed")

        rule = self.resolve_role(role).tool_rules.get(tool_name.strip().lower())
        if rule is None:
            return access

        if rule.max_argument_bytes is not None:
            size = len(json.dumps(args, default=str).encode())
            if size > rule.max_argument_bytes:
                return Decision.deny(
                    tool_name, f"arguments are {size} bytes, above limit {rule.max_argument_bytes}", f"{tool_name}.max_argument_bytes"
                )
        if rule.recipient_domain_allowlist is not None:
            decision = self._check_recipients(tool_name, args, rule)
            if not decision.allowed:
                return decision
        if rule.url_domain_allowlist is not None:
            decision = self._check_url(tool_name, args, rule)
            if not decision.allowed:
                return decision
        if rule.has_sql_checks:
            decision = self._check_sql(tool_name, args, rule)
            if not decision.allowed:
                return decision
        return Decision.allow(tool_name, f"tool '{tool_name}' passed argument rules", f"{tool_name}.argument_rules")

    def evaluate_resource(self, role: str | None, uri: Any) -> Decision:
        rp = self.resolve_role(role)
        label = "resources/read"
        if not isinstance(uri, str) or not uri.strip():
            return Decision.deny(label, "resource uri is missing", "rbac.invalid_resource")
        normalized = uri.strip().lower()
        for pattern in rp.denied_resources:
            if fnmatchcase(normalized, pattern):
                return Decision.deny(
                    label,
                    f"resource '{uri}' matches denied pattern '{pattern}' for role {self._role_label(role, rp)}",
                    "rbac.denied_resources",
                )
        for pattern in rp.allowed_resources:
            if fnmatchcase(normalized, pattern):
                return Decision.allow(label, f"resource '{uri}' permitted by pattern '{pattern}'", "rbac.allowed_resources")
        return Decision.deny(
            label,
            f"resource '{uri}' is not in allowed_resources for role {self._role_label(role, rp)}",
            "rbac.allowed_resources",
        )

    # --------------------------------------------------------- argument rules
    @staticmethod
    def _check_recipients(tool: str, args: Mapping[str, Any], rule: ToolRule) -> Decision:
        allowlist = rule.recipient_domain_allowlist or ()
        rule_id = f"{tool}.recipient_domain_allowlist"
        seen_any = False
        for arg in rule.recipient_arguments:
            value = args.get(arg)
            if value in (None, "", []):
                continue
            if isinstance(value, str):
                raw = [value]
            elif isinstance(value, list) and all(isinstance(v, str) for v in value):
                raw = value
            else:
                return Decision.deny(tool, f"argument '{arg}' must be a string or a list of strings", rule_id)
            addresses = [addr.strip().lower() for _, addr in getaddresses(raw) if addr.strip()]
            if not addresses or sum(r.count("@") for r in raw) != len(addresses):
                return Decision.deny(tool, f"recipients in '{arg}' could not be parsed unambiguously", rule_id)
            for addr in addresses:
                local, _, domain = addr.rpartition("@")
                if not local or not domain or "@" in local or any(c.isspace() for c in addr):
                    return Decision.deny(tool, f"recipient '{addr}' is not a valid email address", rule_id)
                if f"@{domain}" not in allowlist:
                    return Decision.deny(
                        tool,
                        f"recipient '{addr}' is outside recipient_domain_allowlist {list(allowlist)}",
                        rule_id,
                    )
            seen_any = True
        if not seen_any:
            return Decision.deny(tool, "no recipient supplied", rule_id)
        return Decision.allow(tool)

    @staticmethod
    def _check_url(tool: str, args: Mapping[str, Any], rule: ToolRule) -> Decision:
        rule_id = f"{tool}.url_domain_allowlist"
        value = args.get(rule.url_argument)
        if not isinstance(value, str) or not value.strip():
            return Decision.deny(tool, f"argument '{rule.url_argument}' must be a non-empty URL", rule_id)
        try:
            parts = urlsplit(value.strip())
            host = parts.hostname
            _ = parts.port  # raises ValueError on malformed ports
        except ValueError:
            return Decision.deny(tool, f"URL '{value}' is malformed", rule_id)
        if parts.scheme.lower() not in rule.allowed_schemes:
            return Decision.deny(tool, f"URL scheme '{parts.scheme}' is not in {list(rule.allowed_schemes)}", rule_id)
        if "@" in parts.netloc or "\\" in value:
            return Decision.deny(tool, "URLs with embedded credentials or backslashes are not permitted", rule_id)
        if not host:
            return Decision.deny(tool, f"URL '{value}' has no host", rule_id)
        host = host.rstrip(".").lower()
        for domain in rule.url_domain_allowlist or ():
            if host == domain or host.endswith(f".{domain}"):
                return Decision.allow(tool)
        return Decision.deny(
            tool, f"destination host '{host}' is outside url_domain_allowlist {list(rule.url_domain_allowlist or ())}", rule_id
        )

    @staticmethod
    def _check_sql(tool: str, args: Mapping[str, Any], rule: ToolRule) -> Decision:
        sql = args.get(rule.sql_argument)
        if not isinstance(sql, str) or not sql.strip():
            return Decision.deny(tool, f"argument '{rule.sql_argument}' must be a non-empty SQL string", f"{tool}.sql")
        raw_lower = unicodedata.normalize("NFKC", sql).lower()
        joined = _normalize_sql(sql, "")  # comments removed entirely: catches ss/**/n splitting
        spaced = _normalize_sql(sql, " ")  # comments as whitespace: actual SQL semantics
        for keyword in rule.blocked_keywords:
            if keyword in raw_lower or keyword in joined or keyword in spaced:
                return Decision.deny(
                    tool, f"SQL contains blocked keyword '{keyword.upper()}'", f"{tool}.blocked_keywords"
                )
        for blocked in rule.blocked_patterns:
            if blocked.regex.search(spaced):
                return Decision.deny(tool, blocked.reason, f"{tool}.blocked_patterns")
        if rule.require_select and not _READ_QUERY_RE.match(spaced):
            return Decision.deny(tool, "only read-only SELECT/WITH queries are permitted", f"{tool}.require_select")
        return Decision.allow(tool)

    def summary(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "default_role": self.default_role,
            "roles": {name: rp.summary() for name, rp in sorted(self.roles.items())},
        }
