# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
"""
Plugin Registry

In-memory and file-based registry for discovering, searching, and managing
AgentMesh plugins. Supports semver-aware version matching.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Optional

from packaging.specifiers import SpecifierSet

from agent_marketplace.manifest import MarketplaceError, PluginManifest, PluginType
from agent_marketplace.marketplace_policy import (
    MarketplacePolicy,
    evaluate_plugin_compliance,
)

logger = logging.getLogger(__name__)


class PluginRegistry:
    """Registry for plugin manifests with search and version matching.

    Stores plugin metadata in memory with optional file-based persistence.

    Args:
        storage_path: Optional path to a JSON file for persistent storage.
        marketplace_policy: Optional marketplace policy to enforce on registration.

    Example:
        >>> registry = PluginRegistry()
        >>> registry.register(manifest)
        >>> results = registry.search("governance")
    """

    def __init__(
        self,
        storage_path: Optional[Path] = None,
        marketplace_policy: Optional[MarketplacePolicy] = None,
    ) -> None:
        self._plugins: dict[str, dict[str, PluginManifest]] = {}
        self._storage_path = storage_path
        self._marketplace_policy = marketplace_policy
        # Re-entrant so register/unregister can call _persist (which may
        # itself acquire the lock in future) without deadlocking.
        self._lock = threading.RLock()
        if storage_path and storage_path.exists():
            self._load_from_file()

    # ------------------------------------------------------------------
    # CRUD operations
    # ------------------------------------------------------------------

    def register(
        self,
        manifest: PluginManifest,
        mcp_servers: list[str] | None = None,
        organization: str | None = None,
    ) -> None:
        """Register a plugin manifest.

        Args:
            manifest: The manifest to register.
            mcp_servers: Optional list of MCP server names declared by the plugin.
            organization: Optional organization context for org-scoped policy checks.

        Raises:
            MarketplaceError: If the exact name+version already exists or the
                plugin does not comply with the marketplace policy.
        """
        if self._marketplace_policy is not None:
            result = evaluate_plugin_compliance(
                manifest,
                self._marketplace_policy,
                mcp_servers,
                organization=organization,
            )
            if not result.compliant:
                raise MarketplaceError(
                    f"Plugin '{manifest.name}' violates marketplace policy: "
                    + "; ".join(result.violations)
                )

        # Check duplicate *before* mutating ``self._plugins``. Previously
        # ``setdefault`` ran first and would leave an empty inner dict in
        # place if any subsequent step on this code path raised; it also
        # served as a (Python-GIL-only) defence against concurrent
        # registrations of distinct versions of the same plugin. Both
        # concerns are addressed by locking + check-before-insert.
        with self._lock:
            versions = self._plugins.get(manifest.name)
            if versions is not None and manifest.version in versions:
                raise MarketplaceError(
                    f"Plugin {manifest.name}@{manifest.version} is already registered"
                )
            if versions is None:
                versions = {}
                self._plugins[manifest.name] = versions
            versions[manifest.version] = manifest
            logger.info("Registered plugin %s@%s", manifest.name, manifest.version)
            self._persist()

    def unregister(self, name: str, version: Optional[str] = None) -> None:
        """Remove a plugin from the registry.

        Args:
            name: Plugin name.
            version: Specific version to remove. If ``None``, removes all versions.

        Raises:
            MarketplaceError: If the plugin or version is not found.
        """
        with self._lock:
            if name not in self._plugins:
                raise MarketplaceError(f"Plugin not found: {name}")
            if version:
                if version not in self._plugins[name]:
                    raise MarketplaceError(f"Version not found: {name}@{version}")
                del self._plugins[name][version]
                if not self._plugins[name]:
                    del self._plugins[name]
            else:
                del self._plugins[name]
            logger.info("Unregistered plugin %s (version=%s)", name, version or "all")
            self._persist()

    def get_plugin(
        self,
        name: str,
        version: Optional[str] = None,
        *,
        version_specifier: SpecifierSet | None = None,
    ) -> PluginManifest:
        """Retrieve a specific plugin manifest.

        Return the highest version matching *version_specifier*, or the latest
        version when no constraints are given. An exact *version* must also
        satisfy any supplied constraints.

        Args:
            name: Plugin name.
            version: Exact version string, or ``None`` for latest.
            version_specifier: Optional constraints on the returned version.

        Returns:
            The matching PluginManifest.

        Raises:
            MarketplaceError: If the plugin or version is not found.
        """
        with self._lock:
            if name not in self._plugins:
                raise MarketplaceError(f"Plugin not found: {name}")
            versions = self._plugins[name]
            if version_specifier:
                matching = [
                    v for v in version_specifier.filter(versions)
                    if version is None or v == version
                ]
                if not matching:
                    raise MarketplaceError(
                        f"No version of {name} satisfies {version_specifier}"
                    )
                return versions[max(matching, key=_semver_tuple)]
            if version:
                if version not in versions:
                    raise MarketplaceError(f"Version not found: {name}@{version}")
                return versions[version]
            # Return latest by semver
            latest = max(versions.keys(), key=_semver_tuple)
            return versions[latest]

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    def search(self, query: str) -> list[PluginManifest]:
        """Search plugins by name or description substring.

        Args:
            query: Case-insensitive search string.

        Returns:
            List of matching manifests (latest version of each).
        """
        query_lower = query.lower()
        results: list[PluginManifest] = []
        with self._lock:
            for versions in self._plugins.values():
                latest = max(versions.values(), key=lambda m: _semver_tuple(m.version))
                if (
                    query_lower in latest.name.lower()
                    or query_lower in latest.description.lower()
                ):
                    results.append(latest)
        return results

    def list_plugins(
        self, type_filter: Optional[PluginType] = None
    ) -> list[PluginManifest]:
        """List all registered plugins (latest version of each).

        Args:
            type_filter: Optional filter by plugin type.

        Returns:
            List of manifests.
        """
        results: list[PluginManifest] = []
        with self._lock:
            for versions in self._plugins.values():
                latest = max(versions.values(), key=lambda m: _semver_tuple(m.version))
                if type_filter is None or latest.plugin_type == type_filter:
                    results.append(latest)
        return results

    def list_for_organization(self, organization: str) -> list[PluginManifest]:
        """List plugins visible to an organization (org-specific + global).

        A plugin is visible to an organization when its ``organization``
        field is ``None`` (global) or matches the given *organization*.

        Args:
            organization: Organization name to filter by.

        Returns:
            List of matching manifests (all versions).
        """
        results: list[PluginManifest] = []
        with self._lock:
            for versions in self._plugins.values():
                for manifest in versions.values():
                    if (
                        manifest.organization is None
                        or manifest.organization == organization
                    ):
                        results.append(manifest)
        return results

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    def _persist(self) -> None:
        """Write current state to the storage file (if configured)."""
        if not self._storage_path:
            return
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        data: list[dict] = []  # type: ignore[type-arg]
        for versions in self._plugins.values():
            for manifest in versions.values():
                data.append(manifest.model_dump())
        with open(self._storage_path, "w") as f:
            json.dump(data, f, indent=2)
        logger.debug("Persisted %d plugin entries to %s", len(data), self._storage_path)

    def _load_from_file(self) -> None:
        """Restore registry state from the storage file."""
        if not self._storage_path or not self._storage_path.exists():
            return
        with open(self._storage_path) as f:
            data = json.load(f)
        for entry in data:
            manifest = PluginManifest(**entry)
            self._plugins.setdefault(manifest.name, {})[manifest.version] = manifest
        logger.debug("Loaded %d plugin entries from %s", len(data), self._storage_path)


def _semver_tuple(version: str) -> tuple[int, ...]:
    """Convert a version string to a comparable tuple.

    Defensive against versions that slipped past
    :func:`PluginManifest.validate_version` — for example, manifests
    loaded from a tampered storage file or from a future schema
    migration that loosened the validator. An unparseable version sorts
    as ``(0,)`` (oldest possible) rather than crashing the registry's
    ``max(...)`` / ``sorted(...)`` calls and DoSing every consumer that
    asks for ``get_plugin``, ``search``, or ``list_plugins``.
    """
    try:
        return tuple(int(p) for p in version.split("."))
    except (ValueError, TypeError) as exc:
        logger.warning(
            "Cannot parse version %r as ASCII semver tuple (%s); sorting as (0,)",
            version,
            exc,
        )
        return (0,)
