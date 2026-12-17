"""Encrypted blob storage foundation."""

from .vault_repository import VaultStorageRepository, get_vault_storage_repository

__all__ = ["VaultStorageRepository", "get_vault_storage_repository"]
