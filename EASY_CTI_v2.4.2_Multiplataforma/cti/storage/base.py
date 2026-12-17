"""Interface de armazenamento (v2.3.0) e backends SQLite / Elasticsearch / OpenSearch (v2.4.0).

* ``StorageBackend``: fábrica de sessões por domínio de dados (``knowledge``, ``active``…).
* ``KnowledgeRepository``: operações que o grafo/autopopulação/ransomware.live usam na base STIX.
  ``cti.knowledge.store.Store`` é a implementação SQLite.
* Seleção por ``CTI_STORAGE_BACKEND=sqlite|elasticsearch|opensearch`` (padrão ``sqlite`` para o CTI funcionar sem
  infraestrutura extra). ``elasticsearch`` (Elasticsearch 8.x) é o armazenamento principal recomendado dos dados de
  inteligência; ``opensearch`` (OpenSearch 2.x) é a alternativa opcional pelo mesmo contrato.
* Nos backends de cluster, o SQLite local continua com usuários, sessões, cofre, configurações e auditoria e funciona
  como diário transacional (outbox) das escritas de inteligência — ver ``cti/storage/elasticsearch.py`` e
  docs/ELASTICSEARCH.md.
"""
from __future__ import annotations

import abc
import os
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator


class KnowledgeRepository(abc.ABC):
    """Contrato da base de conhecimento STIX 2.1 usado pelos chamadores (graph, populate, attack, ransomware_live, active_findings)."""

    @abc.abstractmethod
    def upsert_object(self, obj: dict[str, Any], origin: str, confidence: int | None = None, tlp: str | None = None,
                      aliases: bool = True, extra_aliases=()) -> str: ...

    @abc.abstractmethod
    def get_raw(self, oid: str) -> dict[str, Any] | None: ...

    @abc.abstractmethod
    def find_alias(self, alias: str) -> str | None: ...

    @abc.abstractmethod
    def relate(self, source_ref: str, rel_type: str, target_ref: str, report_id: str, confidence: int, evidence: str,
               origin: str, **kw) -> str: ...

    @abc.abstractmethod
    def sighting(self, observable_id: str, where_identity: str, report_id: str, count: int, first_seen: str,
                 last_seen: str, evidence: str, confidence: int = 80, origin: str = "correlacao",
                 extra: dict[str, Any] | None = None) -> str: ...

    @abc.abstractmethod
    def report(self, key: tuple, name: str, source: str, published: str | None = None, confidence: int = 50, **kw) -> str: ...

    @abc.abstractmethod
    def link(self, report_id: str, ref_id: str, confidence: int | None = None, evidence: str = "") -> None: ...

    @abc.abstractmethod
    def sources_of(self, ref_id: str) -> list[dict[str, Any]]: ...

    @abc.abstractmethod
    def meta(self, key: str, default: Any = None) -> Any: ...

    @abc.abstractmethod
    def set_meta(self, key: str, value: Any) -> None: ...


class StorageBackend(abc.ABC):
    name = "base"

    @abc.abstractmethod
    def session(self, schema: str = "") -> Any:
        """Contexto transacional para um domínio de dados (aplica o esquema/mapeamento se preciso)."""

    @abc.abstractmethod
    def knowledge(self) -> Any:
        """Contexto que entrega um ``KnowledgeRepository``."""


class SQLiteBackend(StorageBackend):
    name = "sqlite"

    @contextmanager
    def session(self, schema: str = "", path=None) -> Iterator[sqlite3.Connection]:
        from ..db import connection
        with connection(path) as conn:
            if schema:
                conn.executescript(schema)
            yield conn

    @contextmanager
    def knowledge(self, path=None):
        from ..knowledge.store import SCHEMA, Store
        with self.session(SCHEMA, path) as conn:
            yield Store(conn)


class ElasticsearchBackend(SQLiteBackend):
    """Elasticsearch 8.x: mesmas sessões/repositório (cópia operacional local) + sincronização pelo outbox,
    busca global, KPIs e busca do grafo no cluster."""
    name = "elasticsearch"

    def hook(self):
        from .elasticsearch import SyncHook
        return SyncHook(self.name)

    def search(self, q: str, types=None, size: int = 20, after=None):
        from .elasticsearch import global_search
        return global_search(q, types, size, after)


class OpenSearchBackend(ElasticsearchBackend):
    """OpenSearch 2.x (alternativa opcional): mesmo contrato; ISM no lugar do ILM."""
    name = "opensearch"


_BACKENDS = {"sqlite": SQLiteBackend, "elasticsearch": ElasticsearchBackend, "opensearch": OpenSearchBackend}
LABELS = {"sqlite": "SQLite (local)", "elasticsearch": "Elasticsearch 8.x", "opensearch": "OpenSearch 2.x"}
# Mantido por compatibilidade com a v2.3.0 (nomes que eram reservados); na v2.4.0 ambos estão implementados.
PLANNED_BACKENDS: dict[str, str] = {}


def backend_name() -> str:
    return os.getenv("CTI_STORAGE_BACKEND", "sqlite").strip().lower() or "sqlite"


def backend() -> StorageBackend:
    name = backend_name()
    if name not in _BACKENDS:
        raise RuntimeError(f"CTI_STORAGE_BACKEND={name} desconhecido: use sqlite, elasticsearch ou opensearch.")
    return _BACKENDS[name]()


def is_cluster() -> bool:
    return backend_name() in ("elasticsearch", "opensearch")
