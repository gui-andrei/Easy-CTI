"""Camada de armazenamento do CTI.

v2.3.0: interface (``StorageBackend``/``KnowledgeRepository``) e backend SQLite.
v2.4.0: backends ``elasticsearch`` (Elasticsearch 8.x, armazenamento principal recomendado dos dados de inteligência) e
``opensearch`` (OpenSearch 2.x, alternativa opcional), selecionados por ``CTI_STORAGE_BACKEND`` (padrão ``sqlite``).
Os chamadores continuam usando ``backend().knowledge()`` e ``backend().session(...)`` — ver docs/ELASTICSEARCH.md.
"""
from .base import LABELS, PLANNED_BACKENDS, KnowledgeRepository, StorageBackend, backend, backend_name, is_cluster  # noqa: F401
