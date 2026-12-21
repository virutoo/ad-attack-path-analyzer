"""Dataset ingestion: typed models, validation, and format adapters.

Currently supported input formats:

- ``synthetic-json`` — the project's own documented format (see
  ``docs/ingest-format.md`` and ``data/examples/*.synthetic.json``).
- ``bloodhound-legacy`` — a narrowly specified subset of the original
  BloodHound 3.x JSON export (``data/*.json`` structure with top-level
  ``users``/``groups``/``computers``/``domains`` arrays). See
  ``docs/ingest-format.md`` for exact field support and limitations.

Graph analysis is out of scope for this package.
"""
