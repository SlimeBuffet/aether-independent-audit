# Issue

Toolkit: OpenAPI contract guard (anonymous ID in inventory; original name only in mapping_private.json).
Independent sample re-grade score: **68/100, gate FAIL**.

Recorded findings:
- Response schemas of the form `array of $ref` (the most common list shape) were not inspected at all: a money field typed as float inside the array item was not flagged, and a diff removing a property plus changing an `id` type integer->string inside the array produced **0 findings, exit 0**.
- Even for direct objects, `response-property-removed` was only a warning, so a breaking change passed CI with exit 0 by default.
- Bundled tests (3/3 passing) did not cover this case.
