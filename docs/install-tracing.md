# Installation tracing foundation

Implemented:

- Read-only bounded file-tree snapshots with normalized relative paths, file/directory type, size, modification time, read-only state, traversal issues, and truncation reporting.
- Deterministic added/removed/modified file snapshot diffing.
- Read-only typed registry snapshot capture and recursive diffing across keys and string/expand-string/multi-string/DWORD/QWORD/binary/unknown typed values, with case-insensitive path normalization.
- CLI snapshot capture and diff commands for disposable fixture validation.

Verified locally with a synthetic temporary tree and a read-only `HKCU\Environment` registry capture: `one.txt` removal and `two.txt` addition were reported exactly, with no mutation outside the disposable directory.

Explicit gaps:

- Service/task/driver state, process attribution, installer child-process correlation, snapshot compression, trace import validation, trace export formats, and traced-program inventory are not yet implemented.
- Snapshots currently cover one caller-selected tree at a time and do not coordinate system-wide rollback or filter unrelated concurrent changes.
- No installer monitoring workflow or zgx tracing UI exists.
