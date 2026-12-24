# Windows synthetic performance snapshot

This diagnostic runs the **release** x64 binaries of a pull request and of
main at `6d7dfea9099ba9616f022d00d9c8acb7093f2bac` (the last commit before
the performance work of December 2026) on one Windows runner. It does not run
an installer, elevate, enumerate actual installed apps or registry entries, or
clean any real data. It exercises:

- `wcleaner-cli junk scan` on fresh 1,024- and 8,192-file synthetic trees.
  Exactly one fourth of each tree matches `*.tmp`. It checks the reported
  read-only scope, absence of truncation, and byte-for-byte survival of all
  generated files. No cleanup command runs.
- `wcleaner-catalog-benchmark evaluate-matches` on the checked-in signed CI
  fixture and 448 query cases (7 canonical cases repeated 64 times with distinct
  IDs). This is a repeatability workload, not a large-catalog simulation.
- The actual WCleaner desktop `--smoke-test --fixture-rows=N` at 1,000 and
  10,000 rows. A valid run must report frame ticks, memory, and the expected
  virtual accessibility set. If the host cannot open or pace the GPU window,
  the report marks that workload incomplete; it does not claim desktop results.

Record the first process and 20 fresh, warm process launches separately. No
cache flush or machine restart is attempted. Corpus generation may already
have warmed Windows' filesystem cache, so the first measurement is not a
guarantee of OS-cold I/O. Full wall time includes app startup, workload
execution, output and exit. Desktop wall time includes its built-in 2.5-second
scroll exercise; it is not time to first paint. CPU time is kernel plus user
time for the process. Peak working set is the largest Windows process counter
read while sampling (10 ms interval); missing counters are reported, not
treated as zero. Desktop additionally emits its internal pre/post scroll memory,
frame rate and maximum paced frame gap. This does not replace physical GPU
testing or a visible pixel capture.

Archive individual samples and nearest-rank warm p95, median, min and max.
Treat measurements as a hosted-run snapshot, not a universal speed or a
pass/fail performance gate. Use the same host, binaries and workload, alternating
baseline/candidate order, before claiming an improvement.
