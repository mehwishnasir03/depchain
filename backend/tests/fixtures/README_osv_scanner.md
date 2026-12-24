`osv_scanner_output.json` is a JSON output of OSV-Scanner taken from its own test
snapshots (google/osv-scanner, `internal/output/__snapshots__/machinejson_test.snap`,
test "multiple sources with a mixed count of packages across ecosystems, and
multiple vulnerabilities, but some uncalled", commit 39c075af, Apache-2.0). The
advisory ids in it (OSV-1 ...) are the upstream test's own; the structure is
what `osv-scanner --format json` prints.
