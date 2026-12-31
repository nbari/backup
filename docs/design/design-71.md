# Browse an export with SQLite

Issue #71

Document and test read-only SQLite queries for listing versions, listing the
files of a version and following one path through history. The unsealed export
already has the data for all three. SQLite can match paths and names as bytes,
and the export provides escaped spellings for display.
A unit test runs the queries in [Exporting](../exporting.md) on the schema of the export format.

Leave a viewer or dashboard for later. The queries work locally with no service
to deploy or maintain. A viewer would need to handle byte names and export
formats correctly. A hosted dashboard would also need a plan for who can read
the export and where the plaintext and export phrase are handled. The export reveals
paths, link targets and file metadata to anyone who can open it.
