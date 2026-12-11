# Safe source migration checklist

Status: preparation only; the complete source has not been imported.

- [ ] Confirm this repository is private before uploading internal application code.
- [ ] Obtain a complete, authorized source export from the original development workspace, including frontend, backend handlers, build scripts, assets, dependency manifests, and database migration definitions.
- [ ] Verify the export is complete; do not reconstruct from truncated deployment file responses or use an unrelated application version.
- [ ] Scan the source and history for secrets and private records. Keep actual environment variables, credentials, member information, and database backups out of Git. The .gitignore file is not a substitute for scanning.
- [ ] Commit the verified source on a dedicated import branch; review the diff and document the baseline version.
- [ ] Reproduce the build and run automated tests without modifying production.
- [ ] Configure a preview with appropriate test credentials and non-production data or read-only checks.
- [ ] Validate authentication, role enforcement, membership workflows, responsive layouts, and application compatibility.
- [ ] Review deployment settings and preserve the existing production domain and rollback target before connecting a repository to hosting.
- [ ] Release only after the preview passes acceptance checks and the production change is approved.

Do not delete the original repository or deployment during migration. A repository import is not a database migration.
