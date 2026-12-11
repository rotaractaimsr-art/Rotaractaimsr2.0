# Rotaract source migration and release checklist

## Status: legacy snapshot imported; live release blocked pending source recovery

The original GitHub repository snapshot (133 tracked files) was imported and verified byte-for-byte in commit `8f35c0e622dc59699be4eea3120b7a7e82321b9c`. The original repository is unchanged. This repository remains public by owner choice.

A subsequent deployment inventory check found that the current 2.0 production and latest preview use a different source layout from the imported snapshot. The imported code must not be assumed to represent the current live application. Do not connect it to the existing production project, promote it, or apply its SQL migration scripts to the current database until compatibility has been verified.

## Release gates

- [x] Copy and verify the original GitHub snapshot.
- [x] Inspect current deployment source inventory.
- [x] Check current database migration inventory.
- [ ] Recover the complete current 2.0/Pilot source, including assets, build configuration and generated/packed source inputs.
- [ ] Review unpacked source for embedded credentials and member records; replace sensitive values with environment configuration before any public Git commit.
- [ ] Reconcile source and database migration histories without applying changes to the live database.
- [ ] Reproduce the current build and run automated tests in isolation.
- [ ] Validate authentication, membership, administrator permissions and shared data behavior in a preview.
- [ ] Verify rollback target and production environment configuration.
- [ ] Connect the verified repository and release only after acceptance checks.

Keep actual environment values, credentials, member records and database backups out of public Git. Preserve existing deployments until a replacement is verified. A source import is not a database migration.
