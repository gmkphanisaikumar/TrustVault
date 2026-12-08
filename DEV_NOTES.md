# DEV_NOTES

## Stage 1

### Mistakes Made or Fixed
- Added `pg_advisory_lock` around `runMigrations` in `src/migrate.js` so concurrent app startups cannot race on `schema_migrations` or DDL execution.
- Added explicit guards in `tests/stage1.test.js` to refuse running if `TEST_DATABASE_URL` equals `DATABASE_URL` or if the target database name does not contain `"test"`.
- Added indexes on `documents(owner_id)` and `permissions(user_id)` in `migrations/001_initial_schema.sql` (edited `001` directly since it had not been applied to any database yet).

### Risky Ideas Rejected
- **Using `ON DELETE CASCADE` on foreign keys**: Rejected so that user/document records cannot be silently wiped out by cascading deletes; documents use soft delete (`deleted_at`) to preserve auditability.
- **Sharing `DATABASE_URL` for tests**: Rejected; tests require a separate `TEST_DATABASE_URL` with `"test"` in the database name and fail loudly if unavailable.

### Assumptions
- `001_initial_schema.sql` has not been applied to any live database prior to the index additions.
- `pg_advisory_lock(742819)` is dedicated to schema migrations.
