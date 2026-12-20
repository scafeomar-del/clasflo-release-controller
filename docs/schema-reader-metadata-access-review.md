# Metadata-only access guard review

## Scope

This change adds a fail-closed policy validator and PostgreSQL guard for a future, narrowly scoped migration metadata capture. It does not connect to a database, retrieve a credential, approve a role, or authorize production access. The checked-in policy intentionally remains pending qualified review.

The guard permits only the ordered `version` and `name` columns and a count of `version` values from `supabase_migrations.schema_migrations`. It rejects elevated roles, inherited role memberships, table-level privileges, reads of other columns, writes, access to other application relations, schema creation, sequence access, large-object access, and executable application `SECURITY DEFINER` functions. It checks that the authenticated login and current role both equal the reviewed role.

The policy validator requires an exact repository, main ref, owner actor ID, protected environment, workflow SHA, Google Cloud project and service account, immutable Secret Manager version reference, database host, database name, PostgreSQL login, and verified TLS mode. It never emits the database URL or password. This binding code does not itself establish that the service account can read the secret or that the referenced role exists in a production database.

## Offline evidence

- Seven policy-validator unit tests pass.
- Ten PostgreSQL 17.11 synthetic role and privilege regression cases pass against an ephemeral local Unix-socket-only cluster.
- The tests include one permitted metadata-only role and denial cases for a wrong login, an application relation, the `statements` column, a grant option, schema creation, sequence access, role membership, a superuser login, and a missing approved-role binding.
- The release-controller validation workflow passes `actionlint` 1.7.12 syntax and semantic checks locally.
- No production credentials, production database, Docker container, cloud resource, or migration was used.

## Review and stop criteria

Before any production metadata capture, an independent qualified reviewer must approve the exact database role, endpoint, credential path, effective-privilege policy, workflow commit, and protected execution environment. The project owner must separately authorize the single read-only capture under the previously specified scope. Until both conditions are met, the pending policy must fail closed and no production access may occur.

Stop if the authenticated login differs from the reviewed login, if any effective privilege exceeds the listed metadata reads, if verified TLS cannot be established, if the credential source or exact workflow revision differs, if the role or endpoint cannot be independently verified, or if any requested output includes application or student data. Do not weaken a failed guard to make a capture proceed.

## Remaining implementation limits

This PR does not contain a production credential, approved role identity, production Secret Manager reference, qualified-review record, or an executed production capture. The organization permissions needed for Workload Identity Federation and Secret Manager access remain unverified. The controller's existing artifact verifier still needs an authenticated PR #690 run and exact artifact before it can validate capture evidence. No synthetic result satisfies either production evidence requirement.

The 168-entry fixture remains synthetic. The 169-entry baseline and migration `20261008154602` still require qualified provenance review and the separately authorized, metadata-only production capture. This guard does not alter migration history.
