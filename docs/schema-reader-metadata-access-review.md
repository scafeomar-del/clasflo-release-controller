# Metadata-only access guard review

## Scope

This change adds a fail-closed policy validator, capture orchestrator, artifact manifest, and PostgreSQL guard for a future, narrowly scoped migration metadata capture. It does not connect to a database, retrieve a credential, approve a role, or authorize production access. The checked-in policy intentionally remains pending qualified review.

The guard permits only the ordered `version` and `name` columns and a count of `version` values from `supabase_migrations.schema_migrations`. It rejects elevated roles, inherited role memberships, table-level privileges, reads of other columns, writes, access to other application relations, schema creation, sequence access, large-object access, and executable application `SECURITY DEFINER` functions. It checks that the authenticated login and current role both equal the reviewed role.

The policy validator requires authenticated GitHub OIDC claims for the ClasFlo repository ID, owner ID, owner actor, `main`, one `workflow_dispatch` attempt, the exact capture workflow path, protected environment, and approved application commit SHA. It pins a separate controller commit SHA. It also requires the exact WIF provider, active Google service account, immutable Secret Manager version reference, database host, database name, PostgreSQL login, and hostname-verified TLS. The capture script requests an OIDC token, verifies the claims, checks the WIF external-account credential file and active GCP account, and only then asks `gcloud` for the pinned secret version. It keeps the token and database URL out of child-process environments and output artifacts. The GCP WIF exchange itself must validate the token signature and provider conditions. This code does not establish that an actual service account has those conditions or can read the secret, or that the referenced role exists in production.

## Offline evidence

- Eight access-policy unit tests pass.
- Five mocked capture tests pass, including proof that invalid workflow claims and reruns stop before secret access.
- Four artifact-evidence tests pass, including exact successful owner-run binding and digest tampering.
- Ten PostgreSQL 17.11 synthetic role and privilege regression cases pass against an ephemeral local Unix-socket-only cluster.
- The tests include one permitted metadata-only role and denial cases for a wrong login, an application relation, the `statements` column, a grant option, schema creation, sequence access, role membership, a superuser login, and a missing approved-role binding.
- The release-controller validation workflow passes `actionlint` 1.7.12 syntax and semantic checks locally.
- No production credentials, production database, Docker container, cloud resource, or migration was used.

## Review and stop criteria

Before any production metadata capture, an independent qualified reviewer must approve the exact database role, endpoint, credential path, effective-privilege policy, workflow commit, and protected execution environment. The project owner's existing one-capture authorization remains conditional on that review. Until both conditions are met, the pending policy must fail closed and no production access may occur.

Stop if the authenticated login differs from the reviewed login, if any effective privilege exceeds the listed metadata reads, if verified TLS cannot be established, if the credential source or exact workflow revision differs, if the role or endpoint cannot be independently verified, or if any requested output includes application or student data. Do not weaken a failed guard to make a capture proceed.

## Remaining implementation limits

This PR does not contain a production credential, approved role identity, production Secret Manager reference, qualified-review record, or an executed production capture workflow. The organization permissions needed for Workload Identity Federation and Secret Manager access remain unverified. The new artifact verifier can authenticate a future artifact through GitHub's API, but no application-repository workflow currently produces one. It is separate from the controller's PR #690 security-rehearsal artifact verifier. The manifest records the exact workflow and controller commits, run identity, migration metadata, raw psql output, and SHA-256 values. The verifier checks GitHub's successful workflow run and artifact API metadata, validates the one-attempt owner run and artifact digest, then checks the pinned controller source files against the manifest. No synthetic result satisfies either production evidence requirement.

The application release workflow already names the `clasflo-github-preflight` provider and `clasflo-github-preflight@clasflo-production-20261128.iam.gserviceaccount.com` account. Its YAML does not name a metadata credential or prove the provider’s actual IAM conditions or account permissions. The production release identity `clasflo-github-release` must not be reused for database access.

The minimum proposed Google Cloud access is a service account dedicated to this capture, granted `roles/secretmanager.secretAccessor` at the single versioned database-credential secret only. The WIF provider must be verified to enforce the exact numeric ClasFlo repository ID `1222379658`, owner ID `279347726`, `refs/heads/main`, `workflow_dispatch`, the exact workflow path, the `clasflo-production-metadata` environment, owner actor ID, and reviewed commit SHA. The service-account impersonation binding must be scoped to the same exact workload identity. Do not grant Secret Manager access at project level. The capture account must have no Cloud Run deploy, Artifact Registry write, database write, or other production privileges. No IAM policy was read or changed in this work. A qualified reviewer must confirm whether the existing preflight account satisfies these constraints or a separate account is needed.

The Google Cloud checks required before approval are read-only inspection of the WIF provider’s attribute mapping and condition, the service-account IAM policy, and the exact secret’s IAM policy and pinned version state. Approval fails if the binding grants the identity access through a project-wide Secret Manager role, accepts another workflow or environment, permits secret version mutation, or allows a release/deploy identity to impersonate the capture identity. Google documents Secret Accessor as `secretmanager.versions.access` and supports granting it at the secret resource. [Google Secret Manager access control](https://docs.cloud.google.com/secret-manager/docs/access-control) and [Google Workload Identity Federation deployment-pipeline guidance](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-deployment-pipelines) describe those controls. GitHub’s OIDC reference documents the issuer, audience, repository IDs, actor, environment, event, workflow reference, and job workflow SHA claims used by the guard. [GitHub Actions OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

The 168-entry fixture remains synthetic. The 169-entry baseline and migration `20261008154602` still require qualified provenance review and the separately authorized, metadata-only production capture. This guard does not alter migration history.
