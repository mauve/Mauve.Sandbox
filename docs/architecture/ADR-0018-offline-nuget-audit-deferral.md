# ADR-0018: Temporary NuGet advisory audit deferral

## Status

Accepted as a temporary exception to ADR-0009 and FEAT-11-015.

## Context

BAM blocks network access inside build sandboxes. Its NuGet support prefetches
locked packages but does not provide the vulnerability metadata required by
NuGet Audit. An audit-enabled locked restore with a prefetched package fails
with `NU1900`, which correctly remains an error under warnings-as-errors.

The migration decision is to defer advisory auditing rather than extend BAM
with offline audit support now. This is a missing security check, not evidence
that dependencies have no known vulnerabilities.

## Decision

Set the shared `NuGetAudit` property to `false` until
[TODO 37](../../TODO.md#37-restore-nuget-vulnerability-auditing-for-bam)
is complete. Preserve the configured `all` audit mode and `moderate` minimum
severity for restoration.

This exception applies only to NuGet advisory auditing. Locked restore,
package integrity verification, compiler and analyzer enforcement, and
warnings-as-errors remain required. Do not suppress `NU1900`, ignore failed
sources, or describe builds performed during this deferral as audited.

## Consequences

Local and CI restores no longer check dependency versions against advisory
data. Known moderate, high, or critical dependency vulnerabilities can therefore
go undetected by this check.

Re-enable auditing only after BAM supplies fresh offline advisory data and
verification covers successful restore, known-vulnerable dependencies, missing
or stale data, and cache invalidation when advisories change. Record the gap
under [G13](../VALIDATION_GAPS.md#g13--ci-runner-and-tooling-coverage).

## Rejected alternatives

Disabling warnings-as-errors or suppressing audit failures would hide a missing
check. Allowing sandbox network access would weaken BAM's build boundary.
Implementing offline audit support immediately was deferred by the migration
decision, not rejected as unnecessary.
