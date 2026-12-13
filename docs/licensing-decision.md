# Licensing and distribution decision

## Decision

WCleaner is distributed as free software under the repository's MIT license. The current product does not implement paid licensing, trials, activation, deactivation, device transfer, renewal, or version entitlement gates.

This is a deliberate product decision, not a missing implementation detail. The repository is already MIT-licensed and offline-first, and WC-57 chose signed static publishing instead of a Laravel/PostgreSQL service. Adding commercial entitlement infrastructure would create a service dependency and product restriction that the current distribution model does not need.

## Required behavior

`wcleaner-licensing` encodes the distribution invariant in executable policy:

- activation is not required;
- core offline workflows are never license-gated;
- backup and recovery are never license-gated;
- catalog and application update access is never license-gated;
- support diagnostics are never license-gated;
- missing licenses, expired licenses, and license-service outages cannot lock those features.

The license-service states exist only as negative test inputs. There is no license service in the product and no network dependency for entitlement.

## Commercial differences from Revo Uninstaller Pro

Unlike Revo Uninstaller Pro, WCleaner does not provide trial conversion, activation, offline license activation, deactivation, device transfer, renewal, or version entitlement enforcement. Users are not placed into paid tiers. This is an intentional commercial/distribution difference; it is not a claim of feature parity.

If maintainers later choose a commercial distribution model, that must be a new explicit product decision with updated licensing terms, threat model, privacy analysis, entitlement design, outage behavior, and user documentation. It must not be introduced implicitly by wiring a license check into recovery, offline workflows, diagnostics, or updates.

## Verification and limits

Unit tests verify that expired or missing licenses cannot lock updates, catalog downloads, offline workflows, or recovery, and that a license-service outage cannot lock any current feature area. They also reject a free-distribution policy if someone attempts to mark those areas as gated.

There is no runtime license service to integration-test because none exists. Application update delivery itself is still future WC-74 work; this decision constrains that design but does not implement it.
