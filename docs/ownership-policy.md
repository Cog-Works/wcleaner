# Ownership and exclusion policy

Implementation anchor: `wcleaner_core::assess_candidate`

Leftover scanning must produce a deterministic reason list for every candidate. A candidate is never deletion-approved by this policy alone; it only becomes selectable for review in a typed operation plan.

## Evidence ranking

Evidence confidence is ordered `High > Medium > Low`.

- Product identity and exact install-registry ownership are high-confidence evidence.
- Exact install location and traced change ownership are medium-to-high evidence depending on corroboration.
- Publisher/display-name/path-only matches are lower confidence unless corroborated.
- Similar names are never automatic candidates, even when a display-name match looks strong.

Scan intensity sets the lowest evidence confidence that can become a candidate:

| Intensity | Candidate threshold |
| --- | --- |
| Safe | High |
| Moderate | Medium |
| Advanced | Low |

## Hard exclusions and review-only outcomes

These rules run before evidence ranking:

- Custom exclusion roots are `Excluded`, including their children, case-insensitively.
- Windows system roots, user document/data locations, and redirected or ambiguous paths are `ManualReview`.
- Shared dependencies and shared ownership are always `ManualReview`.
- Similar-name-only matches are always `ManualReview`.
- Missing ownership evidence is `ManualReview`.
- Evidence below the selected scan threshold is `ManualReview` with a `BelowThreshold` reason.

The reason list is sorted deterministically for identical inputs. Protected, excluded, ambiguous, shared, redirected, unreadable, or changed items must be skipped from automatic selection rather than guessed.
