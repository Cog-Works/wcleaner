# WCleaner

An offline-first Windows uninstaller and cleanup suite planned in Rust with zgx. This repository contains the implementation plan, not a working cleaner. The target is workflow parity with Revo Uninstaller Pro 5.5.6, measured against reproducible Windows fixtures.

- [Roadmap and release criteria](PLAN.md)
- [Milestones](https://github.com/suryavamsi6/wcleaner/milestones) · [Implementation issues](https://github.com/suryavamsi6/wcleaner/issues)
- [Planning snapshot](backlog.tsv) — stable WC identifiers, prerequisites, scope and acceptance tests. GitHub issues track live progress.

Start with M0 (feasibility and test fixtures). M1 delivers inventory and recovery before M2 enables standard uninstall. Later milestones cover advanced removal, Windows apps and extensions, installation tracing, cleanup tools and release qualification. Laravel is optional for services that cannot be handled by signed static catalogs.

Run destructive tests only on disposable fixtures. Do not commit machine inventories, private traces, signing keys or backups.
