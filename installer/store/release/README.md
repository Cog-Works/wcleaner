# Store draft package

The **WCleaner Store package (protected main)** workflow builds the real
desktop, CLI, and elevated worker in Store mode. It produces an unsigned x64
MSIX for a Partner Center draft and a BUILD.json receipt. The separate
**WCleaner Store-identity MSIX candidate (lab only)** workflow and its
1.2.1.0 payload remain lab-only.

- Application version: 1.2.3. Store package version: 1.2.3.0.
- The three base-scale PNGs in Assets were resized from the 256px frame of
  the committed Windows executable icon (installer/WCleaner.ico). The
  Partner Center listing/box art is separate.
- The source SHA is a required manual input. Use the full reviewed SHA of
  protected main after the package changes merge. A stale requested SHA,
  a non-main dispatch, an unprotected main, or a dirty checkout stops the
  production path.
- Use the artifact from the specific successful run on that SHA. Check
  BUILD.json for the source SHA/tree, protected-main lane, identity, version
  and MSIX digest. The job does not authenticate to Microsoft, sign,
  upload to Partner Center, or submit.
- Do not use this unsigned MSIX as a sideload installer. The Store signs
  distributed packages. Complete runtime, UAC, backup and rollback tests
  on disposable Windows systems before submission, and ensure Microsoft
  has accepted the requested restricted capabilities.
