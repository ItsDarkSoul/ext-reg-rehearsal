<!--
Thanks for submitting to the Crest Extensions Registry.
Community PRs must change only registry/<extension-id>.json (plus docs),
or CI will reject the PR. See CONTRIBUTING.md.
-->

## What does this PR do?

<!-- New extension / new version / yank / metadata correction -->

- Extension ID:
- New version (if any):
- Source repository:
- Release tag (`v<version>`):

## Submitter checklist

- [ ] The `.cpm` is published on a GitHub Release in the declared `repository`, tagged strictly `v<version>`.
- [ ] `extension.json` inside the `.cpm` matches this entry exactly (`id`, `name`, `version`, `schemaVersion`, `capabilities`).
- [ ] `sha256` and `sizeBytes` match the uploaded file, and the filename is `registry/<extension-id>.json`.
- [ ] `minCrestVersion` reflects a Crest version I actually tested on.
- [ ] The declared `license` is the extension's real SPDX license.
- [ ] This PR does not edit, remove, or re-pin any already-published version (yank instead).

## Capabilities justification

<!-- Required if requesting terminal:exec, network, or workspace:write.
     Explain why each powerful capability is necessary. -->

## Maintainer checklist (do not edit)

- [ ] CI (validate) is green, including package download/SHA-256/manifest checks.
- [ ] Source repository reviewed; capabilities are justified and minimal.
- [ ] ID/namespace and publisher identity look legitimate (no impersonation, incl. `crest.*`).
- [ ] No conflict with an existing listing.
