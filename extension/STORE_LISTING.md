# Store listing drafts

Copy for the four extension stores. Build the uploads with
`npm run zip:extension`: it writes `extension/release/sealed-pdf-verify-chrome-<version>.zip`
(Chrome Web Store, Edge Add-ons, Opera Add-ons) and
`extension/release/sealed-pdf-verify-firefox-<version>.zip` (Firefox Add-ons). Both
archives hold the same files; the manifest works in every browser.

## Name

Sealed PDF Verify

## Short description

The manifest `description`, 119 characters (the Chrome Web Store limit is 132):

> Check a sealed PDF against its proof file, fully offline: SHA-256 hash, ECDSA signature,
> RFC 3161 timestamp and ledger.

## Long description

> Sealed PDF Verify checks a sealed PDF against the proof file that came with it, entirely
> inside your browser. Click the toolbar button, drop the PDF and its proof (or an evidence
> archive) on the page that opens, and read the verdict: genuine, altered or incomplete.
>
> Five checks run on your device:
>
> - Document hash: the PDF's SHA-256 digest must equal the digest recorded in the proof, so
>   a single changed byte shows.
> - Signature: the detached ECDSA P-256 signature over that digest must verify with the
>   proof's public key.
> - Signing key: optionally pin the key fingerprints you trust; a signature from any other
>   key is then reported as rejected.
> - Timestamp: the RFC 3161 token must cover the digest and chain to a bundled
>   timestamp-authority root.
> - Ledger entry: the proof's entry in the issuer's append-only hash chain must recompute
>   and match.
>
> Private by design:
>
> - Your files are read with the browser's File API and never leave your device.
> - No network requests, no analytics, no account, no remote code.
> - No permissions: the extension cannot see your tabs, your history or any website.
>
> Open source under the MIT licence. The extension is the project's browser verifier
> packaged for the toolbar; the same checks are available as a command-line tool and a
> JavaScript library. To pin the issuer's key, use the fingerprint in `trust/issuers.json`
> in the source repository and confirm it through a channel you trust, as the README
> explains. The README's threat model says what a genuine verdict proves and what it does
> not.

Suggested category: Productivity / Tools (Chrome, Edge), Privacy & Security (Firefox),
Productivity (Opera).

## Single-purpose statement

> Verify a sealed PDF against its proof file on the user's device. The toolbar button opens
> one extension page that recomputes the document's SHA-256 hash and checks the proof's
> signature, signing key, RFC 3161 timestamp and ledger entry. The extension does nothing
> else.

## Privacy statement

> Sealed PDF Verify collects no data. The files you choose are read in memory by the
> extension page, are never uploaded, stored or sent anywhere, and are gone when you close
> the tab. The extension makes no network requests, contains no analytics and runs no
> remote code; all of its code ships inside the package under the browser's default
> extension content security policy.

Form answers that follow from it:

- Data usage: no data type is collected. Certify that no user data is sold, transferred,
  used for unrelated purposes or used for creditworthiness.
- Remote code: no.
- Privacy policy URL: no user data is handled off the device, so none is required. If a
  store asks anyway, link the README section "Browser extension", which carries the same
  privacy paragraph.
- Firefox: the manifest declares `data_collection_permissions.required: ["none"]`.

## Permission justification

None requested. The manifest has no `permissions`, no `host_permissions`, no
`optional_permissions` and no `content_scripts`. The toolbar button opens the packaged page
through `tabs.create` with the extension's own URL, which needs no permission. The page
uses the browser's default extension content security policy.

## Store notes

### Chrome Web Store

- The publisher account needs the one-time US$5 developer registration fee, paid by the
  owner from the publishing Google account, and 2-step verification on that account.
- Upload the chrome zip. The store icon is `extension/public/icons/icon-128.png` (96 px
  artwork with a 16 px transparent margin). Add at least one screenshot of the verifier
  page with a verdict, at a size the dashboard accepts.
- Privacy practices tab: paste the single-purpose statement, answer "no" to remote code,
  tick no data types, and leave permission justifications empty (none are requested).

### Firefox Add-ons

- Free. Sign in with a Mozilla account and upload the firefox zip. The add-on id is fixed by
  `browser_specific_settings.gecko.id` (`sealed-pdf-verify@extension`) and cannot change
  after the first upload. Minimum version is Firefox 140, the first release that reads
  `data_collection_permissions`.
- Source code: the extension's script is bundled and minified by Vite, so AMO asks for the
  source. Upload an archive of the repository at the release commit (for example
  `git archive --format=zip -o source.zip HEAD`) with these build steps for the reviewer:
  Node 22 (`.nvmrc`), `npm ci`, `npm run build:extension`; the output in `extension/dist`
  matches the uploaded files.
- Reviewer notes: `web-ext lint` reports no errors and two warnings. `background.service_worker`
  is unsupported in Firefox, which uses `background.scripts` from the same manifest
  instead (the cross-browser form MDN documents). `DANGEROUS_EVAL` points at the bundled
  zod library's feature probe, `Function("")` inside a try/catch; under the extension's
  content security policy the probe throws and zod uses its code path without eval. No
  string is ever evaluated.

### Opera Add-ons

- Free. Sign in to the Opera add-ons developer site and upload the chrome zip; Opera reads
  the same Chromium manifest. Reviewers may ask for the unminified source: offer the same
  source archive and build steps as for Firefox.

### Microsoft Edge Add-ons

- Free. Register in Microsoft Partner Center (no fee) and upload the chrome zip. Reuse the
  descriptions, privacy answers and screenshots above; Partner Center lists the logo and
  screenshot sizes it accepts.
