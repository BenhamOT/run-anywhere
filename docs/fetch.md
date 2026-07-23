# internal/fetch — repo download without git

Resolves a GitHub URL to a local directory by downloading the repo as a
tarball from `codeload.github.com` and extracting it. It deliberately does
**not** shell out to git: the end user installs nothing but RunAnywhere,
and a plain HTTPS download is easier to audit than a git dependency.

## Surface

- `ParseSource(string) (Source, error)` — accepts the forms users actually
  paste: `https://github.com/owner/repo`, `…/repo.git`,
  `…/repo/tree/branch`, `github.com/owner/repo`, and bare `owner/repo`.
  Only github.com is supported; owner/repo names are validated against a
  strict character set.
- `Source` — `{Owner, Repo, Ref}`; an empty `Ref` means the default
  branch (fetched via the tarball ref `HEAD`, which needs no API call or
  credentials).
- `Download(ctx, src, destDir) error` — fetches and extracts into
  `destDir`, replacing it if it exists so every run starts from a clean
  checkout. 404s produce a friendly "not found (private repos aren't
  supported yet)" message.

## Safety properties (extract.go)

Extraction defends against hostile archives: path traversal ("zip-slip")
and symlink-escape entries are rejected, and total decompressed size is
capped to bound decompression bombs.

## Where it's used

`cmd/runanywhere` calls it from `resolveTarget` when `sandbox
preflight`/`start` is given a github.com URL instead of a local dir, and
`internal/mcpserver` does the same for a URL-shaped `repo_dir`. To keep
a mistyped path from turning into a network fetch, both only attempt URL
parsing when the argument explicitly mentions `github.com`. Local
directory targets bypass this package entirely and are used in place.
Fetched repos land in the user cache dir
(`~/Library/Caches/runanywhere/src/<owner>-<repo>` on macOS). Note that
`Download` replaces the destination dir, so anything written into a
fetched checkout is lost on the next fetch of the same repo.
