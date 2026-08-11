# internal/fetch — repo download without git

This package changes a GitHub URL into a local directory. It downloads
the repo as a tarball from `codeload.github.com` and extracts it. It does
**not** use the git program. This is intentional: the user installs only
RunAnywhere, and a plain HTTPS download is easier to audit than a git
dependency.

## Surface

- `ParseSource(string) (Source, error)` — accepts the forms that users
  usually paste: `https://github.com/owner/repo`, `…/repo.git`,
  `…/repo/tree/branch`, `github.com/owner/repo`, and bare `owner/repo`.
  Only github.com is permitted. The owner and repo names must pass a
  strict character-set check.
- `Source` — `{Owner, Repo, Ref}`. An empty `Ref` means the default
  branch. The package gets the default branch with the tarball ref
  `HEAD`, which needs no API call and no credentials.
- `Download(ctx, src, destDir) error` — downloads the tarball and
  extracts it into `destDir`. If `destDir` exists, the function replaces
  it, so each run starts from a clean checkout. A 404 response gives a
  clear message: "not found (private repos aren't supported yet)".

## Safety properties (extract.go)

Extraction protects against hostile archives:

- The code rejects path-traversal entries ("zip-slip").
- The code rejects symlink entries that point out of the destination.
- The code sets a limit on the total decompressed size, to stop
  decompression bombs.

## Callers

`cmd/runanywhere` calls this package from `resolveTarget` when `sandbox
preflight` or `start` gets a github.com URL and not a local directory.
`internal/mcpserver` does the same for a `repo_dir` value that has a URL
shape. Both callers try URL parsing only when the argument contains
`github.com`. This stops a path with an error in it from becoming a
network fetch. A local directory target does not go through this package.
The session uses a local directory where it is.

Fetched repos go into the user cache directory
(`~/Library/Caches/runanywhere/src/<owner>-<repo>` on macOS).

**Note:** `Download` replaces the destination directory. Data that you
write into a fetched checkout is lost on the next fetch of the same repo.
