# CI Workflow Hints for GitHub

If there are uncommitted changes in your working tree, use **`make commit MSG="..."`** (or **`make bump`** if you also want to increment the version in `lofr.go` at the same time).

* **`make commit MSG="your message"`** — stages everything (`git add -A`) and commits with your `Signed-off-by:` trailer, without changing the version number.
* **`make bump`** — increments the version via `verinc -v lofr.go`, stages everything, and commits with `Signed-off-by:` (`Bump version to v...`).



Then follow up with:

* **`make push`** — to push the commit to your branch without creating a release tag.
* **`make release`** — if you also want to tag and push a new release (`v...`).


(Note: `make signoff` only amends an **already-committed** `HEAD` commit to add `Signed-off-by:`—it won't commit uncommitted working-tree changes.)

