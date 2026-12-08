# CI Workflow Hints for GitHub

If there are uncommitted changes in your working tree, use **`make commit MSG="..."`** (or **`make bump`** if you also want to increment the version in `lofr.go` at the same time).

* **`make commit MSG="your message"`** — commits/stages everything (`git add -A`) and commits with your `Signed-off-by:` trailer, without changing the version number.
* **`make bump`** — increments the version via `verinc -v lofr.go`, stages everything, and commits with `Signed-off-by:` (`Bump version to v...`).


Then follow up with:

* **`make push`** — to push the commit to your branch without creating a release tag.
* **`make release`** — if you also want to tag and push a new release (`v...`).


(Note: `make signoff` only amends an **already-committed** `HEAD` commit to add `Signed-off-by:`—it won't commit uncommitted working-tree changes.)

Example:

```
$ make bump
ℹ️ [!] Processing file: lofr.go
ℹ️ [!] verinc: lofr.go: 1.0.5 -> 1.0.6
ℹ️ [!] Updated file: lofr.go
[master 7c58a86] Bump version to v1.0.6
 1 file changed, 1 insertion(+), 1 deletion(-)
[Info] Bumped and committed v1.0.6 with Signed-off-by: roseswe <3810660+roseswe@users.noreply.github.com>

$ make release
make test
make[1]: Entering directory '/home/ralph/src/go/lofr'
go test ./...
ok      github.com/roseswe/lofr 0.014s
make[1]: Leaving directory '/home/ralph/src/go/lofr'
make settag
make[1]: Entering directory '/home/ralph/src/go/lofr'
[Info] Tagging v1.0.6 (source version 1.0.6)...
[Info] Created tag v1.0.6
make[1]: Leaving directory '/home/ralph/src/go/lofr'
make pushtag
make[1]: Entering directory '/home/ralph/src/go/lofr'
[Info] Remote origin uses HTTPS (https://github.com/roseswe/lofr.git).
       If push prompts for a password, configure a credential
       helper or switch to SSH:
       git remote set-url origin git@github.com:USER/REPO.git
[Info] Pushing branch HEAD to origin...
Enumerating objects: 24, done.
Counting objects: 100% (24/24), done.
Delta compression using up to 24 threads
Compressing objects: 100% (17/17), done.
Writing objects: 100% (17/17), 4.21 KiB | 717.00 KiB/s, done.
Total 17 (delta 11), reused 0 (delta 0), pack-reused 0
remote: Resolving deltas: 100% (11/11), completed with 6 local objects.
To https://github.com/roseswe/lofr.git
   ed46714..7c58a86  HEAD -> master
[Info] Pushing v1.0.6 to origin...
Enumerating objects: 1, done.
Counting objects: 100% (1/1), done.
Writing objects: 100% (1/1), 173 bytes | 173.00 KiB/s, done.
Total 1 (delta 0), reused 0 (delta 0), pack-reused 0
To https://github.com/roseswe/lofr.git
 * [new tag]         v1.0.6 -> v1.0.6
[Info] Pushed v1.0.6 -- tag-triggered CI build should start
make[1]: Leaving directory '/home/ralph/src/go/lofr'
[Info] Release v1.0.6 published.
```