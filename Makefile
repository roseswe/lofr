# Generic Linux Makefile for building GO programs for multiple platforms
# @(#) $Id: Makefile,v 1.4 2026/12/03 16:27:10 ralph Exp $
# Loc: $Header: /home/cvs/src/go/lofr/Makefile,v 1.4 2026/12/03 16:27:10 ralph Exp $
#
# Parallelism: every platform target is independent -- each writes its own
# file under $(OUTPUT_DIR), and $(OUTPUT_DIR) is an order-only prerequisite
# created once before any build starts. So `make -j` is safe and scales
# near-linearly: `make -j$(nproc)` builds all 8 platforms in roughly the
# time of the slowest single one. `release` invokes check, settag, and pushtag
# sequentially via sub-makes so `-j` cannot race them.
#
# DCO / Signed-off-by: `make commit`, `make bump`, and `make signoff` add the
# Signed-off-by trailer required by the Developer Certificate of Origin.
# `settag` refuses to tag a HEAD commit that has no Signed-off-by line.

# Program name defaults to the directory name (tree.go in dir tree/ -> tree).
PROGRAM ?= $(shell basename $(CURDIR))

COMMIT_ID = $(shell git rev-parse --short HEAD 2> /dev/null)
VERSION   = $(shell git describe --tags --abbrev=0 2> /dev/null | sed 's/^v//')

# Release helpers. `verinc -get <prog>.go` prints the version embedded in the
# program source (e.g. "1.0.3"), falling back to awk on _VERSIONSNUMBER_ if
# verinc is not installed. settag tags HEAD with `v<version>`; pushtag pushes
# HEAD and that tag so a tag-triggered CI build can start.
VERINC      ?= verinc
SRC_VERSION  = $(shell $(VERINC) -get $(PROGRAM).go 2> /dev/null || awk -F'"' '/_VERSIONSNUMBER_/ {print $$2; exit}' $(PROGRAM).go)
TAG          = v$(SRC_VERSION)
GIT_REMOTE  ?= origin

# DCO / Signed-off-by. Used by `make commit`, `make bump`, and `make signoff`
# and checked by `settag`. Both must be set, otherwise the release targets abort early.
GIT_NAME     = $(shell git config user.name)
GIT_EMAIL    = $(shell git config user.email)

# Host OS & Arch, used to decide whether external strip is safe and for `install`.
# GNU strip can only safely strip binaries matching host OS + Arch; cross-compiled
# binaries must be left alone (Go's -s -w already strips the symbol table).
GO        ?= go
HOST_OS    = $(shell $(GO) env GOOS)
HOST_ARCH  = $(shell $(GO) env GOARCH)

# Tip: Each command is run on its own line so you can't CD unless you
# connect commands together using operators. See examples:
# A; B    # Run A and then B, regardless of success of A
# A && B  # Run B if and only if A succeeded
# A || B  # Run B if and only if A failed
# A &     # Run A in background.
# Source: https://askubuntu.com/a/539293
#
# Tip: Use $(shell app param) syntax when expanding a shell return value.
#
# Tip: Add `set -e` at the start of a compound recipe to abort on the first
# failing command. Without it, only the exit status of the last command in
# the recipe is checked by make. `cmd || echo fallback` still works because
# the `||` chain returns 0.
#
# Tip: `## <text>` at the end of a target line feeds the help screen below.
#      `##@ <group>` starts a new section. This is the standard
#      "self-documenting Makefile" convention (works with awk on every OS).

# Compiler settings
# Note: USE_UPX defaults to 0 for GitHub releases because UPX invalidates macOS
# Apple Silicon signatures and triggers Windows Defender false positives.
# Enable on Linux builds via `make USE_UPX=1 all`.
UPX      = upx --best --force --overlay=strip
USE_UPX ?= 0
STRIP    = strip --strip-all
LDFLAGS  = -s -w -buildid=

# Cross-compilation environment, exported to every recipe line.
export CGO_ENABLED = 0
GOARM ?= 6
export GOARM

# Optional ldflags stamping -- uncomment if the program exposes these vars.
# LDFLAGS += -X main.version=$(VERSION) -X main.commit=$(COMMIT_ID)

# Platforms. GOARM=6 covers Raspberry Pi 1, A/B, A+, Zero (32-bit ARM).
PLATFORMS  = linux/amd64 linux/386 darwin/amd64 darwin/arm64 windows/amd64 windows/386 linux/arm64 linux/arm
OUTPUT_DIR = build

.PHONY: help all clean tidy distclean install sha256sum checksums fmt vet test check pdf \
        bump settag pushtag push release commit signoff $(PLATFORMS)

# Default target: show help. Use `make all` for a full cross-build.
help: ## Show this help screen
	@echo '$(PROGRAM) - build helpers @(#) $$Id: Makefile,v 1.4 2026/12/03 16:27:10 ralph Exp $$'
	@echo "Commit:         $(COMMIT_ID)"
	@echo "Latest Git tag: $(VERSION)"
	@echo "Source version: $(SRC_VERSION) ($(PROGRAM).go -> $(TAG))"
	@echo ""
	@awk 'BEGIN {FS = ":.*##"} \
		/^##@/ {printf "\n\033[1m%s\033[0m\n", substr($$0, 5); next} \
		/^[a-zA-Z0-9_\/-]+:.*##/ {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@echo ""
	@echo "Platforms: $(PLATFORMS)"

##@ Build

all: $(PLATFORMS) ## Build all platforms into $(OUTPUT_DIR)/ (parallel-safe, use -j)
	@echo "Commit:  $(COMMIT_ID)"
	@echo "Version: $(SRC_VERSION)"
	@echo "[Info] Build completed."

# Build one platform. `|`-prerequisite makes OUTPUT_DIR order-only: it is
# created first, but its timestamp is ignored, so parallel runs cannot race.
# Fix for symlink routines: build package `.` instead of single `$(PROGRAM).go` (no trailing backslash on comments!)
$(PLATFORMS): | $(OUTPUT_DIR)
	@set -e; \
	os=$(word 1, $(subst /, ,$@)); arch=$(word 2, $(subst /, ,$@)); \
	output_name=$(OUTPUT_DIR)/$(PROGRAM)-$$os-$$arch; \
	if [ "$$os" = "windows" ]; then output_name=$$output_name.exe; fi; \
	echo "Building for $$os/$$arch..."; \
	GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $$output_name .; \
	if [ "$$os" = "$(HOST_OS)" ] && [ "$$arch" = "$(HOST_ARCH)" ]; then \
	  echo "Stripping native binary..."; \
	  $(STRIP) $$output_name || echo "[!!] Skipping strip (failed)"; \
	else \
	  echo "[Info] Skipping strip (cross-compiled; -ldflags already strips)"; \
	fi; \
	if [ "$(USE_UPX)" = "1" ] && [ "$$os" = "linux" ]; then \
	  echo "Compressing Linux binary with UPX..."; \
	  $(UPX) $$output_name || echo "[!!] Skipping UPX compression (not available/failed)"; \
	fi; \
	echo "Built: $$output_name"

$(OUTPUT_DIR):
	@mkdir -p $(OUTPUT_DIR)

sha256sum: all ## Build all binaries and generate $(OUTPUT_DIR)/SHA256SUMS
	@set -e; \
	cd $(OUTPUT_DIR); \
	sha256sum $(PROGRAM)-* > SHA256SUMS; \
	echo "[Info] Generated $(OUTPUT_DIR)/SHA256SUMS:"; \
	cat SHA256SUMS

checksums: sha256sum ## Alias for sha256sum

install: $(HOST_OS)/$(HOST_ARCH) ## Install the native host build to $(HOME)/bin
	@mkdir -p $(HOME)/bin
	cp $(OUTPUT_DIR)/$(PROGRAM)-$(HOST_OS)-$(HOST_ARCH) $(HOME)/bin/$(PROGRAM)
	@echo "[Info] Installed $(HOME)/bin/$(PROGRAM)"

##@ Release

# ENH: Increment version in $(PROGRAM).go via verinc (e.g. 1.0.5 -> 1.0.6)
# and commit all staged/modified changes with DCO Signed-off-by trailer so
# `make settag` or `make release` can tag the bumped commit immediately.
# Unified flag `-get` with SRC_VERSION above so verinc invocations match.
bump: ## Increment version in $(PROGRAM).go via verinc and commit with DCO
	@set -e; \
	if ! command -v $(VERINC) >/dev/null 2>&1; then \
	  echo "[!!] $(VERINC) not found in PATH (install via: go install github.com/roseswe/verinc@latest)"; \
	  exit 1; \
	fi; \
	if [ -z "$(GIT_NAME)" ] || [ -z "$(GIT_EMAIL)" ]; then \
	  echo "[!!] git config user.name or user.email is missing"; exit 1; \
	fi; \
	$(VERINC) -v $(PROGRAM).go; \
	new_ver=$$($(VERINC) -get $(PROGRAM).go); \
	git add -A; \
	git commit -s -m "Bump version to v$$new_ver"; \
	echo "[Info] Bumped and committed v$$new_ver with Signed-off-by: $(GIT_NAME) <$(GIT_EMAIL)>"

# ENH: Commit with DCO sign-off. This is the recommended way to commit
# before a release, because 'settag' will verify the trailer is present.
commit: ## Commit all changes with Signed-off-by (MSG="..." required)
	@set -e; \
	if [ -z "$(MSG)" ]; then \
	  echo "[!!] MSG is required: make commit MSG=\"bump version to $(SRC_VERSION)\""; \
	  exit 1; \
	fi; \
	if [ -z "$(GIT_NAME)" ] || [ -z "$(GIT_EMAIL)" ]; then \
	  echo "[!!] git config user.name or user.email is missing"; \
	  echo "     git config --global user.name  \"Your Name\""; \
	  echo "     git config --global user.email \"you@example.com\""; \
	  exit 1; \
	fi; \
	git add -A; \
	git commit -s -m "$(MSG)"; \
	echo "[Info] Committed with Signed-off-by: $(GIT_NAME) <$(GIT_EMAIL)>"

###################  NOTE  ###############################
## gh release delete-asset v1.0.4 lofr.ini -y

# ENH: Retroactively sign off HEAD. Refuses to run if HEAD is already tagged
# (amending would orphan the tag) and skips silently if already signed off.
signoff: ## Add Signed-off-by to the last commit (HEAD only)
	@set -e; \
	if git log -1 --format=%B | grep -q '^Signed-off-by:'; then \
	  echo "[Info] HEAD already has Signed-off-by -- nothing to do"; \
	  exit 0; \
	fi; \
	if tag=$$(git describe --exact-match --tags HEAD 2>/dev/null); then \
	  echo "[!!] HEAD is already tagged as $$tag."; \
	  echo "     'git commit --amend' would leave the tag pointing at the"; \
	  echo "     old commit. Delete the tag first, then re-sign and re-tag:"; \
	  echo "       git tag -d $$tag && make signoff && make settag"; \
	  exit 1; \
	fi; \
	git commit --amend -s --no-edit; \
	echo "[Info] Signed-off-by added to HEAD"

# ENH: settag is idempotent: if v<version> already exists at HEAD it skips;
# if it exists at a different commit it aborts so you bump the version first.
# Also aborts if the working tree is dirty so uncommitted changes cannot be
# left out of the release tag, and enforces the DCO trailer.
settag: ## Create annotated tag v<src version> (skips if already at HEAD)
	@set -e; \
	if [ -z "$(SRC_VERSION)" ]; then \
	  echo "[!!] Could not read version from $(PROGRAM).go"; \
	  exit 1; \
	fi; \
	if ! git diff --quiet || ! git diff --cached --quiet; then \
	  echo "[!!] Error: working tree is dirty -- commit changes first:"; \
	  echo "     make commit MSG=\"Release v$(SRC_VERSION)\"  (or 'make bump')"; \
	  exit 1; \
	fi; \
	if ! git log -1 --format=%B | grep -q '^Signed-off-by:'; then \
	  echo "[!!] HEAD commit has no Signed-off-by -- DCO not satisfied"; \
	  echo "     Run 'make signoff' or use 'make commit MSG=\"...\"' first."; \
	  exit 1; \
	fi; \
	tag="$(TAG)"; \
	if git rev-parse -q --verify "refs/tags/$$tag" >/dev/null; then \
	  existing=$$(git rev-list -n1 "$$tag"); \
	  head=$$(git rev-parse HEAD); \
	  if [ "$$existing" = "$$head" ]; then \
	    echo "[Info] Tag $$tag already exists at HEAD -- skipping"; \
	  else \
	    echo "[!!] Tag $$tag exists at $$existing, but HEAD is $$head"; \
	    echo "     Run 'make bump' (or bump $(PROGRAM).go & commit) before releasing."; \
	    exit 1; \
	  fi; \
	else \
	  echo "[Info] Tagging $$tag (source version $(SRC_VERSION))..."; \
	  git tag -a "$$tag" -m "Release $$tag"; \
	  echo "[Info] Created tag $$tag"; \
	fi

# pushtag is idempotent: pushes HEAD to the remote branch first so branch and
# tag stay in sync, then pushes the tag (skipping if already on the remote).
# Warns if the remote is HTTPS (the usual cause of an interactive password prompt).
pushtag: ## Push branch HEAD and $(TAG) to $(GIT_REMOTE) (skips if already there)
	@set -e; \
	if [ -z "$(SRC_VERSION)" ]; then \
	  echo "[!!] Could not read version from $(PROGRAM).go"; \
	  exit 1; \
	fi; \
	tag="$(TAG)"; \
	if ! git rev-parse -q --verify "refs/tags/$$tag" >/dev/null; then \
	  echo "[!!] Tag $$tag does not exist -- run 'make settag' first"; \
	  exit 1; \
	fi; \
	remote_url=$$(git remote get-url $(GIT_REMOTE) 2>/dev/null || true); \
	case "$$remote_url" in \
	  https://*) \
	    echo "[Info] Remote $(GIT_REMOTE) uses HTTPS ($$remote_url)."; \
	    echo "       If push prompts for a password, configure a credential"; \
	    echo "       helper or switch to SSH:"; \
	    echo "       git remote set-url $(GIT_REMOTE) git@github.com:USER/REPO.git" ;; \
	esac; \
	echo "[Info] Pushing branch HEAD to $(GIT_REMOTE)..."; \
	git push $(GIT_REMOTE) HEAD; \
	if git ls-remote --exit-code --tags $(GIT_REMOTE) "refs/tags/$$tag" >/dev/null 2>&1; then \
	  echo "[Info] Tag $$tag already on $(GIT_REMOTE) -- nothing to push"; \
	  exit 0; \
	fi; \
	echo "[Info] Pushing $$tag to $(GIT_REMOTE)..."; \
	git push $(GIT_REMOTE) "$$tag"; \
	echo "[Info] Pushed $$tag -- tag-triggered CI build should start"

push: ## Push current branch HEAD to $(GIT_REMOTE)
	@set -e; \
	echo "[Info] Pushing branch HEAD to $(GIT_REMOTE)..."; \
	git push $(GIT_REMOTE) HEAD

release: ## Run check (vet + tests), tag HEAD, and push sequentially (safe even with -j)
	$(MAKE) check
	$(MAKE) settag
	$(MAKE) pushtag
	@echo "[Info] Release $(TAG) published."

##@ Housekeeping

clean: ## Remove build artifacts (keeps sources untouched)
	@echo "[!!] Cleaning build artifacts..."
	rm -rf $(OUTPUT_DIR)
	rm -f $(PROGRAM).pdf

tidy: ## Run go mod tidy, go fmt and go vet
	@echo "[Info] Tidying module and formatting sources..."
	$(GO) mod tidy
	$(GO) fmt ./...
	$(GO) vet ./...

distclean: clean ## clean + remove untracked backup/coverage artifacts
	@echo "[!!] Removing temporary artifacts..."
	rm -f *.bak coverage.out

##@ Quality

fmt: ## Format all Go sources
	$(GO) fmt ./...

vet: ## Run go vet across host and cross-platform targets (32-bit & Windows)
	$(GO) vet ./...
	GOOS=linux GOARCH=386 $(GO) vet .
	GOOS=windows GOARCH=amd64 $(GO) vet .
	GOOS=windows GOARCH=386 $(GO) vet .
	GOOS=darwin GOARCH=arm64 $(GO) vet .

test: ## Run unit and regression test suite
	$(GO) test ./...

check: vet test ## Run multi-arch go vet + full regression test suite

pdf: $(PROGRAM).md ## Generate PDF from $(PROGRAM).md
	@echo "[Info] Generating PDF documentation..."
	markdown2pdf -r $(PROGRAM).md || echo "[!!] markdown2pdf not available"
	