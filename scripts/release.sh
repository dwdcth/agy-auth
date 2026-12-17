#!/bin/bash

# Exit immediately if a command exits with a non-zero status
set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}=== Starting release process ===${NC}"

# 1. Check current branch
CURRENT_BRANCH=$(git branch --show-current)
if [ "$CURRENT_BRANCH" != "main" ]; then
    echo -e "${RED}Error: You are not on the 'main' branch (current: $CURRENT_BRANCH). Please switch to 'main' first.${NC}"
    exit 1
fi

# 2. Require a clean working tree: a release commit must contain exactly the
#    version bump, not unrelated local changes swept in by the commit below.
if [ -n "$(git status --porcelain)" ]; then
    echo -e "${RED}Error: Working tree is not clean. Commit or stash your changes before releasing:${NC}"
    git status --porcelain
    exit 1
fi

# 3. Formatting gate
echo -e "${BLUE}Running cargo fmt --check...${NC}"
if ! cargo fmt --check; then
    echo -e "${RED}Error: cargo fmt --check failed. Run 'cargo fmt' and commit the result.${NC}"
    exit 1
fi
echo -e "${GREEN}Formatting OK!${NC}"

# 4. Lint gate
echo -e "${BLUE}Running cargo clippy...${NC}"
if ! cargo clippy --locked --all-targets -- -D warnings; then
    echo -e "${RED}Error: cargo clippy failed. Aborting release.${NC}"
    exit 1
fi
echo -e "${GREEN}Clippy passed!${NC}"

# 5. Run cargo test
echo -e "${BLUE}Running cargo test...${NC}"
if ! cargo test --locked; then
    echo -e "${RED}Error: cargo test failed. Aborting release.${NC}"
    exit 1
fi
echo -e "${GREEN}Cargo tests passed!${NC}"

# 6. Run cargo build
echo -e "${BLUE}Running cargo build...${NC}"
if ! cargo build --locked; then
    echo -e "${RED}Error: cargo build failed. Aborting release.${NC}"
    exit 1
fi
echo -e "${GREEN}Cargo build succeeded!${NC}"

# 7. Bump the patch version. Cargo.toml is the single source of truth: the
#    legacy package.json is frozen at 1.0.7 and must never drive (or roll
#    back) the released version number.
echo -e "${BLUE}Bumping patch version in Cargo.toml...${NC}"
NEW_VERSION=$(awk -F '"' '/^version *=/ {print $2; exit}' Cargo.toml)
if [ -z "$NEW_VERSION" ]; then
    echo -e "${RED}Error: Could not read version from Cargo.toml.${NC}"
    exit 1
fi
MAJOR=$(echo "$NEW_VERSION" | cut -d. -f1)
MINOR=$(echo "$NEW_VERSION" | cut -d. -f2)
PATCH=$(echo "$NEW_VERSION" | cut -d. -f3)
NEW_VERSION="$MAJOR.$MINOR.$((PATCH + 1))"
sed -i.bak "s/^version *= *\"[^\"]*\"/version = \"$NEW_VERSION\"/" Cargo.toml && rm -f Cargo.toml.bak

echo -e "${GREEN}Version bumped to v${NEW_VERSION}${NC}"

# 8. Update Cargo.lock to sync with new Cargo.toml version
echo -e "${BLUE}Updating Cargo.lock...${NC}"
cargo check --quiet

# 9. Commit changes (only the two files this script owns)
echo -e "${BLUE}Committing changes...${NC}"
git add Cargo.toml Cargo.lock
git commit -m "chore: release v${NEW_VERSION}"
echo -e "${GREEN}Committed successfully.${NC}"

# 10. Create Tag
echo -e "${BLUE}Creating git tag v${NEW_VERSION}...${NC}"
git tag "v${NEW_VERSION}"
echo -e "${GREEN}Tag v${NEW_VERSION} created.${NC}"

# 11. Push to remote
echo -e "${BLUE}Pushing code and tag to remote repository...${NC}"
git push origin main
git push origin "v${NEW_VERSION}"

echo -e "${GREEN}=== Release v${NEW_VERSION} published successfully! ===${NC}"
