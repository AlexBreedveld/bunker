CARGO_TOML := Cargo.toml
VERSION	:= $(shell grep -m1 '^version' $(CARGO_TOML) | sed 's/.*"\(.*\)".*/\1/')
TAG		:= v$(VERSION)
COMMIT	 := $(shell git rev-parse HEAD)
NAME	   := $(notdir $(CURDIR))

.PHONY: tag tag-dry-run push-tag clean-tag info

# Show current version and commit info
info:
	@echo "Submodule: $(NAME)"
	@echo "Version:   $(VERSION)"
	@echo "Tag:	   $(TAG)"
	@echo "Commit:	$(COMMIT)"

# Preview without making changes
tag-dry-run: info
	@if git rev-parse "$(TAG)" >/dev/null 2>&1; then \
		echo "Status:	Tag $(TAG) already exists"; \
	else \
		echo "Status:	Would tag $(COMMIT) as $(TAG)"; \
	fi

# Create an annotated tag on the latest commit
tag: info
	@if git rev-parse "$(TAG)" >/dev/null 2>&1; then \
		echo "WARNING: Tag $(TAG) already exists. Skipping."; \
	else \
		git tag -a "$(TAG)" "$(COMMIT)" -m "Release $(TAG) for $(NAME)" && \
		echo "SUCCESS: Tagged $(COMMIT) as $(TAG)"; \
	fi

# Push the tag to remote
push-tag: info
	@if git rev-parse "$(TAG)" >/dev/null 2>&1; then \
		git push origin "$(TAG)" && \
		echo "SUCCESS: Pushed $(TAG) to origin"; \
	else \
		echo "ERROR: Tag $(TAG) does not exist. Run 'make tag' first."; \
	fi

# Delete the tag locally and remotely
clean-tag: info
	@if git rev-parse "$(TAG)" >/dev/null 2>&1; then \
		git tag -d "$(TAG)" && \
		echo "Deleted local tag $(TAG)"; \
	else \
		echo "Local tag $(TAG) not found"; \
	fi

# Delete the tag from remote as well
clean-tag-remote: info
	@if git ls-remote --tags origin "$(TAG)" | grep -q "$(TAG)"; then \
		git push origin --delete "$(TAG)" && \
		echo "Deleted remote tag $(TAG)"; \
	else \
		echo "Remote tag $(TAG) not found"; \
	fi

# Full release: tag + push
release: tag push-tag