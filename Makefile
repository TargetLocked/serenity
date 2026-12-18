NAME = serenity
COMMIT = $(shell git rev-parse --short HEAD)
TAG = $(shell git describe --tags --always)
VERSION = $(shell cat ./docs/changelog.md | grep '### ' | head -1 | awk '{print $$2}')-$(COMMIT)+dance-crate

PARAMS = -v -trimpath -ldflags "-X 'github.com/sagernet/serenity/constant.Version=$(VERSION)' -s -w -buildid="
MAIN_PARAMS = $(PARAMS)
MAIN = ./cmd/serenity
PREFIX ?= $(shell go env GOPATH)

.PHONY: build release docs upstream push upgrade-mod server

build:
	export GOTOOLCHAIN=local && \
	go build $(MAIN_PARAMS) $(MAIN)

install:
	go build -o $(PREFIX)/bin/$(NAME) $(MAIN_PARAMS) $(MAIN)

fmt:
	@gofumpt -l -w .
	@gofmt -s -w .
	@gci write --custom-order -s standard -s "prefix(github.com/sagernet/)" -s "default" .

fmt_install:
	go install -v mvdan.cc/gofumpt@latest
	go install -v github.com/daixiang0/gci@latest

lint:
	GOOS=linux golangci-lint run ./...
	GOOS=android golangci-lint run ./...
	GOOS=windows golangci-lint run ./...
	GOOS=darwin golangci-lint run ./...
	GOOS=freebsd golangci-lint run ./...

lint_install:
	go install -v github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest

test:
	go test ./...

release:
	goreleaser release --clean --skip publish
	mkdir dist/release
	mv dist/*.tar.gz dist/*.deb dist/*.rpm dist/*.pkg.tar.zst dist/release
	ghr --replace --draft --prerelease -p 3 "v${VERSION}" dist/release
	rm -r dist/release

release_repo:
	goreleaser release -f .goreleaser.fury.yaml --clean

release_install:
	go install -v github.com/goreleaser/goreleaser@latest
	go install -v github.com/tcnksm/ghr@latest

docs:
	mkdocs serve

publish_docs:
	mkdocs gh-deploy -m "Update" --force --ignore-version --no-history

docs_install:
	pip install --force-reinstall mkdocs-material=="9.*" mkdocs-static-i18n=="1.2.*"

clean:
	rm -rf bin dist serenity
	rm -f $(shell go env GOPATH)/serenity

update:
	git fetch
	git reset FETCH_HEAD --hard
	git clean -fdx

upstream:
	git fetch upstream
	git log --oneline --no-merges --cherry-pick --right-only dance-crate...upstream/dev

upgrade-mod:
	sed -Ei 's=(targetlocked/sing-box).*$$=\1 $(shell make -sC ../sing-box modver)=i' ./go.mod
	go mod tidy

# sign the unpushed commits, which may have been made unsigned, then push them
push:
	git rebase --force-rebase --gpg-sign origin/dance-crate
	git push origin dance-crate

SERVER_PARAMS = $(PARAMS) -o "./build/serenity-$$GOOS-$$GOARCH$$BUILDSUFFIX" -tags "$(TAGS),with_v2ray_api"

server:
	mkdir -p build/
	export GOTOOLCHAIN=local GOOS=linux GOARCH=arm64 && \
	go build $(SERVER_PARAMS) $(MAIN)
