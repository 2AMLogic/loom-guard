# Changelog

All notable changes to loom-guard are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). The section for a version becomes
its GitHub Release notes, so a tag cannot be released without one.

## [Unreleased]

### Added

- Release workflow: a `v*` tag builds static musl binaries for x86_64 and
  arm64 Linux and a binary for Apple-silicon macOS, and publishes them as
  `loom-guard-<target>.tar.gz` with a `SHA256SUMS` file
  ([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).
- README "Install": the download and verify steps an installer implements.
