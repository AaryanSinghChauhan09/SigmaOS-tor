# Changelog

## Unreleased

### Changed

- build-deb.sh: SIGMAOS_DEB_ARCH cross-arch support (arm64/armhf/riscv64) (2027-01-01, `60e63e7`)
- sync skills/ mirror with .agents canonical (2027-01-01, `9051bbc`)
- depend on tor daemon package; bump 0.1.0-2 (2026-12-30, `d27d7ca`)
- normalize payload permissions for lintian (dirs 755, files 644, bin dirs 755) (2026-12-30, `7f0ff09`)
- DEP-5 copyright via License-Reference (lintian copyright-not-using-common-license-for-gpl) (2026-12-30, `d20dd22`)
- regen supplementary skills — overlay .deb packaging contract (2026-12-30, `8cf8d35`)
- add overlay .deb packaging (scripts/build-deb.sh) (2026-12-30, `93a9b9e`)
