<!-- provenance: repo=https://github.com/mao2009/OpenDumper path=CHANGELOG.md sha=0fa16cb (PR #44 fix) -->

# OpenDumper CHANGELOG.md (excerpt)

- Basic real-media acceptance (not full F4 completion): PC Engine CD-ROM²
  (Mixed Mode, 5 tracks) and PlayStation (SLPS-01294, single MODE2 data track)
  were dumped to CUE/BIN and identified by OpenDumper; the Owner confirmed
  basic emulator boot/control and playback in Geargrafx / DuckStation.
  Confirmed by OpenDumper checks: DATA tracks compared byte for byte, the PCE
  CD-DA conversion was reversible, and an external libcdio read matched
  36,642,984 audio samples with 0 differences. Not verified: whether the PCE
  BGM source is CD-DA, quantitative playback comparison, PS1 CD-DA mixed media
  and write compatibility.
