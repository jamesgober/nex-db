# Re-key fixtures from 0.9.56 and 0.9.55

The directories `rekey-0.9.5x-switched`, `rekey-0.9.5x-pass` (each with a
`-finished` copy), `backup-0.9.5x-rekey-*`, `restored-0.9.5x-rekey-*` and
`restored-0.9.57-then-0.9.5x-rekey-*` were written by the 0.9.56 and 0.9.55
releases themselves, built from their tags, for the tests in
`tests/upgrade.rs`, `tests/split.rs` and `src/tamper_tests.rs`. Every one
holds Ann and Bob (password "the account's own password") and pages
`/{i / 500}/{i % 500}` with the body "ok words", under the secret
`[1; 32]`, then a re-key to `[2; 32]` that had not finished. A `-finished`
directory is the one beside it after that same version finished the
re-key. LOCK files are removed.

## Why `restored-0.9.5x-rekey-pass` holds 2,100 pages

Those versions, and this one, seal again at most 4,096 content store keys
(16 batches of 256) per checkpoint, and a page takes about two. A store with
fewer keys is sealed whole by the first checkpoint of this version, before
the previous key could be dropped, so a fault that drops it too early would
not show. With 2,100 pages (more than 4,096 keys) values are still under the
previous key after that checkpoint. Do not make these two directories
smaller. The other directories hold two pages: they test the refusal at open
and the way out, which do not depend on the size.

## How they were made

1. Check out the tag, `v0.9.56` (d611ef5) or `v0.9.55` (27546f7), into a
   clean directory, and apply `rekey-fixtures.patch` from this directory
   (`git apply`). It adds a test module to `src/db.rs` that runs one step
   per process, and five lines to `src/content/mod.rs` that end the process
   right after the content pass has written its first batch when
   `NEX_FIXTURE_EXIT_AFTER_RESEAL` is set: what a kill in the middle of a
   checkpoint leaves (no clean close, no last checkpoint).
2. Run each step with
   `NEX_STEP=<step> NEX_DIR=<dir> NEX_TO=<to> NEX_PAGES=<pages> cargo test --features totp --lib -- --nocapture zz_fixture_step`
   (Rust 1.101.0 was used), in this order, for `<pages>` 2,100 and 2:
   - `switched`, `NEX_DIR=run`: the accounts and pages, a checkpoint, then the
     re-key's switch, and the process ends.
   - copy `run` to `pass`; `checkpoint` with `NEX_DIR=pass` and
     `NEX_FIXTURE_EXIT_AFTER_RESEAL=1`: the process ends in the middle of
     the checkpoint.
   - copy `pass` to `pass-finished`; `finish` with `NEX_DIR=pass-finished`.
   - copy `pass` to `bk-live`; `backup` with `NEX_DIR=bk-live` and
     `NEX_TO=backup-pass`: a backup, then the process ends.
   - `restore` with `NEX_DIR=backup-pass` and `NEX_TO=restored-pass`.
   - copy `restored-pass` to `restored-pass-finished`; `finish` on it.
3. Remove the LOCK files and copy the results in under the names above
   (`pass` is `rekey-0.9.5x-pass`, `backup-pass` is
   `backup-0.9.5x-rekey-pass`, and so on). From the 2,100-page run only
   `restored-pass` is kept.

The `switched` directories (two pages; the re-key stopped right after its
switch) and their backups were made the same way before the pass steps
existed: a copy of the directory taken right after the switch, and a backup
taken right after it.

## Made by 0.9.57 first

- `backup-0.9.57-rekey-switched`: a backup this version took while its own
  re-key was finishing (Ann, Bob and two pages under `[1; 32]`, a
  checkpoint, the re-key's switch to `[2; 32]` alone, through the test-only
  `Database::rekey_switch_only`, then `backup`).
- `restored-0.9.57-then-0.9.5x-rekey-*`: a backup this version took (Ann,
  Bob and two pages under `[1; 32]`), restored by this version with
  `restore` and not opened, then, with the tag build above: the `rekey`
  step with `NEX_DIR` that directory (opened under `[1; 32]`, re-keyed to
  `[2; 32]`, the process ends right after the switch) for `-switched`, the
  `checkpoint` step on a copy for `-pass`, and the `finish` step on a copy of
  that for `-pass-finished`.

## Gone back in the middle of a 0.9.57 re-key

`rekey-0.9.57-switched-then-0.9.56` and `-0.9.55`, for `tests/rollback.rs`:

1. Check out `v0.9.57` into a clean directory and apply
   `rekey-back-0.9.57.patch`. Run
   `NEX_STEP=switched NEX_DIR=run cargo test --features totp --lib -- --nocapture zz_fixture_step`
   (Rust 1.101.0): Ann, Bob and two pages under `[1; 32]`, a checkpoint,
   then the re-key's switch to `[2; 32]` alone, and the process ends.
2. Copy `run` once for each earlier version. Check out `v0.9.56` or
   `v0.9.55`, apply `rekey-back-earlier.patch`, and run the `back` step
   with `NEX_DIR` that copy: opened under `[2; 32]`, Cy and a third page,
   checkpoints until the re-key has finished (one was enough), and
   `compact`.
3. Remove the LOCK files.
