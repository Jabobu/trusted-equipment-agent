# Generate a one-shot TA installer

`install-ta.sh` here is a template and refuses to run unrendered. Before each installation, independently prepare and review a JSON parameter file with exactly these string fields:

- `boot_id`: current device boot UUID, in lowercase.
- `hostname`: expected device hostname (`hostname` output; letters, digits, dots, hyphens, up to 64 characters).
- `stage_dir`: absolute path to the root-only (`root:root`, mode `0700`) authority staging directory on the device (for example `/var/lib/lease-device-authority`), with no trailing slash or `..` segments.
- `transaction_id`: unique lowercase letters, digits and hyphens, starting with a letter or digit; 8 to 64 characters (matching `install_signed_ta_transaction.py`). This names the preserved transaction directory under `stage_dir` and the installer's transaction.
- `old_ta_sha256`, `new_ta_sha256`: current and replacement signed TA file SHA-256 hashes.
- `archive_sha256`: SHA-256 of the exact uncompressed tar supplied on stdin, containing `production.ta` then `tee_helper`.
- `key_identity_sha256`, `state_result_sha256`: SHA-256 of the retained `state/identity.xy` and `state/create.out` files.
- `installer_sha256`, `helper_sha256`: SHA-256 of the retained `installer.py` and archived helper.

Hashes are 64 lowercase hexadecimal characters. The installer, state result and identity files are retained in the original root-only authority stage. Generate an output in a new location with `python3 generate-install-ta.py reviewed-parameters.json /path/to/install-ta.sh`; the generator refuses to replace an existing output. Review the generated script and its parameters before the separately authorized device installation. It preserves the transaction on failure and must not be retried automatically. The script makes no TA call; the planned reboot and existing noncreating probe and enrollment capture follow installation.
