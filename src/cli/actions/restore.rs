use crate::{
    cli::{
        actions::{Action, view::seal_lines},
        globals::GlobalArgs,
    },
    engine::view::version_seals,
};
use anyhow::Result;

/// Handle the restore action.
///
/// Restore is not implemented yet. It says what it would restore, and which
/// destinations hold that version in full.
///
/// # Errors
/// Returns an error if the backup is missing or its catalog cannot be read.
pub fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::Restore {
        name,
        target,
        version,
        into,
    } = action
    {
        let seals = version_seals(&globals.home, &name, version)?;

        // TODO: implement restore. Once content storage exists, this should:
        //   1. resolve the target (file id / path / whole snapshot) at `version`,
        //   2. unwrap each file key with the recovery mnemonic,
        //   3. fetch the blob, decrypt (ChaCha20-Poly1305) and decompress it,
        //   4. write it to `into` (or its original path), verifying the hash.
        // Blocked on the data plane (compression/encryption/upload) which is
        // not built yet.
        let scope = target.unwrap_or_else(|| "everything".to_string());
        let version = version.map_or_else(|| "latest".to_string(), |v| v.to_string());
        let destination =
            into.map_or_else(|| "original paths".to_string(), |p| p.display().to_string());

        println!("`restore` is not implemented yet.");
        println!(
            "Planned: restore {scope} from backup \"{name}\" (version {version}) into {destination}."
        );
        match seals {
            Some((resolved, seals)) => {
                println!("Version {resolved}:");
                for line in seal_lines(&seals) {
                    println!("{line}");
                }
            }
            None => {
                println!("No completed version for \"{name}\" yet. Run `backup run {name}` first.");
            }
        }
    }

    Ok(())
}
