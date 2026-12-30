use backup::utils::format::escaped_text;
use std::path::PathBuf;

pub fn without_disk_space_warning(stderr: &[u8], disks: &[PathBuf]) -> anyhow::Result<String> {
    let prefixes: Vec<_> = disks
        .iter()
        .map(|disk| {
            let label = disk
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("test disk path"))?;
            Ok(format!(
                "Warning: {} is running low on space (filesystem: ",
                escaped_text(label)
            ))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(std::str::from_utf8(stderr)?
        .split_inclusive('\n')
        .filter(|line| {
            !(prefixes.iter().any(|prefix| line.starts_with(prefix))
                && line.contains("Quota availability is unknown.")
                && line.trim_end().ends_with("--dry-run` and a keep rule."))
        })
        .collect())
}
