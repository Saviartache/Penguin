//! Проверка отдельного workspace, который собирает образ сервера.

use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use toml::{Table, Value};

fn read(path: &Path) -> Result<Table> {
    let raw = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    raw.parse().with_context(|| path.display().to_string())
}

fn inherited(manifest: &Table) -> impl Iterator<Item = String> + '_ {
    ["dependencies", "dev-dependencies", "build-dependencies"]
        .into_iter()
        .filter_map(|section| manifest.get(section).and_then(Value::as_table))
        .flatten()
        .filter(|(_, spec)| spec.get("workspace").and_then(Value::as_bool) == Some(true))
        .map(|(name, _)| name.clone())
}

#[test]
fn docker_uses_exactly_the_workspace_dependencies_of_its_members() -> Result<()> {
    let server = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = server.join("../..");
    let source = read(&root.join("Cargo.toml"))?;
    let docker = read(&server.join("docker/workspace.toml"))?;
    let workspace = &docker["workspace"];
    assert_eq!(workspace["package"], source["workspace"]["package"]);

    let mut required = BTreeSet::new();
    for member in workspace["members"].as_array().context("members")? {
        let path = root.join(member.as_str().context("member path")?);
        required.extend(inherited(&read(&path.join("Cargo.toml"))?));
    }

    let deps = workspace["dependencies"]
        .as_table()
        .context("dependencies")?;
    assert_eq!(required, deps.keys().cloned().collect());
    for (name, spec) in deps {
        assert_eq!(spec, &source["workspace"]["dependencies"][name], "{name}");
    }
    Ok(())
}
