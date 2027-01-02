use super::*;
use super::super::{load, preview, Reply};
use std::os::unix::fs::{symlink, PermissionsExt};

fn edit(form: &mut Form, change: Edit) {
    let _ = form.update(Event::Recipe(change));
}

fn converter(base: &Path) -> Form {
    let mut form = Form::default();
    form.options.from = "auto";
    form.options.sort = true;
    for (i, content) in ["http://z.test:8181#Zulu\nhttp://outside.test:8182#Outside", "Alpha=http,a.test,8183"].iter().enumerate() {
        let path = base.join(format!("list-{i}"));
        fs::write(&path, content).unwrap();
        form.sources.push(Arc::new(load(i + 1, path, super::super::LIMIT).unwrap()));
    }
    form
}

#[test]
fn node_recipe_private_save_reorder_reload_preview_and_confirm() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    let mut form = converter(base);
    let original = preview(&form.options, &form.sources).unwrap();
    for event in [Edit::Open, Edit::AddPrefix, Edit::Value(Field::Text, "Local-".into()),
        Edit::AddRemove, Edit::Value(Field::Name, "^Outside$".into()), Edit::Value(Field::Source, "1".into()),
        Edit::Value(Field::Min, "8182".into()), Edit::Value(Field::Max, "8182".into()),
        Edit::Value(Field::Badges, "HTTP,SOCKS5".into()), Edit::Flag(Flag::Ipv6, Some(false)),
        Edit::AddSuffix, Edit::Value(Field::Text, "-end".into()), Edit::Back] { edit(&mut form, event); }
    let before = preview(&form.options, &form.sources).unwrap();
    assert!(before.summary.contains("节点 3"));
    edit(&mut form, Edit::Move(1, 0));
    let candidate = preview(&form.options, &form.sources).unwrap();
    assert!(candidate.summary.contains("节点 2") && candidate.summary.contains("第 1 步 / 移除")
        && candidate.summary.contains("删 1 / 改 0") && candidate.summary.contains("第 2 步 / 前缀")
        && candidate.summary.contains("第 3 步 / 后缀") && candidate.summary.contains("删 0 / 改 2"));
    assert!(candidate.revision.as_str() != before.revision.as_str());
    let slot = "private_01";
    let save = stage(base, slot, &form.options.chain.recipe).unwrap();
    let path = location(base, slot).unwrap();
    assert!(!path.exists());
    form.finish(Ok(Outcome::SavedRecipe(Arc::new(save))));
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(path.parent().unwrap().metadata().unwrap().mode() & 0o777, 0o700);
    let stored = fs::read_to_string(&path).unwrap();
    for private in ["z.test", "Alpha", slot, candidate.revision.as_str(), base.to_str().unwrap()] {
        assert!(!stored.contains(private));
    }
    for private in ["Local-", "Outside", "z.test", "Alpha", slot, candidate.revision.as_str(), base.to_str().unwrap()] {
        let message = Message::Convert(Event::Recipe(Edit::Value(Field::Name, private.into())));
        assert!(!candidate.summary.contains(private) && !format!("{message:?}").contains(private));
    }
    edit(&mut form, Edit::Move(0, 1));
    edit(&mut form, Edit::Delete(2));
    assert!(stage(base, slot, &form.options.chain.recipe).unwrap().publish().is_err());
    edit(&mut form, Edit::Clear);
    assert!(preview(&form.options, &form.sources).unwrap().raw.as_slice() == original.raw.as_slice());
    let mut replay = converter(base);
    replay.finish(Ok(Outcome::LoadedRecipe(read(base, slot).unwrap())));
    let review = preview(&replay.options, &replay.sources).unwrap();
    assert!(review.raw.as_slice() == candidate.raw.as_slice() && review.summary == candidate.summary);
    let target = base.join("export.yaml");
    Export::prepare(&review, target.clone(), &Arc::downgrade(&replay.generation)).unwrap().publish().unwrap();
    let output: serde_yaml::Value = serde_yaml::from_slice(&fs::read(target).unwrap()).unwrap();
    let names = &output["proxies"];
    // The preexisting ordinary sort is suspended, not reapplied after the chain.
    assert!(names[0]["name"].as_str() == Some("Local-Zulu-end") && names[1]["name"].as_str() == Some("Local-Alpha-end"));
    edit(&mut replay, Edit::Enable(false));
    assert!(preview(&replay.options, &replay.sources).unwrap().raw.as_slice() == original.raw.as_slice());
    edit(&mut replay, Edit::Enable(true));
    assert!(preview(&replay.options, &replay.sources).unwrap().raw.as_slice() == candidate.raw.as_slice());
}

#[test]
fn node_recipe_literal_rename_priority_flags_and_private_step_errors() {
    let root = tempfile::tempdir().unwrap();
    let mut form = converter(root.path());
    for event in [Edit::AddKeep, Edit::Value(Field::Name, "Zulu|Alpha".into()), Edit::AddRename,
        Edit::Value(Field::Pattern, "^(Z)".into()), Edit::Value(Field::Replacement, "$1".into()),
        Edit::AddSort, Edit::By(Key::Port), Edit::Descending(true), Edit::AddPriority,
        Edit::Value(Field::Rule(0), r"^\$1".into()), Edit::AddRule, Edit::Value(Field::Rule(1), "Alpha".into()),
        Edit::AddSet, Edit::Flag(Flag::Tls, Some(false)), Edit::Flag(Flag::Udp, Some(false)),
        Edit::Flag(Flag::SetUdp, Some(false)), Edit::Flag(Flag::SetTfo, Some(false))] { edit(&mut form, event); }
    let candidate = preview(&form.options, &form.sources).unwrap();
    assert!(candidate.summary.contains("第 4 步 / 优先级    处理前 2    增 0 / 删 0 / 改 2"));
    let file = root.path().join("renamed.yaml");
    Export::prepare(&candidate, file.clone(), &Arc::downgrade(&form.generation)).unwrap().publish().unwrap();
    let output: serde_yaml::Value = serde_yaml::from_slice(&fs::read(file).unwrap()).unwrap();
    assert!(output["proxies"][0]["name"].as_str() == Some("$1ulu"));
    edit(&mut form, Edit::Select(1));
    for (pattern, replacement) in [("(private", ""), ("^.+$", "private")] {
        edit(&mut form, Edit::Value(Field::Pattern, pattern.into()));
        edit(&mut form, Edit::Value(Field::Replacement, replacement.into()));
        let error = preview(&form.options, &form.sources).err().unwrap();
        assert!(error.contains("第 2 步") && !error.contains("private"));
    }
    edit(&mut form, Edit::Select(0));
    edit(&mut form, Edit::Value(Field::Min, "65536".into()));
    assert!(preview(&form.options, &form.sources).err().unwrap().contains("第 1 步"));
}

#[test]
fn node_filters_linux_mixed_sources_private_recipe_replay_keeps_distinct_credentials() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    let mut form = Form::default();
    form.options.from = "auto";
    for (i, text) in [
        "shadowsocks=edge.test:443,method=aes-128-gcm,password=fixture-a,tag=HK01\n\
         shadowsocks=edge.test:443,method=aes-128-gcm,password=fixture-b,tag=HK02",
        "JP03=shadowsocks,edge.test,443,aes-128-gcm,\"fixture-a\"",
        "http://ambiguous.test#HK-JP\nhttp://0.0.0.0#JP04\nhttp://other.test#US01",
    ].iter().enumerate() {
        let path = base.join(format!("mixed-{i}"));
        fs::write(&path, text).unwrap();
        form.sources.push(Arc::new(load(i + 1, path, super::super::LIMIT).unwrap()));
    }
    edit(&mut form, Edit::AddKeep);
    edit(&mut form, Edit::Flag(Flag::EndpointValid, Some(false)));
    assert!(preview(&form.options, &form.sources).unwrap().summary.starts_with("来源 3  /  节点 1"));
    edit(&mut form, Edit::Flag(Flag::EndpointValid, None));
    edit(&mut form, Edit::Value(Field::Regions, "hk, JP".into()));
    assert!(preview(&form.options, &form.sources).unwrap().summary.starts_with("来源 3  /  节点 4"));
    for event in [Edit::Flag(Flag::EndpointValid, Some(true)), Edit::AddFlag, Edit::AddDeduplicate] {
        edit(&mut form, event);
    }
    let first = preview(&form.options, &form.sources).unwrap();
    let target = base.join("first.yaml");
    Export::prepare(&first, target.clone(), &Arc::downgrade(&form.generation)).unwrap().publish().unwrap();
    let output: serde_yaml::Value = serde_yaml::from_slice(&fs::read(target).unwrap()).unwrap();
    assert!(output["proxies"][0]["name"].as_str() == Some("\u{1f1ed}\u{1f1f0} HK01"));
    assert!(output["proxies"][1]["name"].as_str() == Some("\u{1f1ed}\u{1f1f0} HK02"));
    for event in [Edit::KeepLast(true), Edit::AddFlag, Edit::RemoveFlag(true)] { edit(&mut form, event); }
    let candidate = preview(&form.options, &form.sources).unwrap();
    assert!(candidate.summary.starts_with("来源 3  /  节点 2  /  已过滤 3  /  去重 1  /  "));
    for row in ["第 1 步 / 保留    处理前 6    增 0 / 删 3 / 改 0    剩余 3",
        "第 2 步 / 地区标记    处理前 3    增 0 / 删 0 / 改 3    剩余 3",
        "第 3 步 / 节点去重    处理前 3    增 0 / 删 1 / 改 0    剩余 2",
        "第 4 步 / 地区标记    处理前 2    增 0 / 删 0 / 改 2    剩余 2"] {
        assert!(candidate.summary.contains(row));
    }
    stage(base, "filters", &form.options.chain.recipe).unwrap().publish().unwrap();
    let stored = fs::read_to_string(location(base, "filters").unwrap()).unwrap();
    assert!(serde_json::from_str::<Value>(&stored).unwrap() == serde_json::json!({"version":1,"steps":[
        {"op":"keep","when":{"regions":["hk","JP"],"endpoint_valid":true}},
        {"op":"flag","remove":false}, {"op":"deduplicate","keep_last":true}, {"op":"flag","remove":true}
    ]}));
    for private in [".test", "fixture-", "HK01", "JP03", candidate.revision.as_str()] {
        assert!(!candidate.summary.contains(private) && !stored.contains(private));
    }
    edit(&mut form, Edit::Clear);
    form.finish(Ok(Outcome::LoadedRecipe(read(base, "filters").unwrap())));
    let replay = preview(&form.options, &form.sources).unwrap();
    assert!(candidate.raw.as_slice() == replay.raw.as_slice() && candidate.summary == replay.summary);
    let target = base.join("last.yaml");
    Export::prepare(&replay, target.clone(), &Arc::downgrade(&form.generation)).unwrap().publish().unwrap();
    let output: serde_yaml::Value = serde_yaml::from_slice(&fs::read(target).unwrap()).unwrap();
    let nodes = output["proxies"].as_sequence().unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(nodes[0]["name"].as_str() == Some("HK02") && nodes[0]["password"].as_str() == Some("fixture-b"));
    assert!(nodes[1]["name"].as_str() == Some("JP03") && nodes[1]["password"].as_str() == Some("fixture-a"));
}

#[test]
fn node_filters_linux_rejects_invalid_regions_even_with_other_conditions() {
    let mut form = Form::default();
    edit(&mut form, Edit::AddSet);
    edit(&mut form, Edit::Flag(Flag::EndpointValid, Some(false)));
    edit(&mut form, Edit::Flag(Flag::SetUdp, Some(true)));
    edit(&mut form, Edit::Value(Field::Regions, "hk,TW,sg,JP,US,KR,GB,DE,CA,FR,AU,CN".into()));
    let encoded = form.options.chain.recipe.encode().unwrap();
    let saved: Value = serde_json::from_slice(&encoded).unwrap();
    assert!(saved["steps"][0]["when"]["endpoint_valid"] == false);
    assert_eq!(saved["steps"][0]["when"]["regions"].as_array().unwrap().len(), 12);
    for invalid in ["HK,", "HK,,JP", "HK,UK", "private", "HK，US", &["JP"; 33].join(",")] {
        edit(&mut form, Edit::Value(Field::Regions, invalid.into()));
        let error = form.options.chain.active().err().unwrap();
        assert!(error.contains("第 1 步") && !error.contains(invalid));
    }
    edit(&mut form, Edit::Value(Field::Regions, String::new()));
    edit(&mut form, Edit::Flag(Flag::EndpointValid, None));
    assert!(form.options.chain.active().is_err());
}

#[test]
fn node_recipe_equal_output_edits_and_late_save_revoke_approval() {
    let root = tempfile::tempdir().unwrap();
    let mut form = converter(root.path());
    edit(&mut form, Edit::AddPrefix);
    edit(&mut form, Edit::Value(Field::Text, "P".into()));
    edit(&mut form, Edit::AddSuffix);
    edit(&mut form, Edit::Value(Field::Text, "S".into()));
    let target = root.path().join("out.yaml");
    for change in [Edit::Move(0, 1), Edit::Enable(false), Edit::Enable(true), Edit::Value(Field::Text, "P".into()),
        Edit::AddSort, Edit::Delete(2), Edit::AddFlag, Edit::RemoveFlag(true), Edit::AddDeduplicate,
        Edit::KeepLast(true), Edit::AddRemove, Edit::Flag(Flag::EndpointValid, Some(false)),
        Edit::Value(Field::Regions, "HK,JP".into()), Edit::Clear] {
        if matches!(change, Edit::Flag(Flag::EndpointValid, _)) {
            edit(&mut form, Edit::Value(Field::Name, "^Outside$".into()));
        }
        let review = preview(&form.options, &form.sources).unwrap();
        form.finish(Ok(Outcome::Preview(Arc::new(review))));
        let _ = form.update(Event::Destination(target.to_str().unwrap().into()));
        let old = Arc::downgrade(&form.generation);
        edit(&mut form, change);
        let _ = form.update(Event::Confirm(old));
        assert!(!form.pending && form.review.is_none() && form.destination.is_empty() && !target.exists());
    }
    edit(&mut form, Edit::AddSort);
    edit(&mut form, Edit::Name("local".into()));
    edit(&mut form, Edit::Save);
    let old = Arc::downgrade(&form.generation);
    let file = stage(root.path(), "local", &form.options.chain.recipe).unwrap();
    edit(&mut form, Edit::By(Key::Protocol));
    let _ = form.update(Event::Finished(old, Reply(Ok(Outcome::SavedRecipe(Arc::new(file))))));
    assert!(!location(root.path(), "local").unwrap().exists());
}

#[test]
fn node_recipe_storage_rejects_links_permissions_paths_and_oversized_documents() {
    let root = tempfile::tempdir().unwrap();
    let base = root.path();
    let mut form = Form::default();
    for _ in 0..33 { edit(&mut form, Edit::AddSort); }
    let recipe = &form.options.chain.recipe;
    assert_eq!(recipe.steps.len(), 32);
    stage(base, "one", recipe).unwrap().publish().unwrap();
    let path = location(base, "one").unwrap();
    assert!(read(base, "../one").is_err());
    symlink(&path, location(base, "alias").unwrap()).unwrap();
    assert!(read(base, "alias").is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read(base, "one").is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    for bytes in [vec![b' '; LIMIT + 1], br#"{"version":1,"steps":[{"op":"script","url":"https://invalid.test"}]}"#.to_vec(),
        br#"{"version":1,"steps":[{"op":"keep","when":{"tls":true,"regions":["HK,JP"]}}]}"#.to_vec(),
        br#"{"version":1,"steps":[{"op":"keep","when":{"endpoint_valid":true,"future":1}}]}"#.to_vec(),
        br#"{"version":1,"steps":[{"op":"flag","remove":false,"future":true}]}"#.to_vec(),
        br#"{"version":1,"steps":[{"op":"flag"}]}"#.to_vec(),
        br#"{"version":1,"steps":[{"op":"deduplicate","keep_last":"true"}]}"#.to_vec(),
        br#"{"version":2,"steps":[{"op":"sort","by":"source"}]}"#.to_vec()] {
        fs::write(&path, bytes).unwrap();
        assert!(read(base, "one").is_err());
    }
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(stage(base, "other", recipe).is_err());
    assert!(read(base, "one").is_err());
}
