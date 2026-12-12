//! Идентификатор работающего сервера при переименовании в полной выдаче.

use penguin_config::schema::SubscriptionBatch;
use penguin_config::schema::profile::Profile;

use super::State;

pub(super) fn retain_tunnel_profile(state: &State, batch: &mut SubscriptionBatch) {
    if batch.partial {
        return;
    }
    let tunnel = state.connection.tunnel.profile();
    let selected = match tunnel {
        Some(id) => state.config.profile(id),
        None => state.config.active(),
    };
    let Some(old) = selected.filter(|p| p.subscription.as_ref() == Some(&batch.id)) else {
        return;
    };
    if batch.profiles.iter().any(|p| p.id == old.id) {
        return;
    }
    if batch.id.starts_with("https-")
        && let Some(index) = replacement(old, &state.config.profiles, &batch.profiles)
    {
        batch.profiles[index].id = old.id.clone();
    } else if tunnel.is_some() {
        // Удалённый сервер останется только до полной синхронизации после отключения.
        batch.profiles.push(old.clone());
    }
}

fn server(profile: &Profile) -> Option<&str> {
    profile
        .outbound
        .field("server")?
        .as_str()
        .filter(|value| !value.trim().is_empty())
}

fn replacement(old: &Profile, previous: &[Profile], fresh: &[Profile]) -> Option<usize> {
    if old.country.as_deref()?.trim().is_empty() {
        return None;
    }
    let endpoint = server(old)?;
    // После переименования остаётся локальный ID. При следующей смене адреса
    // связь с выдачей сохраняет новое имя, только если оно однозначно.
    let matches = |p: &Profile| {
        p.subscription == old.subscription
            && p.outbound.protocol == old.outbound.protocol
            && p.country == old.country
            && server(p).is_some_and(|address| {
                address == endpoint || (!old.name.trim().is_empty() && p.name == old.name)
            })
    };
    let mut candidates = fresh.iter().enumerate().filter(|(_, p)| matches(p));
    let (index, candidate) = candidates.next()?;
    if candidates.next().is_some()
        || previous
            .iter()
            .any(|p| p.id == candidate.id || (p.id != old.id && matches(p)))
    {
        return None;
    }
    Some(index)
}

#[cfg(test)]
mod tests {
    use penguin_config::schema::outbound::RawOutbound;

    use super::*;

    fn node(id: &str, name: &str, server: &str) -> Profile {
        let outbound = RawOutbound::new("vless", serde_json::json!({"server": server}));
        let mut profile = Profile::new(id, name, outbound);
        profile.subscription = Some("https-a".into());
        profile.country = Some("DE".into());
        profile
    }

    #[test]
    fn a_matching_server_never_replaces_a_different_location_or_protocol() {
        let old = node("old", "Berlin", "de.example:443");
        let other = node("new", "Berlin 2", "de.example:443");
        let mut country = other.clone();
        country.country = Some("AT".into());
        let mut protocol = other.clone();
        protocol.outbound.protocol = "wireguard".into();
        let mut group = other.clone();
        group.subscription = Some("https-b".into());
        for candidate in [
            country,
            protocol,
            group,
            node("new", "Other", "de.example:80"),
        ] {
            assert!(replacement(&old, std::slice::from_ref(&old), &[candidate]).is_none());
        }
        let mut unknown = old.clone();
        unknown.country = None;
        let mut candidate = other;
        candidate.country = None;
        assert!(replacement(&unknown, &[], &[candidate]).is_none());
        let empty = node("old", "Berlin", "");
        assert!(replacement(&empty, &[], &[node("new", "Other", "")]).is_none());
    }

    #[test]
    fn ambiguous_renames_and_existing_profile_ids_are_left_alone() {
        let old = node("old", "Berlin", "de.example:443");
        let renamed = node("renamed", "Berlin 2", "de.example:443");
        let shared = node("shared", "Other", "de.example:443");
        let same_name = node("same-name", "Berlin", "other.example:443");
        let duplicate_name = node("duplicate", "Berlin", "third.example:443");
        let existing = node("renamed", "Third", "third.example:443");
        assert!(replacement(&old, &[], &[renamed.clone(), shared.clone()]).is_none());
        assert!(replacement(&old, &[], &[renamed.clone(), same_name.clone()]).is_none());
        assert!(replacement(&old, &[shared], std::slice::from_ref(&renamed)).is_none());
        assert!(replacement(&old, &[existing], &[renamed]).is_none());
        assert!(replacement(&old, &[], &[same_name.clone(), duplicate_name.clone()]).is_none());
        assert!(replacement(&old, &[duplicate_name], &[same_name]).is_none());
    }
}
