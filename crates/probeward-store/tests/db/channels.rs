use crate::{R, db, secs, small_tree, t0};
use probeward_model::{ChannelDescriptor, MAX_DESCRIPTORS, SensorId};
use probeward_store::NodeRef;

fn d(key: &str, name: &str, unit: &str) -> ChannelDescriptor {
    ChannelDescriptor::new(key, name, unit)
}

#[tokio::test]
async fn the_latest_descriptor_wins_and_an_older_one_arriving_late_does_not() -> R {
    let db = db().await;
    let s = small_tree(db.store()).await;
    let ch = db.store().sensor_channels();
    ch.record(
        s.ping,
        &[d("q", "Queue", "jobs"), d("t", "Time", "s")],
        t0(),
    )
    .await?;
    ch.record(
        s.ping,
        &[d("q", "Queue depth", "messages")],
        t0() + secs(60),
    )
    .await?;
    // A replayed sample from before the last poll must not undo it.
    ch.record(s.ping, &[d("q", "Old name", "x")], t0() + secs(30))
        .await?;
    let got = ch.for_sensor(s.ping).await?;
    assert_eq!(
        got,
        [d("q", "Queue depth", "messages"), d("t", "Time", "s")]
    );
    // The same instant replaces: a replay of the poll that is already stored is harmless.
    ch.record(
        s.ping,
        &[d("q", "Queue depth", "messages")],
        t0() + secs(60),
    )
    .await?;
    assert!(ch.for_sensor(s.http).await?.is_empty());
    let all = ch.all().await?;
    assert_eq!(all.len(), 1);
    assert_eq!(all[&s.ping].len(), 2);
    Ok(())
}

#[tokio::test]
async fn descriptors_go_with_the_sensor_and_unknown_sensors_are_ignored() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let ch = store.sensor_channels();
    ch.record(s.ping, &[d("a", "A", "")], t0()).await?;
    ch.record(s.http, &[d("b", "B", "ms")], t0()).await?;
    store.tree().delete(NodeRef::Sensor(s.ping), 1).await?;
    let all = ch.all().await?;
    assert_eq!(all.keys().copied().collect::<Vec<_>>(), [s.http]);
    // A poll that finishes after its sensor was deleted is dropped without an error.
    ch.record(SensorId::new(), &[d("a", "A", "")], t0()).await?;
    ch.record(s.ping, &[d("a", "A", "")], t0()).await?;
    assert_eq!(ch.all().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_sensor_keeps_a_bounded_number_of_descriptors_the_newest_ones() -> R {
    let db = db().await;
    let s = small_tree(db.store()).await;
    let ch = db.store().sensor_channels();
    let old: Vec<ChannelDescriptor> = (0..MAX_DESCRIPTORS)
        .map(|i| d(&format!("old{i:03}"), "Old", ""))
        .collect();
    ch.record(s.ping, &old, t0()).await?;
    let new: Vec<ChannelDescriptor> = (0..10).map(|i| d(&format!("new{i}"), "New", "")).collect();
    ch.record(s.ping, &new, t0() + secs(60)).await?;
    let got = ch.for_sensor(s.ping).await?;
    assert_eq!(got.len(), MAX_DESCRIPTORS);
    assert!(
        got.iter()
            .filter(|c| c.key.as_str().starts_with("new"))
            .count()
            == 10
    );
    Ok(())
}
