use crate::{R, db, secs, small_tree, t0};
use probeward_model::{Health, MAX_EVENTS_PER_SENSOR, SensorEvent, SensorId};
use probeward_store::NodeRef;
use serde_json::json;

fn e(key: &str, at_secs: i64, summary: &str) -> SensorEvent {
    SensorEvent::new(
        key,
        t0() + secs(at_secs),
        Some(Health::Warning),
        summary,
        json!({"key": key}),
    )
}

#[tokio::test]
async fn a_message_reported_twice_is_stored_once_and_the_newest_come_first() -> R {
    let db = db().await;
    let s = small_tree(db.store()).await;
    let ev = db.store().sensor_events();
    assert_eq!(
        ev.record(s.ping, &[e("a", 1, "first"), e("b", 2, "second")])
            .await?,
        2
    );
    // A replayed poll reports "b" again, with another text: the stored row stays as it was.
    assert_eq!(
        ev.record(s.ping, &[e("b", 2, "changed"), e("c", 3, "third")])
            .await?,
        1
    );
    let got = ev.latest(s.ping, 10, None).await?;
    let texts: Vec<_> = got.iter().map(|x| x.event.summary.as_str()).collect();
    assert_eq!(texts, ["third", "second", "first"]);
    assert_eq!(got[0].event.level, Some(Health::Warning));
    assert_eq!(got[0].event.detail, json!({"key": "c"}));
    assert!(ev.latest(s.http, 10, None).await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn the_list_pages_backwards_from_an_id() -> R {
    let db = db().await;
    let s = small_tree(db.store()).await;
    let ev = db.store().sensor_events();
    let batch: Vec<_> = (0..5)
        .map(|i| e(&format!("k{i}"), i, &format!("m{i}")))
        .collect();
    ev.record(s.ping, &batch).await?;
    let first = ev.latest(s.ping, 2, None).await?;
    let second = ev.latest(s.ping, 2, Some(first[1].id)).await?;
    let all: Vec<_> = first
        .iter()
        .chain(second.iter())
        .map(|x| x.event.summary.clone())
        .collect();
    assert_eq!(all, ["m4", "m3", "m2", "m1"]);
    Ok(())
}

#[tokio::test]
async fn a_sensor_keeps_only_its_newest_events() -> R {
    let db = db().await;
    let s = small_tree(db.store()).await;
    let ev = db.store().sensor_events();
    let n = MAX_EVENTS_PER_SENSOR as i64;
    for chunk in (0..n + 30).collect::<Vec<_>>().chunks(50) {
        let batch: Vec<_> = chunk.iter().map(|i| e(&format!("k{i}"), *i, "m")).collect();
        ev.record(s.ping, &batch).await?;
    }
    assert_eq!(ev.count(s.ping).await?, n);
    let newest = ev.latest(s.ping, 1, None).await?;
    assert_eq!(newest[0].event.key, format!("k{}", n + 29));
    let oldest = ev.latest(s.ping, 2000, None).await?;
    assert_eq!(oldest.last().map(|x| x.event.key.as_str()), Some("k30"));
    Ok(())
}

#[tokio::test]
async fn retention_deletes_old_events_and_the_sensor_takes_its_events_with_it() -> R {
    let db = db().await;
    let store = db.store();
    let s = small_tree(store).await;
    let ev = store.sensor_events();
    ev.record(s.ping, &[e("old", 0, "old"), e("new", 1000, "new")])
        .await?;
    ev.record(s.http, &[e("x", 0, "x")]).await?;
    assert_eq!(ev.prune_before(t0() + secs(500)).await?, 2);
    assert_eq!(ev.count(s.ping).await?, 1);
    store.tree().delete(NodeRef::Sensor(s.ping), 1).await?;
    assert_eq!(ev.count(s.ping).await?, 0);
    // A poll that finishes after its sensor was deleted is dropped without an error.
    assert_eq!(ev.record(SensorId::new(), &[e("z", 0, "z")]).await?, 0);
    Ok(())
}
