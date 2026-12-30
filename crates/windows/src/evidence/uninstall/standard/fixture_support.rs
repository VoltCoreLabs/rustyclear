//! Explicit ignored, isolated same-medium synthetic process fixture. Shares
//! the actual production private primitive; never tests an installed provider.
use super::{
    super::Budget,
    image::{Image, WorkingDirectory},
    process,
};
use crate::{evidence::relative::standard_fixture::Fixture, helper::StandardIdentity};
use rustyclear_domain::{StandardPreparationStatus, StandardProcessOutcome};
use std::{
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[test]
#[ignore = "isolated reviewed standard-user project target, approved child artifact digest and fresh UUID only"]
fn standard_owned_synthetic_child_exits_37() {
    let mut fixture = Fixture::create().expect("explicit safe synthetic fixture unavailable");
    let identity =
        StandardIdentity::current().expect("current actual ordinary medium token required");
    assert!(
        identity.owner() == fixture.owner(),
        "fixture owner mismatch"
    );
    let cancel = AtomicBool::new(false);
    let deadline = Instant::now() + Duration::from_secs(20);
    let budget = Budget::new(&cancel, deadline).expect("fixture deadline");
    let mut image = Image::new(
        fixture
            .take_data()
            .expect("exact newly created fixture image"),
        fixture.owner(),
        &budget,
    )
    .expect("fixture image");
    assert!(
        image.fixture_digest() == fixture.digest(),
        "fixture digest mismatch"
    );
    image.same_bytes(&budget).expect("exact fixture bytes");
    let cwd = WorkingDirectory::open(&budget).expect("fixed protected Windows cwd");
    let running = process::start(&mut image, &cwd, &identity, &budget, || {
        if fixture.current(|| budget.active()) {
            Ok(())
        } else {
            Err(StandardPreparationStatus::Changed)
        }
    })
    .expect("actual qualified synthetic child start");
    drop((image, cwd, fixture));
    assert_eq!(
        running.wait(&cancel),
        StandardProcessOutcome::Exited { code: 37 }
    );
}
