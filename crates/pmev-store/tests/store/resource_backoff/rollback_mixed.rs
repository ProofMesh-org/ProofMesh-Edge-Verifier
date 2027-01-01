#[test]
fn rollback_keeps_cross_job_confirmations_scoped_to_the_reporting_edge() {
    for second_edge in ["b", "c"] {
        let f = Fixture::new();
        f.store
            .register_worker(profile("higher", MemoryTier::T2_32G), T0)
            .unwrap();
        for worker in ["a", "b", "c", "d", "higher"] {
            let version = match worker {
                "b" | "c" => "0.2.0",
                _ => "0.4.0",
            };
            f.store
                .touch_worker_with_version(worker, Some(version), T0, 0)
                .unwrap();
        }

        // Each signed job contributes just one trusted run, even though
        // both the edge and the center reported a resource limit.
        for (id, edge, center, at) in [
            ("first", "b", "a", T0 + 10),
            ("second", second_edge, "d", T0 + 20),
        ] {
            f.store.enqueue(same(id), at).unwrap();
            let report = f.run(edge, at);
            assert!(matches!(
                f.submit(&report, limited(), at + 1).unwrap(),
                SubmitOutcome::Requeued { .. }
            ));
            let confirmation = f.run_trusted(center, at + 2);
            assert_eq!(f.submit(&confirmation, limited(), at + 3).unwrap(), END);
            settle_limit(&f, &confirmation, at + 4);
        }

        let f = f.reopen();
        let now = T0 + 5; // Before both settlements.
        f.store.enqueue(same("repeat"), now).unwrap();
        let mut page = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
        let offers = [("a", 4096), ("b", 4096), ("c", 4096), ("higher", 4096)];
        f.store
            .mark_resource_backoffs(&mut page, &offers, now)
            .unwrap();
        assert_eq!(page.len(), 1);
        page[0].backing_off.sort();
        if second_edge == "b" {
            assert_eq!(page[0].backing_off, ["a", "b"]);
            assert!(f.try_claim("b", now).is_none());
        } else {
            // Same version, but neither edge has two confirmed reports.
            assert_eq!(page[0].backing_off, ["a"]);
            assert!(eligible(&f, "repeat", filter("b"), now));
        }
        assert!(eligible(&f, "repeat", trusted("higher"), now));
        assert!(f
            .store
            .claim_and_start(trusted("a"), TTL, now)
            .unwrap()
            .is_none());
        f.store.enqueue(job("other", FORMAL), now).unwrap();
        assert_eq!(f.run_trusted("a", now).request_id, "other");
        assert_eq!(f.claim("c", now).request_id, "repeat");
    }
}
