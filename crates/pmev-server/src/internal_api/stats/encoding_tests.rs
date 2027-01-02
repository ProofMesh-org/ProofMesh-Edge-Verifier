use super::*;

fn sample(n: usize) -> StatsAnswer {
    StatsAnswer {
        total_workers: n as u64,
        worker_details_total: n as u64,
        worker_details_returned: n as u64,
        total_slots: 4 * n as u64,
        pool_id: Some("多机池 \"A\"".into()),
        workers: (0..n)
            .map(|i| WorkerRow {
                worker_id: format!("worker-{i}"),
                ready: i < 100,
                display_name: Some(if i < 500 {
                    format!("矿机\n{i}")
                } else {
                    "长名称\\\"".repeat(12)
                }),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
}

fn truncated(n: usize, count: usize) -> Vec<u8> {
    let mut answer = sample(n);
    answer.workers.truncate(count);
    answer.worker_details_returned = count as u64;
    answer.workers_truncated = true;
    answer.worker_details_truncated = true;
    answer.worker_details_truncation_reason = Some("byte_limit");
    serde_json::to_vec(&answer).unwrap()
}

#[test]
fn ordinary_answers_match_serde_including_prior_row_limit() {
    for n in [0, 1, 50] {
        let mut answer = sample(n);
        if n == 50 {
            answer.total_workers = 51;
            answer.worker_details_total = 51;
            answer.workers_truncated = true;
            answer.worker_details_truncated = true;
            answer.worker_details_truncation_reason = Some("row_limit");
        }
        let expected = serde_json::to_vec(&answer).unwrap();
        assert_eq!(encode_stats(answer).unwrap(), expected);
    }
}

#[test]
fn mixed_width_rows_keep_the_longest_ordered_prefix_and_all_totals() {
    let n = MAX_LISTED_WORKERS as usize;
    let bytes = encode_stats(sample(n)).unwrap();
    let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let kept = wire["workers"].as_array().unwrap().len();
    assert!(kept > 0 && kept < n);
    assert!(bytes.len() < MAX_RESPONSE_BYTES);
    assert!(truncated(n, kept + 1).len() >= MAX_RESPONSE_BYTES);
    assert_eq!(bytes, truncated(n, kept));
}

#[test]
fn one_byte_can_drop_the_only_detail_but_never_the_summary() {
    let mut answer = sample(1);
    let space = MAX_RESPONSE_BYTES - 1 - serde_json::to_vec(&answer).unwrap().len();
    let name = answer.workers[0].display_name.as_mut().unwrap();
    name.push_str(&"a".repeat(space));
    let expected = serde_json::to_vec(&answer).unwrap();
    assert_eq!(expected.len(), MAX_RESPONSE_BYTES - 1);
    answer.workers[0].display_name.as_mut().unwrap().push('a');
    assert_eq!(encode_stats(answer).unwrap(), truncated(1, 0));
    let mut answer = sample(1);
    answer.workers[0]
        .display_name
        .as_mut()
        .unwrap()
        .push_str(&"a".repeat(space));
    assert_eq!(encode_stats(answer).unwrap(), expected);
}

#[test]
fn byte_limit_after_row_limit_accounts_for_the_new_header() {
    // The extra byte for "byte_limit" can displace the tenth row, but
    // reducing a four-digit count to one digit can also rescue the ninth.
    for (listed, candidate, spare) in [(11, 10, 1), (1_000, 9, 0)] {
        let mut answer = sample(listed);
        let total = listed as u64 + 1;
        answer.total_workers = total;
        answer.worker_details_total = total;
        answer.workers_truncated = true;
        answer.worker_details_truncated = true;
        answer.worker_details_truncation_reason = Some("row_limit");
        let tail = answer.workers.split_off(candidate);
        let padding = MAX_RESPONSE_BYTES - spare - serde_json::to_vec(&answer).unwrap().len();
        answer
            .pool_id
            .as_mut()
            .unwrap()
            .push_str(&"a".repeat(padding));
        answer.workers.extend(tail);
        let bytes = encode_stats(answer).unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["worker_details_truncation_reason"], "byte_limit");
        assert_eq!(wire["worker_details_returned"], 9);
        assert_eq!(wire["workers"].as_array().unwrap().len(), 9);
        assert_eq!(wire["worker_details_total"], total);
        assert_eq!(wire["total_workers"], total);
        assert!(bytes.len() < MAX_RESPONSE_BYTES);
    }
}

#[test]
fn oversized_summary_alone_is_rejected() {
    let mut answer = sample(0);
    answer.pool_id = Some("x".repeat(MAX_RESPONSE_BYTES));
    assert_eq!(encode_stats(answer), Err(ApiError::INTERNAL));
}
