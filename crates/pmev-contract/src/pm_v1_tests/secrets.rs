#[test]
fn detail_is_cut_at_a_character_boundary() {
    assert_eq!(truncate_detail("short"), "short");
    let exact = "x".repeat(MAX_DETAIL_LEN);
    assert_eq!(truncate_detail(&exact), exact);
    // Multi-byte characters straddling the limit at every possible phase.
    for ch in ["é", "证", "𝔽"] {
        for lead in 0..4 {
            let text = "x".repeat(lead) + &ch.repeat(MAX_DETAIL_LEN);
            let cut = truncate_detail(&text);
            assert!(text.starts_with(cut));
            assert!(cut.len() <= MAX_DETAIL_LEN && cut.len() > MAX_DETAIL_LEN - ch.len());
        }
    }
}

#[test]
fn detail_masks_whole_and_cut_tokens() {
    assert_eq!(sanitize_detail("  \n "), None);
    assert_eq!(
        sanitize_detail(" a pmt_Abc-1_2, pmt_ b ").as_deref(),
        Some("a pmt_[REDACTED], pmt_[REDACTED] b")
    );
    // A token across the limit must not survive in part.
    for lead in MAX_DETAIL_LEN - 24..MAX_DETAIL_LEN + 2 {
        let raw = format!("{} pmt_SECRETSECRETSECRET tail", "x".repeat(lead));
        let clean = sanitize_detail(&raw).unwrap();
        assert!(clean.len() <= MAX_DETAIL_LEN);
        assert!(!clean.contains("SECRET"), "{lead}");
    }
    let many = "pmt_a ".repeat(100_000);
    assert!(sanitize_detail(&many).unwrap().len() <= MAX_DETAIL_LEN);
}

#[test]
fn secrets_must_be_long_printable_and_not_a_pat() {
    assert!(is_valid_secret(&"k".repeat(32)));
    for bad in [
        "k".repeat(31),
        format!("{} ", "k".repeat(32)),
        "密".repeat(20),
        format!("pmt_{}", "k".repeat(40)),
    ] {
        assert!(!is_valid_secret(&bad));
    }
}
