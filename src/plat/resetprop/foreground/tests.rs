use super::*;
use std::io::Write;

fn activity(user: u32, package: &str) -> String {
    format!("topResumedActivity=ActivityRecord{{abc u{user} {package}/.Main t7}}")
}

#[test]
fn caller_must_be_an_unshared_ordinary_duck_uid() {
    let duck = vec![DUCK_PACKAGE.to_string()];
    for uid in [10_000, 10_703, 1_010_703, 19_999] {
        assert!(is_duck_caller(uid, &duck));
    }
    for uid in [0, 1_000, 9_999, 20_000, 90_000, 99_999, 1_000_000] {
        assert!(!is_duck_caller(uid, &duck));
    }
    assert!(!is_duck_caller(10_703, &[]));
    assert!(!is_duck_caller(10_703, &[DUCK_PACKAGE.into(), "com.other.app".into()]));
    assert!(!is_duck_caller(10_703, &[format!("{DUCK_PACKAGE}.other")]));
    assert!(is_duck_caller(10_703, &[DUCK_PACKAGE.into(), DUCK_PACKAGE.into()]));
}

#[test]
fn foreground_records_preserve_android_user_and_exact_package() {
    assert_eq!(
        parse_activity(&activity(10, DUCK_PACKAGE)),
        Observation::Known(Foreground { user: 10, package: DUCK_PACKAGE.to_string() })
    );
    assert_eq!(
        parse_activity(&activity(0, "com.other.app")),
        Observation::Known(Foreground { user: 0, package: "com.other.app".to_string() })
    );
    assert_ne!(
        parse_activity(&activity(0, &format!("{DUCK_PACKAGE}.other"))),
        parse_activity(&activity(0, DUCK_PACKAGE))
    );
}

#[test]
fn historical_and_malformed_records_never_match() {
    for text in [
        "topResumedActivity=null".to_string(),
        format!("topResumedActivity=ActivityRecord{{abc {DUCK_PACKAGE}/.Main t7}}"),
        format!("topResumedActivity=ActivityRecord{{abc u-1 {DUCK_PACKAGE}/.Main t7}}"),
        format!("topResumedActivity=ActivityRecord{{abc u4294967296 {DUCK_PACKAGE}/.Main}}"),
        format!("topResumedActivity=ActivityRecord{{abc u0 {DUCK_PACKAGE}/.Main"),
        format!("topResumedActivity=Task{{abc u0 {DUCK_PACKAGE}/.Main}}"),
    ] {
        assert_eq!(parse_activity(&text), Observation::Unknown, "{text}");
    }
    for text in [
        activity(0, DUCK_PACKAGE).replacen("topResumedActivity", "lastResumedActivity", 1),
        format!("* Hist #0: ActivityRecord{{abc u0 {DUCK_PACKAGE}/.Main t7}}"),
        "Permission Denial: can't dump ActivityManager".to_string(),
        "".to_string(),
    ] {
        assert_eq!(parse_activity(&text), Observation::Missing, "{text}");
    }
}

#[test]
fn top_record_has_precedence_and_distinct_top_records_are_ambiguous() {
    let duck = activity(0, DUCK_PACKAGE);
    assert_eq!(parse_activity(&format!("{duck}\n{duck}")), parse_activity(&duck));
    assert_eq!(
        parse_activity(&format!("{duck}\n{}", activity(10, DUCK_PACKAGE))),
        Observation::Unknown
    );
    assert_eq!(
        parse_activity(&format!("{duck}\n{}", activity(0, "com.other.app"))),
        Observation::Unknown
    );
    let legacy = "mResumedActivity: ActivityRecord{abc u0 com.other.app/.Main t7}";
    assert_eq!(parse_activity(&format!("{legacy}\n{duck}")), parse_activity(&duck));
    assert_eq!(parse_activity(&format!("topResumedActivity=null\n{legacy}")), Observation::Unknown);
    assert_eq!(
        parse_activity(legacy),
        Observation::Known(Foreground { user: 0, package: "com.other.app".to_string() })
    );
}

#[test]
fn global_resumed_summary_selects_focus_across_tasks_and_displays() {
    let tasks = format!(
        "Display #0 (activities from top to bottom):\n{}\n{}\n\
         Display #10000 (activities from top to bottom):\n{}",
        activity(0, DUCK_PACKAGE),
        activity(0, "com.dshbox.app"),
        activity(0, "mark.via")
    );
    assert_eq!(parse_activity(&tasks), Observation::Unknown);
    for (user, package) in [(0, DUCK_PACKAGE), (10, DUCK_PACKAGE), (0, "com.dshbox.app")] {
        let summary =
            activity(user, package).replacen("topResumedActivity=", "ResumedActivity: ", 1);
        assert_eq!(
            parse_activity(&format!("{tasks}\n  {summary}")),
            Observation::Known(Foreground { user, package: package.to_string() })
        );
    }
}

#[test]
fn background_duck_task_does_not_override_global_focus() {
    let duck = activity(0, DUCK_PACKAGE);
    let focused = "ResumedActivity: ActivityRecord{def u0 com.other.app/.Main t9}";
    assert_eq!(
        parse_activity(&format!("{duck}\n{focused}")),
        Observation::Known(Foreground { user: 0, package: "com.other.app".into() })
    );
}

#[test]
fn invalid_global_summary_never_falls_back_to_task_records() {
    let duck = activity(0, DUCK_PACKAGE);
    for summary in [
        "ResumedActivity: null".to_string(),
        format!("ResumedActivity: ActivityRecord{{abc {DUCK_PACKAGE}/.Main t7}}"),
        format!(
            "ResumedActivity: ActivityRecord{{abc u0 {DUCK_PACKAGE}/.Main t7}}\n\
             ResumedActivity: ActivityRecord{{def u10 {DUCK_PACKAGE}/.Main t8}}"
        ),
        format!(
            "ResumedActivity: ActivityRecord{{abc u0 {DUCK_PACKAGE}/.Main t7}}\n\
             ResumedActivity: ActivityRecord{{def u0 com.other.app/.Main t8}}"
        ),
    ] {
        assert_eq!(
            parse_activity(&format!("{duck}\n{summary}")),
            Observation::Unknown,
            "{summary}"
        );
    }
}

#[test]
fn window_focus_requires_one_unambiguous_identity() {
    let text = format!(
        "mCurrentFocus=Window{{abc u10 {DUCK_PACKAGE}/.Main}}\n\
         mFocusedApp=ActivityRecord{{def u10 {DUCK_PACKAGE}/.Main t7}}"
    );
    assert_eq!(
        parse_fields(&text, &["mCurrentFocus", "mFocusedApp"]),
        Observation::Known(Foreground { user: 10, package: DUCK_PACKAGE.into() })
    );
    assert_eq!(
        parse_fields(&format!("{text}\nmCurrentFocus=null"), &["mCurrentFocus", "mFocusedApp"]),
        Observation::Unknown
    );
}

#[test]
fn freshness_rejects_future_and_expired_capture_times() {
    assert!(fresh(1_000, 4_000));
    assert!(!fresh(1_000, 4_001));
    assert!(!fresh(4_000, 1_000));
    assert!(!fresh(0, u64::MAX));
    let now = boottime_ms().unwrap();
    assert!(parse_response(&format!("OK\t10\t{now}"), 10));
    assert!(!parse_response(&format!("OK\t10\t{now}"), 0));
    assert!(!parse_response(&format!("OK\t0\t{now}\textra"), 0));
    assert!(!parse_response("NONE", 0));
    assert!(!parse_response("OK\t0\t18446744073709551615", 0));
}

#[test]
fn dump_reader_accepts_complete_utf8_and_rejects_invalid_or_oversized_input() {
    for (data, accepted) in [
        (activity(0, DUCK_PACKAGE).into_bytes(), true),
        (vec![0xff, 0xfe], false),
        (vec![b'X'; MAX_DUMP_BYTES + 1], false),
    ] {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let producer = std::thread::spawn(move || {
            let _ = writer.write_all(&data);
        });
        assert_eq!(read_dump(reader).is_ok(), accepted);
        producer.join().unwrap();
    }
}
