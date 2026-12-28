use super::*;

fn file(name: &str, content: &str) -> SignedFile {
    SignedFile {
        name: name.to_string(),
        sha256: sha256_hex(content.as_bytes()).unwrap(),
    }
}

fn statement() -> Statement {
    let mut details = Map::new();
    details.insert("note".into(), Value::from("año"));
    Statement::new(
        "document",
        vec![file("b/two.txt", "two"), file("a.txt", "one")],
        details,
    )
    .unwrap()
}

/// The format, written out by hand and hashed with another program (`printf … | sha256sum`). If
/// this changes, every signature made before stops being valid.
#[test]
fn the_digest_is_the_one_written_in_the_format() {
    let text = concat!(
        r#"{"details":{"note":"año"},"files":[{"name":"a.txt","sha256":"7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed"},"#,
        r#"{"name":"b/two.txt","sha256":"3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3"}],"#,
        r#""kind":"radixdlt-sign","purpose":"document","v":1}"#
    );
    assert_eq!(canonical_json(&statement().to_value()).unwrap(), text);
    assert_eq!(
        statement().digest(),
        "28b695d1d7dc7f6319a61600c1c72e58f984352259d09e6000af8a591f5a838c"
    );
}

#[test]
fn what_is_written_is_read_the_same() {
    let read = Statement::from_value(&statement().to_value()).unwrap();
    assert_eq!(read, statement());
    assert_eq!(read.purpose(), "document");
    assert_eq!(
        read.files().iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["a.txt", "b/two.txt"]
    );
    assert_eq!(read.details().get("note"), Some(&Value::from("año")));
}

/// Everything that is signed changes the digest.
#[test]
fn every_part_is_in_the_digest() {
    let base = statement();
    let with = |purpose: &str, files: Vec<SignedFile>, details: &Map<String, Value>| {
        Statement::new(purpose, files, details.clone())
            .unwrap()
            .digest()
            .to_string()
    };
    let mut renamed = base.files().to_vec();
    renamed[0].name = "a2.txt".into();
    let mut changed = base.files().to_vec();
    changed[0].sha256 = "0".repeat(64);
    for digest in [
        with("release", base.files().to_vec(), base.details()),
        with("document", renamed, base.details()),
        with("document", changed, base.details()),
        with("document", base.files()[..1].to_vec(), base.details()),
        with("document", base.files().to_vec(), &Map::new()),
    ] {
        assert_ne!(digest, base.digest());
    }
}

#[test]
fn anything_loose_is_refused() {
    let good = statement().to_value();
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut value = good.clone();
        change(&mut value);
        Statement::from_value(&value).unwrap_err()
    };
    for shape in [
        changed(&|v| v["extra"] = Value::from(1)),
        changed(&|v| v["v"] = Value::from(2)),
        changed(&|v| v["kind"] = Value::from("other")),
        changed(&|v| v["files"][0]["size"] = Value::from(3)),
        changed(&|v| v["files"] = Value::from("a.txt")),
        changed(&|v| v["details"] = Value::Null),
        changed(&|v| {
            v.as_object_mut().unwrap().remove("details");
        }),
        Statement::from_value(&Value::Null).unwrap_err(),
    ] {
        assert_eq!(shape, StatementError::Shape);
    }
    assert_eq!(
        changed(&|v| v["files"].as_array_mut().unwrap().swap(0, 1)),
        StatementError::FileOrder("a.txt".into())
    );
    assert_eq!(
        changed(&|v| v["files"][1] = v["files"][0].clone()),
        StatementError::FileOrder("a.txt".into())
    );
    assert_eq!(
        changed(&|v| v["files"][0]["sha256"] = Value::from("A".repeat(64))),
        StatementError::FileHash("a.txt".into())
    );
    assert_eq!(changed(&|v| v["files"] = json!([])), StatementError::FileCount(0));
    assert_eq!(
        changed(&|v| v["details"]["x"] = Value::from(1.5)),
        StatementError::Details
    );
}

#[test]
fn the_limits_are_where_they_are_said_to_be() {
    // Part of the format: docs/SPEC.md gives these numbers.
    assert_eq!(
        (MAX_FILES, MAX_NAME, MAX_DETAILS, MAX_DEPTH),
        (256, 200, 16_384, 64)
    );
    let files = |n: usize| (0..n).map(|i| file(&format!("f{i:03}"), "x")).collect::<Vec<_>>();
    assert!(Statement::new("p", files(MAX_FILES), Map::new()).is_ok());
    assert_eq!(
        Statement::new("p", files(MAX_FILES + 1), Map::new()),
        Err(StatementError::FileCount(MAX_FILES + 1))
    );
    // `{"k":"…"}` is 8 bytes more than its text.
    let details = |n: usize| Map::from_iter([("k".to_string(), Value::from("x".repeat(n - 8)))]);
    assert!(Statement::new("p", files(1), details(MAX_DETAILS)).is_ok());
    assert_eq!(
        Statement::new("p", files(1), details(MAX_DETAILS + 1)),
        Err(StatementError::Details)
    );
}

#[test]
fn names_that_could_leave_the_folder_are_refused() {
    for good in [
        "a",
        "a/b.c",
        "radixd_0.4.0-x86_64.tar.gz",
        "año 1.pdf",
        "данные-数据.txt",
        "console.txt",
        "com10",
        "com",
        "lpt.d",
        "null",
        // Only the space U+0020 is dropped before a device is looked for.
        "CON\u{a0}.txt",
        "a\u{a0}b",
        &"x".repeat(MAX_NAME),
    ] {
        assert!(file_name_holds(good), "{good}");
    }
    for bad in [
        "",
        "/etc/passwd",
        "../a",
        "a/../b",
        "a//b",
        "a/",
        ".hidden",
        "a/.b",
        "C:a",
        "a\\b",
        "a\nb",
        "a\u{85}b",
        "a\u{2028}b",
        "invoice\u{202e}fdp.exe",
        "a\u{200b}",
        "\u{feff}a",
        "a.",
        "a ",
        "a./b",
        "a?",
        "a*",
        "a|b",
        "a<b",
        "a>b",
        "a\"b",
        "NUL",
        "con.txt",
        "a/Aux/b",
        "com1.tar.gz",
        "nul .txt",
        "LPT\u{b9}",
        "conin$",
        "CONOUT$",
        "PRN",
        "AUX",
        "COM0",
        "LPT9",
        "com\u{b2}",
        "com\u{b3}.txt",
        &"x".repeat(MAX_NAME + 1),
    ] {
        assert!(!file_name_holds(bad), "{bad:?}");
        assert_eq!(
            Statement::new("p", vec![file(bad, "x")], Map::new()),
            Err(StatementError::FileName(bad.to_string()))
        );
    }
}

/// Both ends of every range of docs/SPEC.md are refused, and what is just outside is not.
#[test]
fn characters_that_are_not_seen_are_refused() {
    let ranges = [
        ('\u{0}', '\u{1f}'),
        ('\u{7f}', '\u{9f}'),
        ('\u{ad}', '\u{ad}'),
        ('\u{34f}', '\u{34f}'),
        ('\u{61c}', '\u{61c}'),
        ('\u{115f}', '\u{1160}'),
        ('\u{17b4}', '\u{17b5}'),
        ('\u{180b}', '\u{180f}'),
        ('\u{200b}', '\u{200f}'),
        ('\u{2028}', '\u{202e}'),
        ('\u{2060}', '\u{206f}'),
        ('\u{3164}', '\u{3164}'),
        ('\u{fe00}', '\u{fe0f}'),
        ('\u{feff}', '\u{feff}'),
        ('\u{ffa0}', '\u{ffa0}'),
        ('\u{fff0}', '\u{fffb}'),
        ('\u{1bca0}', '\u{1bca3}'),
        ('\u{1d173}', '\u{1d17a}'),
        ('\u{e0000}', '\u{e0fff}'),
    ];
    let holds = |c: char| file_name_holds(&format!("a{c}b"));
    let refused = |c: char| ranges.iter().any(|(from, to)| (*from..=*to).contains(&c));
    for (from, to) in ranges {
        let (before, after) = (u32::from(from).checked_sub(1), u32::from(to) + 1);
        for c in [Some(u32::from(from)), Some(u32::from(to)), before, Some(after)] {
            let Some(c) = c.and_then(char::from_u32) else {
                continue;
            };
            if !r#"/\:*?"<>|."#.contains(c) {
                assert_eq!(holds(c), !refused(c), "U+{:04X}", u32::from(c));
            }
        }
    }
    // The specification gives the same ones.
    for spec in [
        include_str!("../../docs/SPEC.md"),
        include_str!("../../docs/SPEC.es.md"),
    ] {
        for end in ranges.iter().flat_map(|(from, to)| [from, to]) {
            let written = format!("U+{:04X}", u32::from(*end));
            assert!(spec.contains(&written), "{written}");
        }
    }
}

/// `serde_json` does not read more than 127 levels, so without a limit a statement could be
/// written that nobody can read.
#[test]
fn details_have_a_limit_of_depth() {
    let ending_in = |levels: usize, last: Value| {
        let inside = (2..levels).fold(last, |inside, _| json!([inside]));
        Statement::new(
            "p",
            vec![file("a", "x")],
            Map::from_iter([("k".to_string(), inside)]),
        )
    };
    let nested = |levels: usize| ending_in(levels, json!([1]));
    let deepest = nested(MAX_DEPTH).unwrap();
    let text = deepest.to_value().to_string();
    assert_eq!(
        Statement::from_value(&serde_json::from_str(&text).unwrap()),
        Ok(deepest)
    );
    assert_eq!(nested(MAX_DEPTH + 1), Err(StatementError::Details));
    assert_eq!(nested(1000), Err(StatementError::Details));
    // One more level is one more, also when there is nothing in it.
    for last in [json!([]), json!({}), json!({ "a": 1 })] {
        assert!(ending_in(MAX_DEPTH, last.clone()).is_ok());
        assert_eq!(ending_in(MAX_DEPTH + 1, last), Err(StatementError::Details));
    }
}

#[test]
fn a_purpose_is_one_word() {
    for good in ["release", "a", "web-login2", &"x".repeat(64)] {
        assert!(purpose_holds(good), "{good}");
    }
    for bad in ["", "Release", "2x", "-x", "a b", "a_b", "ñ", &"x".repeat(65)] {
        assert!(!purpose_holds(bad), "{bad}");
    }
    assert_eq!(
        Statement::new("Two words", vec![file("a", "x")], Map::new()),
        Err(StatementError::Purpose("Two words".into()))
    );
}

#[test]
fn a_file_is_checked_by_name_and_content() {
    let signed = statement();
    assert!(signed.check("a.txt", "one".as_bytes()).is_ok());
    assert!(matches!(signed.check("a.txt", "two".as_bytes()), Err(FileError::Different(n)) if n == "a.txt"));
    assert!(matches!(signed.check("c.txt", "one".as_bytes()), Err(FileError::NotListed(n)) if n == "c.txt"));
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("no disk"))
        }
    }
    let error = signed.check("a.txt", Broken).unwrap_err();
    assert!(matches!(&error, FileError::Read(n, e) if n == "a.txt" && e.to_string() == "no disk"));
    assert!(std::error::Error::source(&error).is_some());
}

/// What is refused has not been checked by anybody: its text cannot give orders to a terminal or
/// fill the screen.
#[test]
fn an_error_never_repeats_hostile_text_as_it_came() {
    let hostile = format!("\u{1b}[2J\nok\u{202e}{}", "x".repeat(5_000_000));
    for error in [
        StatementError::Purpose(hostile.clone()).to_string(),
        StatementError::FileName(hostile.clone()).to_string(),
        StatementError::FileHash(hostile.clone()).to_string(),
        StatementError::FileOrder(hostile.clone()).to_string(),
        FileError::NotListed(hostile.clone()).to_string(),
        FileError::Different(hostile.clone()).to_string(),
        FileError::Read(hostile, io::Error::other("no disk")).to_string(),
    ] {
        assert!(error.contains("[2J"), "{}", error.len());
        assert!(!error.contains(['\u{1b}', '\n', '\u{202e}']));
        assert!(error.len() < 1000, "{}", error.len());
    }
    assert!(StatementError::FileName("año 1?".into())
        .to_string()
        .contains("«año 1?»"));
}
