//! The MIB reader: what it makes of real-shaped modules, how it resolves names against the
//! built-in standard modules, and that it survives hostile and damaged input.

mod common;

use common::fixture;
use probeward_sensors::Registry;
use probeward_sensors::mib::draft::{RowChoice, Selection, drafts};
use probeward_sensors::mib::{Catalogue, Limits, MibSet, ObjectClass, parse_modules};
use serde_json::json;
use std::time::{Duration, Instant};

fn set_with(texts: &[&str]) -> MibSet {
    let mut s = MibSet::new(Limits::default());
    for t in texts {
        s.add_text(t).expect("the text parses");
    }
    s
}

fn smiv2() -> String {
    fixture("mib/example-smiv2.mib")
}

fn smiv1() -> String {
    fixture("mib/example-smiv1.mib")
}

fn catalogue(texts: &[&str]) -> Catalogue {
    set_with(texts).catalogue(&[])
}

// ------------------------------------------------------------------------- the built-ins

#[test]
fn the_built_in_modules_read_without_a_complaint_and_resolve_completely() {
    let s = MibSet::new(Limits::default());
    let names = MibSet::builtin_names();
    assert!(names.contains(&"IF-MIB".to_owned()), "{names:?}");
    let cat = s.catalogue(&names);
    for m in &cat.modules {
        assert!(m.builtin, "{}", m.name);
        assert!(m.diagnostics.is_empty(), "{}: {:?}", m.name, m.diagnostics);
        assert!(m.unresolved.is_empty(), "{}: {:?}", m.name, m.unresolved);
        assert!(
            m.missing_imports.is_empty(),
            "{}: {:?}",
            m.name,
            m.missing_imports
        );
    }
    let up = cat.find_scalar("sysUpTime", Some("SNMPv2-MIB")).unwrap();
    assert_eq!(up.oid, "1.3.6.1.2.1.1.3.0");
    assert_eq!(up.class, ObjectClass::TimeTicks);
    assert_eq!(up.unit.as_deref(), Some("s"));
    assert_eq!(up.scale, 0.01);
    let sensor = cat.find_scalar("entPhySensorValue", None);
    assert!(sensor.is_err(), "a column is not a scalar");
    let t = cat.find_table("entPhySensorTable", None).unwrap();
    assert_eq!(
        t.columns
            .iter()
            .find(|c| c.name == "entPhySensorValue")
            .unwrap()
            .oid,
        "1.3.6.1.2.1.99.1.1.1.4"
    );
    assert_eq!(t.index, ["entPhysicalIndex"]);
    let ifx = cat.find_table("ifXTable", None).unwrap();
    assert_eq!(
        ifx.index,
        ["ifIndex"],
        "AUGMENTS takes the index of the row it augments"
    );
    assert_eq!(ifx.name_column.as_deref(), Some("ifName"));
    let storage = cat.find_table("hrStorageTable", None).unwrap();
    assert_eq!(storage.name_column.as_deref(), Some("hrStorageDescr"));
}

#[test]
fn a_built_in_module_is_not_listed_unless_asked_for() {
    let s = set_with(&[&smiv2()]);
    let plain = s.catalogue(&[]);
    assert!(plain.modules.iter().all(|m| !m.builtin));
    assert!(plain.find_scalar("sysName", None).is_err());
    let asked = s.catalogue(&["SNMPv2-MIB".into()]);
    assert!(asked.find_scalar("sysName", None).is_ok());
}

// ------------------------------------------------------------------------- SMIv2

#[test]
fn smiv2_scalars_carry_names_units_scales_and_states() {
    let c = catalogue(&[&smiv2()]);
    let m = &c.modules[0];
    assert_eq!(m.name, "EXAMPLE-SENSORS-MIB");
    assert!(m.diagnostics.is_empty(), "{:?}", m.diagnostics);
    assert!(m.unresolved.is_empty(), "{:?}", m.unresolved);
    assert!(m.missing_imports.is_empty());

    let t = c.find_scalar("exTemperature", None).unwrap();
    assert_eq!(t.oid, "1.3.6.1.4.1.99999.1.1.1.0");
    assert_eq!(t.class, ObjectClass::Integer);
    assert_eq!(t.scale, 0.1, "the display hint d-1 means tenths");
    assert!(
        t.description
            .starts_with("The temperature of the intake, in tenths")
    );

    let h = c.find_scalar("exHumidity", None).unwrap();
    assert_eq!(h.unit.as_deref(), Some("%"));
    assert_eq!(h.class, ObjectClass::Gauge);

    let s = c.find_scalar("exOverallState", None).unwrap();
    assert_eq!(s.class, ObjectClass::State);
    let labels: Vec<_> = s
        .states
        .iter()
        .map(|x| (x.value, x.label.as_str()))
        .collect();
    assert_eq!(
        labels,
        [
            (1, "ok"),
            (2, "warning"),
            (3, "critical"),
            (4, "notPresent")
        ]
    );
    assert_eq!(
        s.states[2].health,
        Some(probeward_sensors::sensors::snmp_custom::StateHealth::Down)
    );
    assert_eq!(s.states[3].health, None);

    assert_eq!(
        c.find_scalar("exModelName", None).unwrap().class,
        ObjectClass::Text
    );
    assert_eq!(
        c.find_scalar("exRebootCount", None).unwrap().class,
        ObjectClass::Counter
    );
    assert!(
        c.find_scalar("exFanSpeedSetting", None).is_ok(),
        "read-write is readable"
    );
    assert!(
        c.find_scalar("exSecret", None).is_err(),
        "not-accessible is never read"
    );
    assert!(
        c.find_scalar("exProbeValue", None).is_err(),
        "a column is not a scalar"
    );
}

#[test]
fn smiv2_tables_list_their_readable_columns_and_a_name_column() {
    let c = catalogue(&[&smiv2()]);
    let t = c.find_table("exProbeTable", None).unwrap();
    assert_eq!(t.row, "exProbeEntry");
    assert_eq!(t.oid, "1.3.6.1.4.1.99999.1.10");
    assert_eq!(t.index, ["exProbeIndex"]);
    let names: Vec<_> = t.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "exProbeName",
            "exProbeValue",
            "exProbeState",
            "exProbeVoltage"
        ]
    );
    assert_eq!(t.name_column.as_deref(), Some("exProbeName"));
    let v = t
        .columns
        .iter()
        .find(|c| c.name == "exProbeVoltage")
        .unwrap();
    assert_eq!(v.unit.as_deref(), Some("mV"));
    assert_eq!(v.oid, "1.3.6.1.4.1.99999.1.10.1.5");
    // The row object finds the same table.
    assert_eq!(
        c.find_table("exProbeEntry", None).unwrap().name,
        "exProbeTable"
    );

    let lim = c.find_table("exProbeLimitTable", None).unwrap();
    assert_eq!(lim.index, ["exProbeIndex"], "AUGMENTS");
    let high = &lim.columns[0];
    assert_eq!((high.unit.as_deref(), high.scale), (Some("°C"), 0.01));
    assert_eq!(lim.name_column, None);
}

// ------------------------------------------------------------------------- SMIv1

#[test]
fn smiv1_modules_read_and_import_from_the_built_in_ones() {
    let c = catalogue(&[&smiv1()]);
    let m = &c.modules[0];
    assert!(m.diagnostics.is_empty(), "{:?}", m.diagnostics);
    assert!(m.unresolved.is_empty(), "{:?}", m.unresolved);
    assert_eq!(
        m.imports,
        ["RFC-1212", "RFC-1215", "RFC1155-SMI", "RFC1213-MIB"]
    );
    let p = c.find_scalar("lgPowerState", None).unwrap();
    assert_eq!(p.oid, "1.3.6.1.4.1.99998.1.1.0");
    assert_eq!(p.states.len(), 4);
    assert_eq!(
        c.find_scalar("lgErrors", None).unwrap().class,
        ObjectClass::Counter
    );
    assert_eq!(
        c.find_scalar("lgLoad", None).unwrap().class,
        ObjectClass::Gauge
    );
    let up = c.find_scalar("lgUptime", None).unwrap();
    assert_eq!((up.unit.as_deref(), up.scale), (Some("s"), 0.01));
    assert_eq!(
        c.find_scalar("lgDescr", None).unwrap().class,
        ObjectClass::Text
    );
    let t = c.find_table("lgLineTable", None).unwrap();
    assert_eq!(t.name_column.as_deref(), Some("lgLineName"));
    assert_eq!(t.columns.len(), 3);
}

#[test]
fn modules_in_one_file_and_one_module_in_two_files_both_work() {
    let both = format!("{}\n{}", smiv2(), smiv1());
    let c = catalogue(&[&both]);
    assert_eq!(c.modules.len(), 2);
    assert!(c.find_scalar("exTemperature", None).is_ok());
    assert!(c.find_scalar("lgLoad", None).is_ok());
}

// ------------------------------------------------------------------------- imports

#[test]
fn an_import_that_cannot_be_found_is_reported_and_only_what_depends_on_it_fails() {
    let text = "VENDOR-MIB DEFINITIONS ::= BEGIN
        IMPORTS vendorRoot FROM VENDOR-SMI
                OBJECT-TYPE, Integer32 FROM SNMPv2-SMI
                mib-2 FROM SNMPv2-SMI;
        vOk OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current
            DESCRIPTION \"fine\" ::= { mib-2 77 1 }
        vLost OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current
            DESCRIPTION \"depends on the missing module\" ::= { vendorRoot 1 }
        END";
    let c = catalogue(&[text]);
    let m = &c.modules[0];
    assert_eq!(m.missing_imports, ["VENDOR-SMI"]);
    assert_eq!(m.unresolved.len(), 1);
    assert!(
        m.unresolved[0].message.contains("VENDOR-SMI"),
        "{:?}",
        m.unresolved
    );
    assert!(c.find_scalar("vOk", None).is_ok());
    assert!(c.find_scalar("vLost", None).is_err());

    // Giving the module repairs it.
    let smi = "VENDOR-SMI DEFINITIONS ::= BEGIN
        IMPORTS enterprises FROM SNMPv2-SMI;
        vendorRoot OBJECT IDENTIFIER ::= { enterprises 4242 }
        END";
    let c = catalogue(&[text, smi]);
    assert!(
        c.find_scalar("vLost", None)
            .unwrap()
            .oid
            .starts_with("1.3.6.1.4.1.4242.1")
    );
}

#[test]
fn a_name_in_two_modules_has_to_be_told_apart() {
    let a = "A-MIB DEFINITIONS ::= BEGIN
        IMPORTS OBJECT-TYPE, Integer32, enterprises FROM SNMPv2-SMI;
        dup OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current
            DESCRIPTION \"a\" ::= { enterprises 1 }
        END";
    let b = a
        .replace("A-MIB", "B-MIB")
        .replace("enterprises 1", "enterprises 2");
    let c = catalogue(&[a, &b]);
    let e = c.find_scalar("dup", None).unwrap_err();
    assert!(e.contains("A-MIB") && e.contains("B-MIB"), "{e}");
    assert_eq!(
        c.find_scalar("dup", Some("B-MIB")).unwrap().oid,
        "1.3.6.1.4.1.2.0"
    );
}

// ------------------------------------------------------------------------- drafts

#[test]
fn a_scalar_becomes_a_custom_oid_sensor_with_name_unit_scale_and_states() {
    let c = catalogue(&[&smiv2()]);
    let sel = |n: &str| Selection::Scalar {
        name: n.into(),
        module: None,
    };
    let (made, errors) = drafts(
        &c,
        &[
            sel("exTemperature"),
            sel("exHumidity"),
            sel("exOverallState"),
            sel("exRebootCount"),
            sel("exModelName"),
        ],
    );
    assert!(errors.is_empty(), "{errors:?}");
    assert!(made.iter().all(|d| d.kind == "snmp_custom_oid"));
    assert_eq!(made[0].name, "Ex temperature");
    assert_eq!(
        made[0].params,
        json!({"oid": "1.3.6.1.4.1.99999.1.1.1.0", "name": "Ex temperature", "scale": 0.1})
    );
    assert_eq!(
        made[1].params,
        json!({"oid": "1.3.6.1.4.1.99999.1.1.2.0", "name": "Ex humidity", "unit": "%"})
    );
    assert_eq!(
        made[2].params["value_map"][2],
        json!({"value": 3, "label": "critical", "health": "down"})
    );
    assert_eq!(
        made[2].params["value_map"][3],
        json!({"value": 4, "label": "notPresent"})
    );
    assert!(made[3].notes[0].contains("counter"), "{:?}", made[3].notes);
    assert!(made[4].notes[0].contains("text"), "{:?}", made[4].notes);
    // The registry takes every one of them.
    let r = Registry::new();
    for d in &made {
        r.validate(&d.kind, &d.params)
            .unwrap_or_else(|e| panic!("{}: {e}", d.name));
    }
}

#[test]
fn a_table_row_becomes_a_custom_table_sensor_by_index_or_by_name() {
    let c = catalogue(&[&smiv2()]);
    let by_index = Selection::Table {
        table: "exProbeTable".into(),
        module: None,
        columns: vec!["exProbeValue".into(), "exProbeVoltage".into()],
        row: RowChoice::Index { index: "2".into() },
    };
    let by_name = Selection::Table {
        table: "exProbeEntry".into(),
        module: None,
        columns: vec!["exProbeValue".into()],
        row: RowChoice::Name {
            name: "intake".into(),
            name_column: None,
        },
    };
    let (made, errors) = drafts(&c, &[by_index, by_name]);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(made[0].kind, "snmp_custom_table");
    assert_eq!(made[0].name, "Ex probe: 2");
    assert_eq!(
        made[0].params,
        json!({
            "row_index": "2",
            "columns": [
                {"key": "ex_probe_value", "oid": "1.3.6.1.4.1.99999.1.10.1.3", "name": "Ex probe value", "scale": 0.1},
                {"key": "ex_probe_voltage", "oid": "1.3.6.1.4.1.99999.1.10.1.5", "name": "Ex probe voltage", "unit": "mV"}
            ]
        })
    );
    assert_eq!(made[1].params["name_column"], "1.3.6.1.4.1.99999.1.10.1.2");
    assert_eq!(made[1].params["row_name"], "intake");
    assert_eq!(made[1].name, "Ex probe: intake");
}

#[test]
fn bad_selections_are_reported_one_by_one_and_do_not_stop_the_others() {
    let c = catalogue(&[&smiv2()]);
    let (made, errors) = drafts(
        &c,
        &[
            Selection::Scalar {
                name: "nope".into(),
                module: None,
            },
            Selection::Scalar {
                name: "exHumidity".into(),
                module: None,
            },
            Selection::Table {
                table: "exProbeTable".into(),
                module: None,
                columns: vec!["exProbeMissing".into()],
                row: RowChoice::Index { index: "1".into() },
            },
            Selection::Table {
                table: "exProbeLimitTable".into(),
                module: None,
                columns: vec!["exProbeHigh".into()],
                row: RowChoice::Name {
                    name: "x".into(),
                    name_column: None,
                },
            },
            Selection::Table {
                table: "exProbeTable".into(),
                module: None,
                columns: vec!["exProbeValue".into()],
                row: RowChoice::Index {
                    index: "one".into(),
                },
            },
            Selection::Table {
                table: "exProbeTable".into(),
                module: None,
                columns: vec![],
                row: RowChoice::Index { index: "1".into() },
            },
        ],
    );
    assert_eq!(made.len(), 1);
    assert_eq!(
        errors.iter().map(|e| e.index).collect::<Vec<_>>(),
        [0, 2, 3, 4, 5]
    );
    assert!(errors[1].message.contains("no column exProbeMissing"));
    assert!(errors[2].message.contains("no text column"));
    assert!(
        errors[3].message.contains("row_index"),
        "{}",
        errors[3].message
    );
}

// ------------------------------------------------------------------------- hostile input

fn within(secs: u64, what: &str, f: impl FnOnce()) {
    let t = Instant::now();
    f();
    assert!(
        t.elapsed() < Duration::from_secs(secs),
        "{what} took {:?}",
        t.elapsed()
    );
}

const HEADER: &str =
    "H-MIB DEFINITIONS ::= BEGIN\nIMPORTS OBJECT-TYPE, Integer32, enterprises FROM SNMPv2-SMI;\n";

#[test]
fn oversized_text_is_refused_before_it_is_read() {
    let big = "a ".repeat(3 * 1024 * 1024);
    let e = parse_modules(&big, &Limits::default()).unwrap_err();
    assert!(e.message.contains("limit"), "{e}");
    // Under the byte limit but with more tokens than allowed.
    let l = Limits {
        max_module_bytes: 4 * 1024 * 1024,
        max_tokens: 1000,
        ..Limits::default()
    };
    let e = parse_modules(&"a ".repeat(5000), &l).unwrap_err();
    assert!(e.message.contains("too many tokens"), "{e}");
}

#[test]
fn texts_that_are_not_modules_are_errors_not_panics() {
    for text in [
        "",
        "   \n  ",
        "not a mib",
        "\0\0\0\0",
        "-- only a comment",
        "X DEFINITIONS",
        "X DEFINITIONS ::= BEGIN",
        "X DEFINITIONS ::= BEGIN ::= ::= ::= END",
        "X DEFINITIONS ::= BEGIN a OBJECT-TYPE END",
        "X DEFINITIONS ::= BEGIN \"unterminated END",
        "X DEFINITIONS ::= BEGIN a OBJECT IDENTIFIER ::= { } END",
        "X DEFINITIONS ::= BEGIN a OBJECT IDENTIFIER ::= { b } END",
        "\u{feff}X DEFINITIONS ::= BEGIN END",
    ] {
        let mut s = MibSet::new(Limits::default());
        let _ = s.add_text(text);
        let _ = s.catalogue(&[]);
    }
}

#[test]
fn deep_nesting_and_long_names_are_stopped() {
    let deep = format!(
        "{HEADER} a OBJECT-TYPE SYNTAX Integer32 {} MAX-ACCESS read-only STATUS current ::= {{ enterprises 1 }} END",
        "(".repeat(100_000)
    );
    within(5, "deep parentheses", || {
        let mut s = MibSet::new(Limits::default());
        s.add_text(&deep).unwrap();
        let c = s.catalogue(&[]);
        assert!(!c.modules[0].diagnostics.is_empty());
        assert!(c.scalars.is_empty());
    });
    let long = format!(
        "{HEADER} {} OBJECT IDENTIFIER ::= {{ enterprises 1 }} END",
        "n".repeat(10_000)
    );
    assert!(MibSet::new(Limits::default()).add_text(&long).is_err());
    let braces = format!(
        "{HEADER} a OBJECT IDENTIFIER ::= {} END",
        "{".repeat(200_000)
    );
    within(5, "deep braces", || {
        let mut s = MibSet::new(Limits::default());
        let _ = s.add_text(&braces);
    });
}

#[test]
fn circular_and_endless_chains_end_with_an_explanation() {
    let cyc = format!(
        "{HEADER} a OBJECT IDENTIFIER ::= {{ b 1 }}\n b OBJECT IDENTIFIER ::= {{ c 1 }}\n c OBJECT IDENTIFIER ::= {{ a 1 }}
         s OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current ::= {{ a 1 }} END"
    );
    let c = catalogue(&[&cyc]);
    assert_eq!(c.scalars.len(), 0);
    assert!(
        c.modules[0].unresolved[0].message.contains("itself"),
        "{:?}",
        c.modules[0].unresolved
    );

    // A chain longer than the limit, in definition order reversed so each needs the next.
    let mut text = String::from(HEADER);
    for i in 0..5000 {
        text.push_str(&format!("n{i} OBJECT IDENTIFIER ::= {{ n{} 1 }}\n", i + 1));
    }
    text.push_str("n5000 OBJECT IDENTIFIER ::= { enterprises 1 }\n");
    text.push_str(
        "s OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current ::= { n0 1 }\nEND",
    );
    within(10, "a long chain", || {
        let c = catalogue(&[&text]);
        assert!(c.scalars.is_empty());
        assert!(
            c.modules[0]
                .unresolved
                .iter()
                .any(|u| u.message.contains("too long")),
            "{:?}",
            c.modules[0].unresolved
        );
    });
}

#[test]
fn huge_enumerations_and_arc_values_are_bounded() {
    let mut e = String::new();
    for i in 0..100_000 {
        e.push_str(&format!("s{i}({i}),"));
    }
    let text = format!(
        "{HEADER} a OBJECT-TYPE SYNTAX INTEGER {{ {e} last(1) }} MAX-ACCESS read-only STATUS current ::= {{ enterprises 1 }} END"
    );
    within(10, "a huge enumeration", || {
        let c = catalogue(&[&text]);
        assert_eq!(c.scalars[0].states.len(), Limits::default().max_enums);
    });
    let big_arc = format!(
        "{HEADER} a OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current ::= {{ enterprises 99999999999999999999 }} END"
    );
    let c = catalogue(&[&big_arc]);
    assert!(c.scalars.is_empty());
    let many_arcs = format!(
        "{HEADER} a OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current ::= {{ enterprises {} }} END",
        "1 ".repeat(1000)
    );
    let c = catalogue(&[&many_arcs]);
    assert!(c.scalars.is_empty());
}

#[test]
fn too_many_modules_and_too_many_bytes_are_refused() {
    let mut s = MibSet::new(Limits::default());
    let module = |i: usize| format!("M{i}-MIB DEFINITIONS ::= BEGIN END\n");
    let many: String = (0..Limits::default().max_modules_per_text + 1)
        .map(module)
        .collect();
    assert!(s.add_text(&many).is_err());
    for i in 0..Limits::default().max_modules {
        s.add_text(&module(i)).unwrap();
    }
    assert!(s.add_text(&module(999)).is_err());

    let mut s = MibSet::new(Limits {
        max_total_bytes: 1000,
        ..Limits::default()
    });
    assert!(s.add_text(&smiv2()).is_err());
}

#[test]
fn a_fault_in_one_definition_leaves_the_rest_readable() {
    let text = format!(
        "{HEADER}
        good1 OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current ::= {{ enterprises 1 }}
        broken OBJECT-TYPE SYNTAX MAX-ACCESS ??? ::= {{ enterprises 2 }}
        broken2 OBJECT-TYPE SYNTAX Integer32 BOGUS-CLAUSE 1 ::= {{ enterprises 3 }}
        good2 OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current ::= {{ enterprises 4 }}
        END"
    );
    let c = catalogue(&[&text]);
    let names: Vec<_> = c.scalars.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["good1", "good2"]);
    assert!(
        c.modules[0].diagnostics.len() >= 2,
        "{:?}",
        c.modules[0].diagnostics
    );
    assert!(c.modules[0].diagnostics.iter().all(|d| d.line > 0));
}

// ------------------------------------------------------------------------- fuzzing

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const TOKENS: &[&str] = &[
    "::=",
    "{",
    "}",
    "(",
    ")",
    "[",
    "]",
    ",",
    ";",
    "|",
    "..",
    ".",
    "--",
    "\"",
    "'",
    "OBJECT-TYPE",
    "OBJECT IDENTIFIER",
    "SYNTAX",
    "INTEGER",
    "SEQUENCE OF",
    "SEQUENCE",
    "INDEX",
    "AUGMENTS",
    "TEXTUAL-CONVENTION",
    "MACRO",
    "BEGIN",
    "END",
    "IMPORTS",
    "FROM",
    "EXPORTS",
    "DEFINITIONS",
    "MAX-ACCESS",
    "read-only",
    "UNITS",
    "STATUS",
    "DESCRIPTION",
    "DEFVAL",
    "-1",
    "4294967296",
    "enterprises",
    "iso",
    "x",
    "TRAP-TYPE",
    "IMPLIED",
    "BITS",
    "OCTET STRING",
    "SIZE",
];

fn mutate(src: &[u8], rng: &mut Rng) -> String {
    let mut b = src.to_vec();
    for _ in 0..1 + rng.below(6) {
        if b.is_empty() {
            break;
        }
        match rng.below(6) {
            0 => {
                let n = rng.below(b.len());
                b.truncate(n);
            }
            1 => {
                let a = rng.below(b.len());
                let n = rng.below(200).min(b.len() - a);
                b.drain(a..a + n);
            }
            2 => {
                let a = rng.below(b.len());
                let n = rng.below(300).min(b.len() - a);
                let piece = b[a..a + n].to_vec();
                let at = rng.below(b.len());
                b.splice(at..at, piece);
            }
            3 => {
                for _ in 0..1 + rng.below(8) {
                    let i = rng.below(b.len());
                    b[i] = b" ,;{}()\"'-:|.xX9\n"[rng.below(17)];
                }
            }
            4 => {
                let at = rng.below(b.len());
                let t = TOKENS[rng.below(TOKENS.len())];
                b.splice(at..at, format!(" {t} ").into_bytes());
            }
            _ => {
                let i = rng.below(b.len());
                b[i] = rng.next() as u8;
            }
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

#[test]
fn mutated_modules_never_panic_or_stall() {
    let sources = [smiv2(), smiv1()];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let start = Instant::now();
    let (mut refused, mut read) = (0, 0);
    for round in 0..1500 {
        let src = &sources[round % sources.len()];
        let text = mutate(src.as_bytes(), &mut rng);
        let mut s = MibSet::new(Limits::default());
        match s.add_text(&text) {
            Ok(_) => {
                read += 1;
                let c = s.catalogue(&[]);
                // Whatever came out must still make valid sensors.
                let sels: Vec<Selection> = c
                    .scalars
                    .iter()
                    .take(20)
                    .map(|x| Selection::Scalar {
                        name: x.name.clone(),
                        module: Some(x.module.clone()),
                    })
                    .collect();
                let (_, errors) = drafts(&c, &sels);
                for e in errors {
                    assert!(!e.message.is_empty());
                }
            }
            Err(_) => refused += 1,
        }
    }
    assert!(
        start.elapsed() < Duration::from_secs(120),
        "{:?}",
        start.elapsed()
    );
    assert!(
        read > 100 && refused > 100,
        "read {read}, refused {refused}"
    );
}

#[test]
fn random_token_soup_never_panics() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    for _ in 0..1500 {
        let mut text = String::from("S-MIB DEFINITIONS ::= BEGIN\n");
        for _ in 0..rng.below(120) {
            text.push_str(TOKENS[rng.below(TOKENS.len())]);
            text.push(if rng.below(4) == 0 { '\n' } else { ' ' });
            if rng.below(5) == 0 {
                text.push_str(&format!("n{} ", rng.below(30)));
            }
        }
        text.push_str(" END");
        let mut s = MibSet::new(Limits::default());
        if s.add_text(&text).is_ok() {
            let c = s.catalogue(&[]);
            let _ = drafts(&c, &[]);
        }
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    for _ in 0..500 {
        let len = rng.below(2000);
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let mut s = MibSet::new(Limits::default());
        let _ = s.add_text(&text);
        let _ = s.catalogue(&[]);
    }
}

// ------------------------------------------------------------------------- a real corpus

/// Reads every file under a directory of MIBs (the MIB folder of a LibreNMS checkout is a
/// good one) and checks that none of them panics or stalls the reader, and that most read.
/// Set `PROBEWARD_TEST_MIB_CORPUS` to run it.
#[test]
fn a_corpus_of_real_mibs_reads() {
    let Ok(dir) = std::env::var("PROBEWARD_TEST_MIB_CORPUS") else {
        println!("a_corpus_of_real_mibs_reads: PROBEWARD_TEST_MIB_CORPUS not set, not run");
        return;
    };
    let mut files = Vec::new();
    let mut stack = vec![std::path::PathBuf::from(dir)];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push(p);
            }
        }
    }
    files.sort();
    let (mut ok, mut refused, mut with_faults) = (0usize, 0usize, 0usize);
    let (mut scalars, mut tables) = (0usize, 0usize);
    let mut refusals = Vec::new();
    let start = Instant::now();
    for f in &files {
        let Ok(bytes) = std::fs::read(f) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut s = MibSet::new(Limits::default());
        match s.add_text(&text) {
            Ok(_) => {
                ok += 1;
                let c = s.catalogue(&[]);
                scalars += c.scalars.len();
                tables += c.tables.len();
                if c.modules.iter().any(|m| !m.diagnostics.is_empty()) {
                    with_faults += 1;
                }
            }
            Err(e) => {
                refused += 1;
                refusals.push(format!("{}: {e}", f.display()));
            }
        }
    }
    println!(
        "{} files in {:?}: {ok} read ({with_faults} with faults), {refused} refused; {scalars} scalars, {tables} tables",
        files.len(),
        start.elapsed()
    );
    for r in refusals.iter().take(30) {
        println!("  refused {r}");
    }
    assert!(
        ok * 10 >= files.len() * 8,
        "fewer than 80% of the files read"
    );
}
