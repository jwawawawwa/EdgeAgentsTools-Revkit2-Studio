//! Direct calls are grouped by their destination. A register or memory operand
//! alone does not identify a function, so each indirect call keeps its own site.
use crate::decompile::ParsedInsn;
use crate::project::ProjectDb;
use edgetools_revkit2_rs::json::JsonValue;
use std::collections::BTreeMap;

#[derive(Default)]
struct Edge {
    target: String,
    label: String,
    sites: Vec<String>,
}

fn edges(insns: &[ParsedInsn], project: &ProjectDb) -> Vec<Edge> {
    let mut groups = BTreeMap::new();
    let mut out: Vec<Edge> = Vec::new();
    for ins in insns.iter().filter(|i| i.is_call) {
        let op = ins.ops.trim();
        let target = op
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .map(|v| format!("0x{v:x}"))
            .unwrap_or_default();
        let key = if target.is_empty() {
            format!("@{}", ins.va_str)
        } else {
            target.clone()
        };
        let idx = *groups.entry(key).or_insert_with(|| {
            let symbol = ins.comment.split(',').next().unwrap_or("").trim();
            let label = project
                .resolve_rename(op)
                .or_else(|| project.resolve_rename(symbol))
                .unwrap_or(if symbol.is_empty() { op } else { symbol });
            out.push(Edge {
                target,
                label: label.to_string(),
                sites: vec![],
            });
            out.len() - 1
        });
        out[idx].sites.push(ins.va_str.clone());
    }
    out
}

pub fn calls_json(insns: &[ParsedInsn], project: &ProjectDb) -> JsonValue {
    JsonValue::Array(
        edges(insns, project)
            .into_iter()
            .map(|e| {
                JsonValue::obj(vec![
                    ("target", JsonValue::str_val(e.target)),
                    ("label", JsonValue::str_val(e.label)),
                    (
                        "sites",
                        JsonValue::Array(e.sites.into_iter().map(JsonValue::str_val).collect()),
                    ),
                ])
            })
            .collect(),
    )
}

#[test]
fn preserve_sites_and_do_not_follow_memory_as_code() {
    let lines = [
        "0x10: call 0x50 ; check",
        "0x15: call rax",
        "0x17: call 0x50 ; check",
        "0x20: call [0x50]",
        "0x26: call rax",
        "0x28: jmp 0x50",
    ]
    .map(String::from);
    let graph = edges(
        &crate::decompile::parse_disasm_lines(&lines),
        &ProjectDb::new("abc", "x"),
    );
    assert_eq!(graph.len(), 4);
    assert_eq!(graph[0].label, "check");
    assert_eq!(graph[0].sites, ["0x10", "0x17"]);
    assert!(graph[1..].iter().all(|edge| edge.target.is_empty()));
}
