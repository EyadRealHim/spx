//! Reading and writing the records returned by `NtQueryDirectoryFile`.
//! Every record starts with a `u32` offset to the next one.

/// `(offset of FileNameLength, offset of FileName)` for an information class.
pub fn layout(class: u32) -> Option<(usize, usize)> {
    Some(match class {
        1 => (60, 64),   // FileDirectoryInformation
        2 => (60, 68),   // FileFullDirectoryInformation
        3 => (60, 94),   // FileBothDirectoryInformation
        12 => (8, 12),   // FileNamesInformation
        37 => (60, 104), // FileIdBothDirectoryInformation
        38 => (60, 80),  // FileIdFullDirectoryInformation
        60 => (60, 88),  // FileIdExtdDirectoryInformation
        63 => (60, 114), // FileIdExtdBothDirectoryInformation
        _ => return None,
    })
}

fn read_u32(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

/// One directory entry, kept as the raw bytes the file system produced.
#[derive(Debug, Clone)]
pub struct Record {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// Split a filled buffer into records.
pub fn parse(buf: &[u8], class: u32) -> Vec<Record> {
    let mut out = Vec::new();
    let Some((len_at, name_at)) = layout(class) else { return out };
    let mut start = 0;
    while let Some(rec) = buf.get(start..) {
        let Some(next) = read_u32(rec, 0) else { break };
        let Some(len) = read_u32(rec, len_at) else { break };
        let Some(raw) = rec.get(name_at..name_at + len) else { break };
        let wide: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        out.push(Record { name: String::from_utf16_lossy(&wide), bytes: rec[..name_at + len].to_vec() });
        if next == 0 {
            break;
        }
        start += next;
    }
    out
}

/// Copy as many records as fit into `out`, 8-byte aligned and linked together.
/// Returns `(records used, bytes written)`.
pub fn pack(records: &[Record], out: &mut [u8], single: bool) -> (usize, usize) {
    let (mut used, mut end, mut prev) = (0, 0usize, None::<usize>);
    for r in records {
        let start = (end + 7) & !7;
        let Some(slot) = out.get_mut(start..start + r.bytes.len()) else { break };
        slot.copy_from_slice(&r.bytes);
        slot[..4].copy_from_slice(&0u32.to_le_bytes());
        if let Some(p) = prev {
            out[p..p + 4].copy_from_slice(&((start - p) as u32).to_le_bytes());
        }
        prev = Some(start);
        end = start + r.bytes.len();
        used += 1;
        if single {
            break;
        }
    }
    (used, end)
}

/// Merge the box's entries over the real ones. `hidden` says whether a real
/// entry has been deleted inside the box.
pub fn merge(boxed: Vec<Record>, real: Vec<Record>, hidden: impl Fn(&str) -> bool) -> Vec<Record> {
    let mut map = std::collections::BTreeMap::new();
    // "." and ".." sort first, then names case-insensitively as NTFS does.
    let key = |n: &str| (n != "." && n != "..", n.to_uppercase());
    for r in real {
        if r.name == "." || r.name == ".." || !hidden(&r.name) {
            map.insert(key(&r.name), r);
        }
    }
    for r in boxed {
        map.insert(key(&r.name), r);
    }
    map.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str) -> Record {
        let (len_at, name_at) = layout(12).unwrap();
        let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut bytes = vec![0; name_at];
        bytes[len_at..len_at + 4].copy_from_slice(&(wide.len() as u32).to_le_bytes());
        bytes.extend(wide);
        Record { name: name.into(), bytes }
    }

    fn names(r: &[Record]) -> Vec<&str> {
        r.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn pack_then_parse() {
        let all = [rec("a"), rec("bbbbb"), rec("c")];
        let mut buf = [0u8; 256];
        let (used, len) = pack(&all, &mut buf, false);
        assert_eq!(used, 3);
        assert_eq!(names(&parse(&buf[..len], 12)), ["a", "bbbbb", "c"]);
        assert_eq!(pack(&all, &mut buf, true).0, 1);
        assert_eq!(pack(&all, &mut [0u8; 4], false), (0, 0));
    }

    #[test]
    fn box_wins_and_deleted_entries_disappear() {
        let merged =
            merge(vec![rec("B"), rec("new")], vec![rec("."), rec("b"), rec("gone")], |n| n == "gone");
        assert_eq!(names(&merged), [".", "B", "new"]);
    }

    #[test]
    fn supports_all_expected_information_classes() {
        for class in [1u32, 2, 3, 12, 37, 38, 60, 63] {
            let (len_at, name_at) = layout(class).expect("class should have layout");
            assert!(name_at >= len_at + 4, "class {class}: name must follow length");
        }
        assert_eq!(layout(999), None);
    }

    #[test]
    fn pack_respects_alignment_and_exact_boundary() {
        let items = [rec("a"), rec("bb"), rec("ccc")];
        let mut buf = [0u8; 256];
        let (used, total) = pack(&items, &mut buf, false);
        assert_eq!(used, 3);
        let parsed = parse(&buf[..total], 12);
        assert_eq!(names(&parsed), ["a", "bb", "ccc"]);
        // Verify a buffer 1 byte smaller than total drops the last entry.
        let (used_tight, _) = pack(&items, &mut buf[..total - 1], false);
        assert_eq!(used_tight, 2);
        // Verify exact total fits all 3.
        let (used_exact, _) = pack(&items, &mut buf[..total], false);
        assert_eq!(used_exact, 3);
    }

    #[test]
    fn merge_keeps_dots_even_if_hidden_and_prefers_box_case() {
        let merged = merge(
            vec![rec("Alpha.TXT")],
            vec![rec("."), rec(".."), rec("alpha.txt"), rec("gone.txt")],
            |_| true,
        );
        assert_eq!(names(&merged), [".", "..", "Alpha.TXT"]);
        assert!(merge(vec![], vec![], |_| false).is_empty());
    }
}
