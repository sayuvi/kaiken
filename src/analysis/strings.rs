use crate::report::FoundString;

fn printable(byte: u8) -> bool {
    byte.is_ascii_graphic() || byte == b' '
}

pub fn strings(data: &[u8], min_len: usize) -> Vec<FoundString> {
    let mut found = Vec::new();
    scan(data, 1, min_len, &mut found);
    scan(data, 2, min_len, &mut found);
    found.sort_by_key(|s| s.offset);
    found
}

fn scan(data: &[u8], width: usize, min_len: usize, found: &mut Vec<FoundString>) {
    let is_char = |i: usize| match data.get(i..i + width) {
        Some([c]) => printable(*c),
        Some([c, 0]) => printable(*c),
        _ => false,
    };

    let mut i = 0;
    while i < data.len() {
        let start = i;
        while is_char(i) {
            i += width;
        }
        if (i - start) / width >= min_len {
            found.push(FoundString {
                offset: start,
                value: data[start..i]
                    .iter()
                    .step_by(width)
                    .map(|&b| char::from(b))
                    .collect(),
            });
        }
        if i == start {
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::strings;

    #[test]
    fn finds_ascii_and_utf16() {
        let data = b"\x01hello\x02\x00w\0i\0d\0e\0";
        let values: Vec<_> = strings(data, 4).into_iter().map(|s| s.value).collect();
        assert_eq!(values, ["hello", "wide"]);
    }
}
