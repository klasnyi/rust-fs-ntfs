//! Names as a Mac gives them and as a disk of Windows keeps them.
//!
//! Windows does not take some characters. macOS writes others in their place, and shows the real
//! ones again; its own NTFS driver does the same (seen 24.12.2026).

const PAIRS: [(char, char); 9] = [
    ('"', '\u{F020}'),
    ('*', '\u{F021}'),
    (':', '\u{F022}'),
    ('<', '\u{F023}'),
    ('>', '\u{F024}'),
    ('?', '\u{F025}'),
    ('\\', '\u{F026}'),
    ('|', '\u{F027}'),
    ('\u{F8FF}', '\u{F02A}'),
];
/// Windows drops these at the end of a name.
const LAST: [(char, char); 2] = [(' ', '\u{F028}'), ('.', '\u{F029}')];
const CONTROL: u32 = 0xF000;

pub fn to_disk(name: &str) -> String {
    if name == "." || name == ".." {
        return name.into();
    }
    let change = |c: char| match c {
        '\u{1}'..='\u{1F}' => char::from_u32(CONTROL + c as u32).expect("a private character"),
        _ => PAIRS.iter().find(|p| p.0 == c).map_or(c, |p| p.1),
    };
    let mut new: String = name.chars().map(change).collect();
    if let Some(p) = LAST.iter().find(|p| new.ends_with(p.0)) {
        new.pop();
        new.push(p.1);
    }
    new
}

pub fn from_disk(name: &str) -> String {
    let change = |c: char| match c {
        '\u{F001}'..='\u{F01F}' => char::from_u32(c as u32 - CONTROL).expect("a control character"),
        _ => PAIRS.iter().find(|p| p.1 == c).map_or(c, |p| p.0),
    };
    let mut new: String = name.chars().map(change).collect();
    if let Some(p) = LAST.iter().find(|p| new.ends_with(p.1)) {
        new.pop();
        new.push(p.0);
    }
    new
}
