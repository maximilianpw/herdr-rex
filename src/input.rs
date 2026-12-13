use anyhow::{Result, bail};

#[derive(Clone, Copy)]
pub enum DetachKey {
    None,
    Plain(u8),
    Ctrl(u8),
}

impl DetachKey {
    pub fn raw(self) -> Option<u8> {
        match self {
            Self::None => None,
            Self::Plain(byte) => Some(byte),
            Self::Ctrl(byte) => Some(byte & 31),
        }
    }
}

pub fn detach_key(key: &str) -> Result<DetachKey, String> {
    match key.as_bytes() {
        b"none" => Ok(DetachKey::None),
        [byte] if byte.is_ascii() => Ok(DetachKey::Plain(*byte)),
        [prefix @ .., byte]
            if prefix.eq_ignore_ascii_case(b"ctrl-")
                && (b'@'..=b'_').contains(&byte.to_ascii_uppercase()) =>
        {
            Ok(DetachKey::Ctrl(byte.to_ascii_lowercase()))
        }
        _ => Err("expected none, one ASCII character or ctrl-KEY (e.g. ctrl-])".into()),
    }
}

enum KeyAction {
    Forward,
    Drop,
    Detach,
}

fn match_csi(params: &str, final_byte: u8, key: DetachKey) -> KeyAction {
    use KeyAction::*;
    let (code, modifier) = match key {
        DetachKey::None => return Forward,
        DetachKey::Plain(byte) => (byte, "1"),
        DetachKey::Ctrl(byte) => (byte, "5"),
    };
    let mut fields = params.split(';');
    let first = fields.next().unwrap();
    let second = fields.next().unwrap_or_default();
    let third = fields.next();
    if fields.next().is_some()
        || !params
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b':' | b';'))
    {
        return Forward;
    }
    let (base, mods, event) = match final_byte {
        b'u' => {
            let base = first.split(':').next().unwrap();
            let (mods, event) = second.split_once(':').unwrap_or((second, "1"));
            (base, mods, event)
        }
        b'~' if first == "27" => (third.unwrap_or_default(), second, "1"),
        _ => return Forward,
    };
    let mods = if mods.is_empty() { "1" } else { mods };
    if base.parse::<u8>() != Ok(code) || mods != modifier {
        return Forward;
    }
    match event {
        "1" => Detach,
        "2" | "3" => Drop,
        _ => Forward,
    }
}

#[derive(Default)]
pub struct Input {
    pub text: String,
    pub user_input: bool,
    pub detach: bool,
}

fn terminal_report(params: &str, final_byte: u8) -> bool {
    match final_byte {
        b'R' => params.contains(';'),
        b'c' => params.starts_with(['?', '>']),
        b'I' | b'O' => params.is_empty(),
        b'u' => params.starts_with('?'),
        b'y' => params.ends_with('$'),
        b't' | b'n' => true,
        _ => false,
    }
}

pub fn filter_input(input: &mut Vec<u8>, key: DetachKey) -> Result<Input> {
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) if error.error_len().is_none() => {
            std::str::from_utf8(&input[..error.valid_up_to()])?
        }
        Err(_) => bail!("Rex terminal.write requires UTF-8 input"),
    };
    let mut output = Input::default();
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        let can_buffer = text.len() == input.len() && rest.len() < 8192;
        if rest == "\x1b" && can_buffer {
            break;
        }
        // OSC, DCS and APC replies end in ST; OSC also accepts BEL.
        if let [0x1b, kind @ (b']' | b'P' | b'_'), ..] = rest.as_bytes() {
            let body = &rest[2..];
            let end = body.find(char::is_control).unwrap_or(body.len());
            let length = match &body.as_bytes()[end..] {
                [0x1b, b'\\', ..] => 2,
                [0x07, ..] if *kind == b']' => 1,
                [] | [0x1b] if can_buffer => break,
                _ => 0,
            };
            if length != 0 {
                let (reply, tail) = rest.split_at(2 + end + length);
                output.text.push_str(reply);
                rest = tail;
                continue;
            }
        }
        if let Some(body) = rest.strip_prefix("\x1b[") {
            let end = body
                .bytes()
                .take_while(|byte| (0x20..=0x3f).contains(byte))
                .count();
            if end == body.len() && can_buffer {
                break;
            }
            if let Some(&final_byte @ 0x40..=0x7e) = body.as_bytes().get(end) {
                let (sequence, tail) = rest.split_at(end + 3);
                match match_csi(&body[..end], final_byte, key) {
                    KeyAction::Detach => {
                        output.detach = true;
                        break;
                    }
                    KeyAction::Drop => (),
                    KeyAction::Forward => {
                        output.text.push_str(sequence);
                        output.user_input |= !terminal_report(&body[..end], final_byte);
                    }
                }
                rest = tail;
                continue;
            }
        }
        if Some(character) == key.raw().map(char::from) {
            output.detach = true;
            break;
        }
        output.user_input = true;
        output.text.push(character);
        rest = &rest[character.len_utf8()..];
    }
    input.drain(..text.len() - rest.len());
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Args, Attach, Command};
    use clap::Parser;

    fn attach_args(args: &[&str]) -> Attach {
        let parsed = Args::parse_from(
            ["herdr-rex", "attach"]
                .into_iter()
                .chain(args.iter().copied()),
        );
        let Command::Attach(args) = parsed.command else {
            unreachable!()
        };
        args
    }

    #[test]
    fn default_and_custom_detach_keys() {
        assert_eq!(attach_args(&[]).detach_key.raw(), Some(29));
        assert_eq!(detach_key("Ctrl-a").unwrap().raw(), Some(1));
        assert_eq!(detach_key("!").unwrap().raw(), Some(33));
        assert!(detach_key("ctrl-xyz").is_err());
    }

    fn check_splits(key: &str, input: &str, expected: &str, detach: bool) {
        let key = attach_args(&["--detach-key", key]).detach_key;
        for split in 0..=input.len() {
            let mut pending = Vec::new();
            let mut output = String::new();
            let mut detached = false;
            let (left, right) = input.as_bytes().split_at(split);
            for chunk in [left, right] {
                pending.extend_from_slice(chunk);
                let forwarded = filter_input(&mut pending, key).unwrap();
                output.push_str(&forwarded.text);
                if forwarded.detach {
                    detached = true;
                    break;
                }
            }
            assert_eq!(
                (output.as_str(), detached),
                (expected, detach),
                "{input:?} at {split}"
            );
            assert!(detached || pending.is_empty());
        }
    }

    #[test]
    fn terminal_replies_do_not_count_as_user_input() {
        let key = detach_key("ctrl-]").unwrap();
        let reports = b"\x1b[5;1R\x1b[?62;22c\x1b[I\
            \x1b]11;rgb:0000/0000/0000\x1b\\\x1b]10;rgb:ffff/ffff/ffff\x07\
            \x1bP>|terminal(1.0)\x1b\\\x1b_Gi=1;OK\x1b\\";
        for split in 0..=reports.len() {
            let mut pending = reports[..split].to_vec();
            let first = filter_input(&mut pending, key).unwrap();
            pending.extend_from_slice(&reports[split..]);
            let second = filter_input(&mut pending, key).unwrap();
            assert!(!first.user_input && !second.user_input, "split at {split}");
            assert_eq!((first.text + &second.text).as_bytes(), reports);
        }
        let mut mixed = reports.to_vec();
        mixed.extend_from_slice(b"\x1b[A");
        assert!(filter_input(&mut mixed, key).unwrap().user_input);
    }

    #[test]
    fn detach_presses_at_every_split() {
        for press in [
            "\x1d",
            "\x1b[93;5u",
            "\x1b[93;5:1u",
            "\x1b[93:93;5u",
            "\x1b[93::93;5;93:94u",
            "\x1b[27;5;93~",
        ] {
            check_splits("ctrl-]", &format!("é{press}after"), "é", true);
            check_splits("none", press, press, false);
        }
        check_splits("Ctrl-X", "\x1b[120;5u", "", true);
        check_splits("!", "\x1b[33u", "", true);
        check_splits("!", "\x1b[33;1u", "", true);
        check_splits("!", "\x1b[27;1;33~", "", true);
    }

    #[test]
    fn only_detach_repeats_and_releases_are_dropped() {
        check_splits("ctrl-]", "a\x1b[93;5:2ub\x1b[93;5:3uc", "abc", false);
        for sequence in [
            "\x1b[97;5u",
            "\x1b[93;1u",
            "\x1b[93;5:4u",
            "\x1b[27;5;97~",
            "\x1b[A",
            "\x1bé",
        ] {
            check_splits("ctrl-]", sequence, sequence, false);
        }
        check_splits("u", "\x1b[97;5u", "\x1b[97;5u", false);
    }
}
