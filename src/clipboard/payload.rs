use crate::error::{Error, Result};
use zeroize::Zeroizing;

use super::{normalize, validate};

pub const MAX_CLIPBOARD: usize = 16 * 1024 * 1024;
pub type Snapshot = (u64, Option<Payload>);

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Format {
    Text = b'T',
    Html = b'H',
    Rtf = b'R',
    Png = b'P',
}

impl Format {
    pub const ALL: [Self; 4] = [Self::Text, Self::Html, Self::Rtf, Self::Png];
}

#[derive(Default, Eq, PartialEq)]
pub struct Payload(Vec<(Format, Zeroizing<Vec<u8>>)>);

impl Payload {
    pub fn insert(&mut self, format: Format, mut data: Zeroizing<Vec<u8>>) -> Result<()> {
        if self.get(format).is_some() || self.len() + data.len() > MAX_CLIPBOARD {
            return Err(invalid());
        }
        match format {
            Format::Text => {
                let text = std::str::from_utf8(&data).map_err(|_| invalid())?;
                validate(text, true)?;
                data = Zeroizing::new(normalize(text).into_bytes());
            }
            Format::Html => {
                std::str::from_utf8(&data).map_err(|_| invalid())?;
            }
            Format::Rtf if !data.starts_with(br"{\rtf") => return Err(invalid()),
            Format::Png => {
                if !data.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR") || data.len() < 33 {
                    return Err(invalid());
                }
                let width = u32::from_be_bytes(data[16..20].try_into().unwrap());
                let height = u32::from_be_bytes(data[20..24].try_into().unwrap());
                if width == 0
                    || height == 0
                    || u64::from(width) * u64::from(height) > 32 * 1024 * 1024
                {
                    return Err(invalid());
                }
            }
            _ => {}
        }
        self.0.push((format, data));
        self.0.sort_by_key(|(format, _)| *format as u8);
        Ok(())
    }

    pub fn get(&self, format: Format) -> Option<&[u8]> {
        self.iter()
            .find_map(|(kind, data)| (kind == format).then_some(data))
    }

    pub fn iter(&self) -> impl Iterator<Item = (Format, &[u8])> {
        self.0
            .iter()
            .map(|(format, data)| (*format, data.as_slice()))
    }

    pub fn len(&self) -> usize {
        self.iter().map(|(_, data)| data.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Use the same binary frames as a Mac snapshot, with a part count in
    /// place of the revision so EOF between two frames cannot commit a prefix.
    pub fn encode_write(&self) -> Zeroizing<Vec<u8>> {
        let capacity = 2 + self.0.len() * 10 + self.len();
        let mut wire = Zeroizing::new(Vec::with_capacity(capacity));
        wire.extend_from_slice(&[b'0' + self.0.len() as u8, b'\n']);
        for (format, data) in self.iter() {
            wire.push(format as u8);
            wire.extend_from_slice(format!("{:08}\n", data.len()).as_bytes());
            wire.extend_from_slice(data);
        }
        wire
    }
}

fn invalid() -> Error {
    Error::Clipboard("Invalid or oversized clipboard data".into())
}

pub fn parse_snapshot(output: &[u8]) -> Result<Snapshot> {
    let mut lines = output.splitn(2, |byte| *byte == b'\n');
    let revision = lines.next().ok_or_else(invalid)?;
    let mut remaining = lines.next().ok_or_else(invalid)?;
    let revision = std::str::from_utf8(revision)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid)?;
    if remaining.len() > MAX_CLIPBOARD + 40 {
        return Err(invalid());
    }
    let mut payload = Payload::default();
    while !remaining.is_empty() {
        let (header, rest) = remaining.split_at_checked(10).ok_or_else(invalid)?;
        let format = Format::ALL
            .into_iter()
            .find(|format| *format as u8 == header[0])
            .ok_or_else(invalid)?;
        if header[9] != b'\n' || !header[1..9].iter().all(u8::is_ascii_digit) {
            return Err(invalid());
        }
        let length = std::str::from_utf8(&header[1..9])
            .unwrap()
            .parse::<usize>()
            .map_err(|_| invalid())?;
        let (data, tail) = rest.split_at_checked(length).ok_or_else(invalid)?;
        payload.insert(format, Zeroizing::new(data.to_vec()))?;
        remaining = tail;
    }
    Ok((revision, (!payload.is_empty()).then_some(payload)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_frames_preserve_binary_formats_and_distinguish_empty_text() {
        let mut payload = Payload::default();
        payload
            .insert(Format::Text, Zeroizing::new(Vec::new()))
            .unwrap();
        payload
            .insert(Format::Rtf, Zeroizing::new(br"{\rtf1 rich}".to_vec()))
            .unwrap();
        payload
            .insert(
                Format::Html,
                Zeroizing::new("<b>café</b>".as_bytes().to_vec()),
            )
            .unwrap();
        let mut wire = b"42\n".to_vec();
        for (format, data) in payload.iter() {
            wire.extend_from_slice(
                format!("{}{:08}\n", format as u8 as char, data.len()).as_bytes(),
            );
            wire.extend_from_slice(data);
        }
        let (revision, parsed) = parse_snapshot(&wire).unwrap();
        assert_eq!(revision, 42);
        assert!(parsed.as_ref() == Some(&payload));
        assert!(parse_snapshot(b"42\n").unwrap().1.is_none());
        for bad in [
            b"42\nX00000000\n".as_slice(),
            b"42\nT00000002\nx",
            b"42\nT00000000\nT00000000\n",
            b"42\nP00000001\nx",
        ] {
            assert!(parse_snapshot(bad).is_err());
        }
    }

    #[test]
    fn clipboard_write_counts_binary_frames_including_empty_text() {
        let mut payload = Payload::default();
        payload
            .insert(Format::Text, Zeroizing::new(Vec::new()))
            .unwrap();
        let rtf = b"{\\rtf1 \x00\xff\nT00000000\n}";
        payload
            .insert(Format::Rtf, Zeroizing::new(rtf.to_vec()))
            .unwrap();
        let wire = payload.encode_write();
        assert!(wire.starts_with(b"2\nR"));
        assert!(wire.ends_with(b"T00000000\n"));
        let (count, decoded) = parse_snapshot(&wire).unwrap();
        assert_eq!(count, 2);
        assert!(decoded.as_ref() == Some(&payload));
    }
}
