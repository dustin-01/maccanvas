use super::{Format, MAX_CLIPBOARD, MAX_TEXT, Payload, normalize, validate};
use crate::{
    error::{Error, Result},
    macos::*,
};
use zeroize::Zeroizing;

pub fn sequence() -> u32 {
    unsafe { mc_clip_sequence() }
}
pub fn foreground(_: isize) -> bool {
    unsafe { mc_foreground() }
}
pub fn read_snapshot(_: isize) -> Result<Option<(u32, Zeroizing<String>)>> {
    let mut bytes = Zeroizing::new(vec![0u8; MAX_TEXT]);
    let mut count = 0;
    let len = unsafe { mc_clip_read(bytes.as_mut_ptr(), bytes.len(), &mut count) };
    if len == -1 {
        return Ok(None);
    }
    let len = usize::try_from(len)
        .map_err(|_| Error::Clipboard("Clipboard text exceeds the size limit".into()))?;
    let text =
        std::str::from_utf8(&bytes[..len]).map_err(|_| Error::Clipboard("Invalid UTF-8".into()))?;
    let text = Zeroizing::new(normalize(text));
    validate(&text, true)?;
    Ok(Some((count, text)))
}
pub fn read(owner: isize) -> Result<Option<Zeroizing<String>>> {
    Ok(read_snapshot(owner)?.map(|(_, text)| text))
}
pub fn read_payload(owner: isize) -> Result<Option<(u32, Payload)>> {
    let snapshot = sequence();
    if unsafe { mc_clip_has_files() } {
        return Ok(None);
    }
    let mut payload = Payload::default();
    if let Some((_, text)) = read_snapshot(owner)? {
        payload.insert(Format::Text, Zeroizing::new(text.as_bytes().to_vec()))?;
    }
    for kind in [Format::Html, Format::Rtf, Format::Png] {
        let mut part = ClipPart {
            kind: kind as u8,
            bytes: std::ptr::null(),
            len: 0,
        };
        let data =
            unsafe { mc_clip_read_data(kind as u8, MAX_CLIPBOARD - payload.len(), &mut part) };
        if !data.is_null() {
            let bytes = Zeroizing::new(
                unsafe { std::slice::from_raw_parts(part.bytes, part.len) }.to_vec(),
            );
            unsafe { mc_clip_release(data) };
            let _ = payload.insert(kind, bytes);
        }
    }
    Ok((!payload.is_empty() && sequence() == snapshot).then_some((snapshot, payload)))
}

pub fn write_payload(_: isize, payload: &Payload, expected: Option<u32>) -> Result<Option<u32>> {
    if payload.is_empty() {
        return Ok(None);
    }
    let parts: Vec<_> = payload
        .iter()
        .map(|(kind, data)| ClipPart {
            kind: kind as u8,
            bytes: data.as_ptr(),
            len: data.len(),
        })
        .collect();
    let mut count = 0;
    match unsafe {
        mc_clip_write_parts(
            parts.as_ptr(),
            parts.len(),
            expected.map_or(-1, i64::from),
            &mut count,
        )
    } {
        0 => Ok(None),
        1 => Ok(Some(count)),
        _ => Err(Error::Clipboard(
            "macOS could not write the clipboard".into(),
        )),
    }
}
pub fn write(owner: isize, text: &str) -> Result<()> {
    write_if_current(owner, text, None).map(|_| ())
}
pub(super) fn write_if_current(_: isize, text: &str, expected: Option<u32>) -> Result<Option<u32>> {
    validate(text, true)?;
    let mut count = 0;
    match unsafe {
        mc_clip_write(
            text.as_ptr(),
            text.len(),
            expected.map_or(-1, i64::from),
            &mut count,
        )
    } {
        0 => Ok(None),
        1 => Ok(Some(count)),
        _ => Err(Error::Clipboard(
            "macOS could not write the clipboard".into(),
        )),
    }
}
pub use super::watcher::Watcher;
