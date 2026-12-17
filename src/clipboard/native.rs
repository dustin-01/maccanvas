use std::io::Cursor;

use image::{
    DynamicImage, ImageDecoder, ImageEncoder, Limits,
    codecs::{
        bmp::BmpDecoder,
        png::{PngDecoder, PngEncoder},
    },
};
use windows::Win32::{
    Foundation::{ERROR_SUCCESS, GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND, SetLastError},
    System::{
        DataExchange::{
            CloseClipboard, EmptyClipboard, GetClipboardData, GetClipboardSequenceNumber,
            IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
        },
        Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock},
    },
    UI::WindowsAndMessaging::GetForegroundWindow,
};
use zeroize::Zeroizing;

use super::{Format, MAX_CLIPBOARD, MAX_TEXT, Payload};
use crate::error::{Error, Result};
use windows::core::w;

const UNICODE_TEXT: u32 = 13;
const DIB: u32 = 8;
const DIB_V5: u32 = 17;
const FILE_DROP: u32 = 15;

struct Clipboard(bool);

impl Clipboard {
    fn open(owner: isize) -> Result<Self> {
        unsafe { OpenClipboard(Some(HWND(owner as *mut std::ffi::c_void))) }.map_err(|error| {
            Error::Clipboard(format!("Windows clipboard is busy or unavailable: {error}"))
        })?;
        Ok(Self(true))
    }

    fn close(&mut self) -> Result<()> {
        unsafe { CloseClipboard() }.map_err(|error| Error::Clipboard(error.to_string()))?;
        self.0 = false;
        Ok(())
    }
}

impl Drop for Clipboard {
    fn drop(&mut self) {
        if self.0
            && let Err(error) = unsafe { CloseClipboard() }
        {
            eprintln!("MacCanvas clipboard close failed: {error}");
        }
    }
}

fn unlock(handle: HGLOBAL) -> Result<()> {
    unsafe {
        SetLastError(ERROR_SUCCESS);
    }
    let result = unsafe { GlobalUnlock(handle) };
    match result {
        Ok(()) => Ok(()),
        Err(_) if unsafe { GetLastError() } == ERROR_SUCCESS => Ok(()),
        Err(error) => Err(Error::Clipboard(error.to_string())),
    }
}

pub fn sequence() -> u32 {
    unsafe { GetClipboardSequenceNumber() }
}

pub fn foreground(owner: isize) -> bool {
    unsafe { GetForegroundWindow().0 as isize == owner }
}

pub fn read(owner: isize) -> Result<Option<Zeroizing<String>>> {
    Ok(read_snapshot(owner)?.map(|(_, text)| text))
}

pub fn read_snapshot(owner: isize) -> Result<Option<(u32, Zeroizing<String>)>> {
    let mut clipboard = Clipboard::open(owner)?;
    let text = read_text()?;
    let sequence = sequence();
    clipboard.close()?;
    Ok(text.map(|text| (sequence, text)))
}

fn available(format: u32) -> bool {
    format != 0 && unsafe { IsClipboardFormatAvailable(format) }.is_ok()
}

fn read_global<T>(
    format: u32,
    limit: usize,
    decode: impl FnOnce(&[u8]) -> Result<T>,
) -> Result<Option<T>> {
    if !available(format) {
        return Ok(None);
    }
    let handle =
        unsafe { GetClipboardData(format) }.map_err(|error| Error::Clipboard(error.to_string()))?;
    let global = HGLOBAL(handle.0);
    let size = unsafe { GlobalSize(global) };
    if size == 0 || size > limit {
        return Err(Error::Clipboard(
            "Windows clipboard data exceeds the size limit or is malformed".into(),
        ));
    }
    let pointer = unsafe { GlobalLock(global) };
    if pointer.is_null() {
        return Err(Error::Clipboard(
            "Windows could not lock the clipboard data".into(),
        ));
    }
    let result = decode(unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), size) });
    unlock(global)?;
    result.map(Some)
}

fn read_text() -> Result<Option<Zeroizing<String>>> {
    read_global(UNICODE_TEXT, (MAX_TEXT * 2 + 1) * 2, |bytes| {
        let units = Zeroizing::new(
            bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0)
                .collect::<Vec<_>>(),
        );
        if units.len() * 2 + 2 > bytes.len() {
            return Err(Error::Clipboard(
                "Windows clipboard text has no terminator".into(),
            ));
        }
        let text =
            Zeroizing::new(String::from_utf16(&units).map_err(|_| {
                Error::Clipboard("Windows clipboard contains invalid UTF-16".into())
            })?);
        let text = Zeroizing::new(super::normalize(&text));
        super::validate(&text, true)?;
        Ok(text)
    })
}

pub fn write(owner: isize, text: &str) -> Result<()> {
    write_if_current(owner, text, None).map(|_| ())
}

pub(super) fn write_if_current(
    owner: isize,
    text: &str,
    expected: Option<u32>,
) -> Result<Option<u32>> {
    super::validate(text, true)?;
    let mut payload = Payload::default();
    payload.insert(Format::Text, Zeroizing::new(text.as_bytes().to_vec()))?;
    write_payload(owner, &payload, expected)
}

fn registered(format: Format) -> u32 {
    unsafe {
        match format {
            Format::Text => UNICODE_TEXT,
            Format::Html => RegisterClipboardFormatW(w!("HTML Format")),
            Format::Rtf => RegisterClipboardFormatW(w!("Rich Text Format")),
            Format::Png => RegisterClipboardFormatW(w!("PNG")),
        }
    }
}

pub fn read_payload(owner: isize) -> Result<Option<(u32, Payload)>> {
    let mut clipboard = Clipboard::open(owner)?;
    let mut payload = Payload::default();
    if !available(FILE_DROP) {
        if let Some(text) = read_text()? {
            payload.insert(Format::Text, Zeroizing::new(text.as_bytes().to_vec()))?;
        }
        for format in [Format::Html, Format::Rtf, Format::Png] {
            let bytes = read_global(registered(format), MAX_CLIPBOARD, |bytes| {
                Ok(Zeroizing::new(match format {
                    Format::Html => html_fragment(bytes).unwrap_or_default().to_vec(),
                    Format::Rtf => bytes[..bytes
                        .iter()
                        .rposition(|byte| *byte != 0)
                        .map_or(0, |last| last + 1)]
                        .to_vec(),
                    _ => bytes.to_vec(),
                }))
            });
            if let Ok(Some(bytes)) = bytes
                && !bytes.is_empty()
            {
                // Keep the other representations when an application offers a broken or oversized one.
                let _ = payload.insert(format, bytes);
            }
        }
        if payload.get(Format::Png).is_none() {
            for dib in [DIB_V5, DIB] {
                if let Ok(Some(png)) = read_global(dib, 128 * 1024 * 1024, dib_to_png)
                    && payload.insert(Format::Png, png).is_ok()
                {
                    break;
                }
            }
        }
    }
    let sequence = sequence();
    clipboard.close()?;
    Ok((!payload.is_empty()).then_some((sequence, payload)))
}

fn html_fragment(bytes: &[u8]) -> Option<&[u8]> {
    let mut start = None;
    let mut end = None;
    for line in bytes
        .get(..bytes.len().min(4096))?
        .split(|byte| *byte == b'\n')
    {
        let Ok(line) = std::str::from_utf8(line) else {
            break;
        };
        if let Some(value) = line.strip_prefix("StartFragment:") {
            start = value.trim().parse::<usize>().ok();
        }
        if let Some(value) = line.strip_prefix("EndFragment:") {
            end = value.trim().parse::<usize>().ok();
        }
        if start.is_some() && end.is_some() {
            return bytes.get(start?..end?);
        }
    }
    None
}

fn windows_html(fragment: &[u8]) -> Zeroizing<Vec<u8>> {
    let header = |start, first, last, end| {
        format!(
            "Version:1.0\r\nStartHTML:{start:010}\r\nEndHTML:{end:010}\r\nStartFragment:{first:010}\r\nEndFragment:{last:010}\r\n"
        )
    };
    let before = b"<html><body><!--StartFragment-->";
    let after = b"<!--EndFragment--></body></html>";
    let start = header(0, 0, 0, 0).len();
    let first = start + before.len();
    let last = first + fragment.len();
    let mut data = Zeroizing::new(header(start, first, last, last + after.len()).into_bytes());
    data.extend_from_slice(before);
    data.extend_from_slice(fragment);
    data.extend_from_slice(after);
    data.push(0);
    data
}

fn image_error(_: image::ImageError) -> Error {
    Error::Clipboard("The clipboard bitmap is invalid or too large".into())
}

fn decode_bitmap(mut decoder: impl ImageDecoder) -> Result<DynamicImage> {
    let (width, height) = decoder.dimensions();
    if u64::from(width) * u64::from(height) > 32 * 1024 * 1024 {
        return Err(Error::Clipboard("The clipboard bitmap is too large".into()));
    }
    let mut limits = Limits::default();
    limits.max_alloc = Some(256 * 1024 * 1024);
    decoder.set_limits(limits).map_err(image_error)?;
    DynamicImage::from_decoder(decoder).map_err(image_error)
}

fn dib_to_png(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let header = bytes
        .get(..4)
        .map(|size| u32::from_le_bytes(size.try_into().unwrap()));
    let image = if let Some(header @ (108 | 124)) = header
        && let Some(info) = bytes.get(..header as usize)
        && info[16..20] == 3u32.to_le_bytes()
    {
        // Packed V4/V5 clipboards carry the masks inside the header. Supply
        // the pixel offset because the headerless decoder skips extra masks.
        let table = u32::from_le_bytes(info[32..36].try_into().unwrap()).saturating_mul(4);
        let offset = 14 + header.saturating_add(table).min(bytes.len() as u32);
        let mut bmp = Zeroizing::new(Vec::with_capacity(14 + bytes.len()));
        bmp.extend_from_slice(b"BM");
        bmp.extend_from_slice(&(14 + bytes.len() as u32).to_le_bytes());
        bmp.extend_from_slice(&[0; 4]);
        bmp.extend_from_slice(&offset.to_le_bytes());
        bmp.extend_from_slice(bytes);
        decode_bitmap(BmpDecoder::new(Cursor::new(bmp.as_slice())).map_err(image_error)?)?
    } else {
        decode_bitmap(
            BmpDecoder::new_without_file_header(Cursor::new(bytes)).map_err(image_error)?,
        )?
    };
    let mut png = Zeroizing::new(Vec::new());
    PngEncoder::new(&mut *png)
        .write_image(
            image.as_bytes(),
            image.width(),
            image.height(),
            image.color().into(),
        )
        .map_err(image_error)?;
    Ok(png)
}

fn png_to_dib(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut image =
        decode_bitmap(PngDecoder::new(Cursor::new(bytes)).map_err(image_error)?)?.into_rgba8();
    let mut dib = Zeroizing::new(vec![0; 124]);
    dib[..4].copy_from_slice(&124u32.to_le_bytes());
    dib[4..8].copy_from_slice(&(image.width() as i32).to_le_bytes());
    dib[8..12].copy_from_slice(&(-(image.height() as i32)).to_le_bytes());
    dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // planes
    dib[14..16].copy_from_slice(&32u16.to_le_bytes()); // bits per pixel
    dib[16..20].copy_from_slice(&3u32.to_le_bytes()); // BI_BITFIELDS
    dib[20..24].copy_from_slice(&(image.len() as u32).to_le_bytes());
    for (offset, mask) in [
        (40, 0x00ff0000u32),
        (44, 0x0000ff00),
        (48, 0x000000ff),
        (52, 0xff000000),
    ] {
        dib[offset..offset + 4].copy_from_slice(&mask.to_le_bytes());
    }
    dib[56..60].copy_from_slice(&0x73524742u32.to_le_bytes()); // LCS_sRGB
    dib[108..112].copy_from_slice(&4u32.to_le_bytes()); // LCS_GM_IMAGES
    dib.reserve(image.len());
    for pixel in image.pixels_mut() {
        pixel.0.swap(0, 2);
        dib.extend_from_slice(&pixel.0);
        pixel.0.fill(0);
    }
    Ok(dib)
}

struct Allocation(HGLOBAL);

impl Allocation {
    fn new(bytes: &[u8]) -> Result<Self> {
        let allocation = Self(
            unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len()) }
                .map_err(|error| Error::Clipboard(error.to_string()))?,
        );
        let pointer = unsafe { GlobalLock(allocation.0) };
        if pointer.is_null() {
            return Err(Error::Clipboard(
                "Windows could not allocate clipboard data".into(),
            ));
        }
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer.cast(), bytes.len()) };
        unlock(allocation.0)?;
        Ok(allocation)
    }

    fn publish(mut self, format: u32) -> Result<()> {
        unsafe { SetClipboardData(format, Some(HANDLE(self.0.0))) }
            .map_err(|error| Error::Clipboard(error.to_string()))?;
        self.0 = HGLOBAL::default();
        Ok(())
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            let _ = unsafe { GlobalFree(Some(self.0)) };
        }
    }
}

pub fn write_payload(
    owner: isize,
    payload: &Payload,
    expected: Option<u32>,
) -> Result<Option<u32>> {
    if payload.is_empty() || expected.is_some_and(|value| value != sequence()) {
        return Ok(None);
    }
    let mut allocations = Vec::new();
    for format in [Format::Png, Format::Rtf, Format::Html, Format::Text] {
        let Some(bytes) = payload.get(format) else {
            continue;
        };
        let id = registered(format);
        if id == 0 {
            return Err(Error::Clipboard(
                "Windows could not register a clipboard format".into(),
            ));
        }
        let converted = match format {
            Format::Text => Zeroizing::new(
                std::str::from_utf8(bytes)
                    .expect("validated clipboard text")
                    .replace('\n', "\r\n")
                    .encode_utf16()
                    .chain(Some(0))
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            ),
            Format::Html => windows_html(bytes),
            Format::Rtf => Zeroizing::new(bytes.iter().copied().chain(Some(0)).collect()),
            Format::Png => {
                let dib = png_to_dib(bytes)?;
                allocations.push((id, Allocation::new(bytes)?));
                allocations.push((DIB_V5, Allocation::new(&dib)?));
                continue;
            }
        };
        allocations.push((id, Allocation::new(&converted)?));
    }
    let mut clipboard = Clipboard::open(owner)?;
    if expected.is_some_and(|value| value != sequence()) {
        return Ok(None);
    }
    unsafe { EmptyClipboard() }.map_err(|error| Error::Clipboard(error.to_string()))?;
    for (format, allocation) in allocations {
        allocation.publish(format)?;
    }
    let applied = sequence();
    clipboard.close()?;
    Ok(Some(applied))
}

pub use super::watcher::Watcher;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_bitmap_and_html_preserve_pixels_and_utf8_offsets() {
        let pixels = [255, 14, 0, 127, 5, 61, 230, 255];
        let mut png = Vec::new();
        PngEncoder::new(&mut png)
            .write_image(&pixels, 1, 2, image::ExtendedColorType::Rgba8)
            .unwrap();
        let dib = png_to_dib(&png).unwrap();
        let converted = dib_to_png(&dib).unwrap();
        let image = decode_bitmap(PngDecoder::new(Cursor::new(&*converted)).unwrap())
            .unwrap()
            .into_rgba8();
        assert_eq!(image.dimensions(), (1, 2));
        assert_eq!(image.as_raw(), &pixels);

        let html = "<b>café 🔷</b>".as_bytes();
        assert_eq!(html_fragment(&windows_html(html)), Some(html));
        assert!(html_fragment(b"StartFragment:9\nEndFragment:4\n").is_none());
    }
}
