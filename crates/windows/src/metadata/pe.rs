//! Direct bounded PE and ICO parsing. Never maps executable code or invokes a loader.
use super::{EmbeddedSignature, MetadataError as E};
use image::{ColorType, ImageDecoder, ImageFormat, ImageReader, Limits, codecs::png::PngDecoder};
use rustyclear_domain::Architecture;
use std::io::{Cursor, Read, Seek, SeekFrom};

const MAX_HEADER: u64 = 1024 * 1024;
const MAX_IMAGE: usize = 1024 * 1024;
const MAX_ICO: usize = 2 * 1024 * 1024;
const MAX_DIM: u32 = 256;
const MAX_DIR_ENTRIES: usize = 1024;
type Pixels = (u32, u32, Vec<u8>);

fn u16_at(data: &[u8], at: usize) -> Result<u16, E> {
    data.get(at..at.checked_add(2).ok_or(E::MalformedPe)?)
        .and_then(|b| b.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or(E::MalformedPe)
}
fn u32_at(data: &[u8], at: usize) -> Result<u32, E> {
    data.get(at..at.checked_add(4).ok_or(E::MalformedPe)?)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(E::MalformedPe)
}
fn read<R: Read + Seek>(file: &mut R, len: u64, offset: u64, count: usize) -> Result<Vec<u8>, E> {
    if count > MAX_ICO || offset.checked_add(count as u64).is_none_or(|end| end > len) {
        return Err(E::MalformedPe);
    }
    let mut bytes = vec![0; count];
    file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
    file.read_exact(&mut bytes).map_err(io_error)?;
    Ok(bytes)
}
fn io_error(error: std::io::Error) -> E {
    E::Io {
        win32: error.raw_os_error(),
    }
}
#[derive(Clone, Copy)]
struct Section {
    rva: u32,
    raw: u32,
    raw_size: u32,
    characteristics: u32,
}
struct Pe<'a, R> {
    file: &'a mut R,
    len: u64,
    sections: Vec<Section>,
    resource: Option<(u32, u32)>,
    architecture: Architecture,
    signature: EmbeddedSignature,
    executable: bool,
}
impl<'a, R: Read + Seek> Pe<'a, R> {
    fn open(file: &'a mut R, len: u64, read_certificate: bool) -> Result<Self, E> {
        if len > 512 * 1024 * 1024 {
            return Err(E::Limit);
        }
        let dos = read(file, len, 0, 64)?;
        if dos[..2] != *b"MZ" {
            return Err(E::MalformedPe);
        }
        let pe = u64::from(u32_at(&dos, 60)?);
        if !(64..=MAX_HEADER).contains(&pe) {
            return Err(E::MalformedPe);
        }
        let coff = read(file, len, pe, 24)?;
        if coff[..4] != *b"PE\0\0" {
            return Err(E::MalformedPe);
        }
        let characteristics = u16_at(&coff, 22)?;
        let architecture = match u16_at(&coff, 4)? {
            0x014c => Architecture::X86,
            0x8664 => Architecture::X64,
            0x1c0 | 0x1c2 | 0x1c4 => Architecture::Arm,
            0xaa64 => Architecture::Arm64,
            _ => Architecture::Unknown,
        };
        let count = usize::from(u16_at(&coff, 6)?);
        let optional_size = usize::from(u16_at(&coff, 20)?);
        if count == 0 || count > 96 || !(96..=4096).contains(&optional_size) {
            return Err(E::MalformedPe);
        }
        let optional = read(file, len, pe + 24, optional_size)?;
        let (is64, number_at, dir_at) = match u16_at(&optional, 0)? {
            0x10b => (false, 92, 96),
            0x20b => (true, 108, 112),
            _ => return Err(E::MalformedPe),
        };
        if (matches!(architecture, Architecture::X86 | Architecture::Arm) && is64)
            || (matches!(architecture, Architecture::X64 | Architecture::Arm64) && !is64)
        {
            return Err(E::MalformedPe);
        }
        let entry_point = u32_at(&optional, 16)?;
        let directories = u32_at(&optional, number_at)?;
        let directory = |index: u32| -> Result<Option<(u32, u32)>, E> {
            if directories <= index {
                return Ok(None);
            }
            let at = dir_at + index as usize * 8;
            let addr = u32_at(&optional, at)?;
            let size = u32_at(&optional, at + 4)?;
            if addr == 0 && size == 0 {
                Ok(None)
            } else if addr == 0 || size == 0 {
                Err(E::MalformedPe)
            } else {
                Ok(Some((addr, size)))
            }
        };
        let resource = directory(2)?;
        let signature = if !read_certificate || directories <= 4 {
            EmbeddedSignature::Unknown
        } else {
            match directory(4)? {
                None => EmbeddedSignature::Absent,
                Some((offset, size)) => {
                    if size < 8
                        || !offset.is_multiple_of(8)
                        || u64::from(offset) + u64::from(size) > len
                    {
                        EmbeddedSignature::Unknown
                    } else {
                        let cert = read(file, len, u64::from(offset), 8)?;
                        if u32_at(&cert, 0)? >= 8
                            && u32_at(&cert, 0)? <= size
                            && u16_at(&cert, 6)? == 2
                        {
                            EmbeddedSignature::Present
                        } else {
                            EmbeddedSignature::Unknown
                        }
                    }
                }
            }
        };
        let raw_table = read(file, len, pe + 24 + optional_size as u64, count * 40)?;
        let mut sections = Vec::with_capacity(count);
        for section in raw_table.as_chunks::<40>().0 {
            let rva = u32_at(section, 12)?;
            let raw_size = u32_at(section, 16)?;
            let raw = u32_at(section, 20)?;
            if raw_size > 0 && u64::from(raw) + u64::from(raw_size) > len {
                return Err(E::MalformedPe);
            }
            sections.push(Section {
                rva,
                raw,
                raw_size,
                characteristics: u32_at(section, 36)?,
            });
        }
        let executable = characteristics & 0x0002 != 0
            && characteristics & 0x2000 == 0
            && entry_point != 0
            && sections
                .iter()
                .filter(|section| {
                    section.characteristics & 0x20000020 == 0x20000020
                        && section.raw_size > 0
                        && entry_point
                            .checked_sub(section.rva)
                            .is_some_and(|offset| offset < section.raw_size)
                })
                .count()
                == 1;
        Ok(Self {
            file,
            len,
            sections,
            resource,
            architecture,
            signature,
            executable,
        })
    }
    fn rva(&mut self, rva: u32, count: usize) -> Result<Vec<u8>, E> {
        let mut mapped = None;
        for section in &self.sections {
            if let Some(delta) = rva.checked_sub(section.rva)
                && u64::from(delta) + count as u64 <= u64::from(section.raw_size)
            {
                if mapped.is_some() {
                    return Err(E::MalformedPe);
                }
                mapped = Some(u64::from(section.raw) + u64::from(delta));
            }
        }
        read(self.file, self.len, mapped.ok_or(E::MalformedPe)?, count)
    }
    fn resource_read(&mut self, offset: u32, count: usize) -> Result<Vec<u8>, E> {
        let (base, size) = self.resource.ok_or(E::MalformedPe)?;
        if size > 64 * 1024 * 1024 || u64::from(offset) + count as u64 > u64::from(size) {
            return Err(E::MalformedPe);
        }
        self.rva(base.checked_add(offset).ok_or(E::MalformedPe)?, count)
    }
    fn entries(&mut self, offset: u32) -> Result<Vec<(u32, u32)>, E> {
        let header = self.resource_read(offset, 16)?;
        let count = usize::from(u16_at(&header, 12)?) + usize::from(u16_at(&header, 14)?);
        if count > MAX_DIR_ENTRIES {
            return Err(E::Limit);
        }
        let bytes = self.resource_read(offset.checked_add(16).ok_or(E::MalformedPe)?, count * 8)?;
        bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|entry| Ok((u32_at(entry, 0)?, u32_at(entry, 4)?)))
            .collect()
    }
    fn type_entries(&mut self, kind: u32) -> Result<Option<Vec<(u32, u32)>>, E> {
        if self.resource.is_none() {
            return Ok(None);
        }
        let Some((_, entry)) = self.entries(0)?.into_iter().find(|(name, _)| *name == kind) else {
            return Ok(None);
        };
        if entry & 0x80000000 == 0 {
            return Err(E::MalformedPe);
        }
        self.entries(entry & 0x7fffffff).map(Some)
    }
    fn data(&mut self, entry: u32) -> Result<Vec<u8>, E> {
        if entry & 0x80000000 == 0 {
            return Err(E::MalformedPe);
        }
        let languages = self.entries(entry & 0x7fffffff)?;
        let (_, entry) = *languages.first().ok_or(E::MalformedPe)?;
        if entry & 0x80000000 != 0 {
            return Err(E::MalformedPe);
        }
        let data = self.resource_read(entry, 16)?;
        let rva = u32_at(&data, 0)?;
        let size = u32_at(&data, 4)? as usize;
        let (base, extent) = self.resource.ok_or(E::MalformedPe)?;
        if size == 0
            || size > MAX_IMAGE
            || rva
                .checked_sub(base)
                .is_none_or(|offset| u64::from(offset) + size as u64 > u64::from(extent))
        {
            return Err(E::MalformedPe);
        }
        self.rva(rva, size)
    }
    fn icon(&mut self, index: i32) -> Result<Option<Pixels>, E> {
        let Some(groups) = self.type_entries(14)? else {
            return Ok(None);
        };
        let group = if index < 0 {
            groups
                .into_iter()
                .find(|(id, _)| *id == index.unsigned_abs())
        } else {
            groups.get(index as usize).copied()
        };
        let Some((_, entry)) = group else {
            return Ok(None);
        };
        let group = self.data(entry)?;
        if group.len() < 6 || u16_at(&group, 0)? != 0 || u16_at(&group, 2)? != 1 {
            return Err(E::MalformedIcon);
        }
        let count = usize::from(u16_at(&group, 4)?);
        if count == 0 || count > 256 || group.len() != 6 + count * 14 {
            return Err(E::MalformedIcon);
        }
        let selected = group[6..]
            .as_chunks::<14>()
            .0
            .iter()
            .min_by_key(|entry| icon_score(dim(entry[0]), dim(entry[1])))
            .ok_or(E::MalformedIcon)?;
        let size = u32_at(selected, 8)? as usize;
        let id = u32::from(u16_at(selected, 12)?);
        if size == 0 || size > MAX_IMAGE {
            return Err(E::Limit);
        }
        let Some(entries) = self.type_entries(3)? else {
            return Ok(None);
        };
        let Some((_, entry)) = entries.into_iter().find(|(name, _)| *name == id) else {
            return Ok(None);
        };
        let bytes = self.data(entry)?;
        if bytes.len() != size {
            return Err(E::MalformedIcon);
        }
        decode_icon(&selected[..12], &bytes).map(Some)
    }
    fn version(&mut self) -> Option<String> {
        let entries = self.type_entries(16).ok()??;
        let bytes = self.data(entries.first()?.1).ok()?;
        fixed_version(&bytes)
    }
}
fn fixed_version(bytes: &[u8]) -> Option<String> {
    let total = usize::from(u16_at(bytes, 0).ok()?);
    let value = usize::from(u16_at(bytes, 2).ok()?);
    if total > bytes.len() || value < 52 {
        return None;
    }
    const KEY: &str = "VS_VERSION_INFO";
    let key: Vec<u16> = KEY.encode_utf16().chain([0]).collect();
    let at = 6 + key.len() * 2;
    let key_bytes = bytes.get(6..at)?;
    if !key_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .eq(key)
    {
        return None;
    }
    let fixed = (at + 3) & !3;
    if fixed + 52 > total || u32_at(bytes, fixed).ok()? != 0xfeef04bd {
        return None;
    }
    let major = u32_at(bytes, fixed + 8).ok()?;
    let minor = u32_at(bytes, fixed + 12).ok()?;
    Some(format!(
        "{}.{}.{}.{}",
        major >> 16,
        major & 0xffff,
        minor >> 16,
        minor & 0xffff
    ))
}
fn dim(byte: u8) -> u32 {
    if byte == 0 { 256 } else { u32::from(byte) }
}
fn icon_score(width: u32, height: u32) -> u32 {
    width.abs_diff(48) + height.abs_diff(48)
}
fn decode_png(payload: &[u8], width: u32, height: u32) -> Result<Pixels, E> {
    // Reject metadata chunks that could inflate before pixel limits. Restrict
    // input to bounded image data and the palette/transparency required to decode.
    let mut at = 8usize;
    let mut ended = false;
    let mut count = 0usize;
    while at < payload.len() && count < 1024 {
        let header = payload
            .get(at..at.checked_add(8).ok_or(E::MalformedIcon)?)
            .ok_or(E::MalformedIcon)?;
        let size =
            u32::from_be_bytes(header[..4].try_into().map_err(|_| E::MalformedIcon)?) as usize;
        let kind = &header[4..8];
        if !matches!(
            kind,
            b"IHDR" | b"PLTE" | b"tRNS" | b"IDAT" | b"IEND" | b"gAMA" | b"cHRM" | b"sRGB" | b"pHYs"
        ) {
            return Err(E::MalformedIcon);
        }
        if (kind == b"IHDR" && (at != 8 || size != 13))
            || (kind == b"PLTE" && size > 768)
            || (kind == b"tRNS" && size > 256)
            || (kind == b"IEND" && size != 0)
            || (kind == b"gAMA" && size != 4)
            || (kind == b"cHRM" && size != 32)
            || (kind == b"sRGB" && size != 1)
            || (kind == b"pHYs" && size != 9)
        {
            return Err(E::MalformedIcon);
        }
        at = at
            .checked_add(size)
            .and_then(|n| n.checked_add(12))
            .ok_or(E::MalformedIcon)?;
        if at > payload.len() {
            return Err(E::MalformedIcon);
        }
        count += 1;
        if kind == b"IEND" {
            ended = true;
            break;
        }
    }
    if !ended || at != payload.len() {
        return Err(E::MalformedIcon);
    }
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIM);
    limits.max_image_height = Some(MAX_DIM);
    limits.max_alloc = Some(4 * 1024 * 1024);
    let decoder =
        PngDecoder::with_limits(Cursor::new(payload), limits).map_err(|_| E::MalformedIcon)?;
    if decoder.dimensions() != (width, height) {
        return Err(E::MalformedIcon);
    }
    let channels = match decoder.color_type() {
        ColorType::Rgba8 => 4,
        ColorType::Rgb8 => 3,
        _ => return Err(E::MalformedIcon),
    };
    let count = (width * height) as usize;
    let mut pixels = vec![0u8; count * channels];
    decoder
        .read_image(&mut pixels)
        .map_err(|_| E::MalformedIcon)?;
    if channels == 4 {
        for pixel in pixels.as_chunks_mut::<4>().0 {
            pixel.swap(0, 2);
        }
        Ok((width, height, pixels))
    } else {
        let mut bgra = Vec::with_capacity(count * 4);
        for &[r, g, b] in pixels.as_chunks::<3>().0 {
            bgra.extend([b, g, r, 255]);
        }
        Ok((width, height, bgra))
    }
}
fn decode_icon(header: &[u8], payload: &[u8]) -> Result<Pixels, E> {
    if header.len() != 12 || payload.len() > MAX_IMAGE {
        return Err(E::MalformedIcon);
    }
    let (width, height) = (dim(header[0]), dim(header[1]));
    if payload.starts_with(b"\x89PNG\r\n\x1a\n") {
        if payload.len() < 24
            || &payload[12..16] != b"IHDR"
            || u32::from_be_bytes(payload[16..20].try_into().map_err(|_| E::MalformedIcon)?)
                != width
            || u32::from_be_bytes(payload[20..24].try_into().map_err(|_| E::MalformedIcon)?)
                != height
        {
            return Err(E::MalformedIcon);
        }
        if u32::from_be_bytes(payload[8..12].try_into().map_err(|_| E::MalformedIcon)?) != 13 {
            return Err(E::MalformedIcon);
        }
        return decode_png(payload, width, height);
    } else {
        let dib = u32_at(payload, 0)?;
        if dib != 40
            || payload.len() < dib as usize
            || u32_at(payload, 4)? != width
            || u32_at(payload, 8)? != height * 2
            || u16_at(payload, 12)? != 1
        {
            return Err(E::MalformedIcon);
        }
        if !matches!(u16_at(payload, 14)?, 1 | 4 | 8 | 24 | 32)
            || u32_at(payload, 16)? != 0
            || u32_at(payload, 32)? > 256
            || u32_at(payload, 20)? as usize > payload.len().saturating_sub(40)
        {
            return Err(E::MalformedIcon);
        }
    }
    let mut ico = Vec::with_capacity(22 + payload.len());
    ico.extend([0, 0, 1, 0, 1, 0]);
    ico.extend_from_slice(header);
    ico.extend(22u32.to_le_bytes());
    ico.extend_from_slice(payload);
    let mut reader = ImageReader::with_format(Cursor::new(ico), ImageFormat::Ico);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_DIM);
    limits.max_image_height = Some(MAX_DIM);
    limits.max_alloc = Some(4 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode().map_err(|_| E::MalformedIcon)?.to_rgba8();
    if image.dimensions() != (width, height) {
        return Err(E::MalformedIcon);
    }
    let mut bgra = image.into_raw();
    for pixel in bgra.as_chunks_mut::<4>().0 {
        pixel.swap(0, 2);
    }
    Ok((width, height, bgra))
}
pub(super) fn read_pe_icon<R: Read + Seek>(
    file: &mut R,
    len: u64,
    index: i32,
) -> Result<Option<Pixels>, E> {
    Pe::open(file, len, true)?.icon(index)
}
#[cfg(windows)]
pub(super) fn read_executable_header<R: Read + Seek>(
    file: &mut R,
    len: u64,
) -> Result<(Architecture, EmbeddedSignature), E> {
    let pe = Pe::open(file, len, true)?;
    if !pe.executable {
        return Err(E::MalformedPe);
    }
    Ok((pe.architecture, pe.signature))
}
/// Explicit Portable architecture-only header inspection. No certificate bytes,
/// resources, version, icon or executable mapping; prior PE callers unchanged.
#[cfg(windows)]
pub(super) fn read_portable_architecture<R: Read + Seek>(
    file: &mut R,
    len: u64,
) -> Result<Architecture, E> {
    let pe = Pe::open(file, len, false)?;
    if !pe.executable {
        return Err(E::MalformedPe);
    }
    Ok(pe.architecture)
}
pub(super) fn read_pe<R: Read + Seek>(
    file: &mut R,
    len: u64,
) -> Result<(Architecture, EmbeddedSignature, Option<String>), E> {
    let mut pe = Pe::open(file, len, true)?;
    if !pe.executable {
        return Err(E::MalformedPe);
    }
    let version = pe.version();
    Ok((pe.architecture, pe.signature, version))
}
pub(super) fn read_ico<R: Read + Seek>(file: &mut R, len: u64) -> Result<Option<Pixels>, E> {
    if len > MAX_ICO as u64 {
        return Err(E::Limit);
    }
    let bytes = read(file, len, 0, len as usize)?;
    if bytes.len() < 6 || u16_at(&bytes, 0)? != 0 || u16_at(&bytes, 2)? != 1 {
        return Err(E::MalformedIcon);
    }
    let count = usize::from(u16_at(&bytes, 4)?);
    if count == 0 || count > 256 || bytes.len() < 6 + count * 16 {
        return Err(E::MalformedIcon);
    }
    let selected = bytes[6..6 + count * 16]
        .as_chunks::<16>()
        .0
        .iter()
        .min_by_key(|entry| icon_score(dim(entry[0]), dim(entry[1])))
        .ok_or(E::MalformedIcon)?;
    let size = u32_at(selected, 8)? as usize;
    let offset = u32_at(selected, 12)? as usize;
    if offset < 6 + count * 16 || size == 0 || size > MAX_IMAGE {
        return Err(E::MalformedIcon);
    }
    let data = bytes
        .get(offset..offset.checked_add(size).ok_or(E::MalformedIcon)?)
        .ok_or(E::MalformedIcon)?;
    decode_icon(&selected[..12], data).map(Some)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn portable_architecture_reads_no_certificate_payload() {
        struct HeaderOnly(Cursor<Vec<u8>>);
        impl Read for HeaderOnly {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0.position().saturating_add(buf.len() as u64) > 280 {
                    return Err(std::io::Error::other("fixture non-header read"));
                }
                self.0.read(buf)
            }
        }
        impl Seek for HeaderOnly {
            fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
                let offset = self.0.seek(pos)?;
                if offset > 280 {
                    return Err(std::io::Error::other("fixture non-header seek"));
                }
                Ok(offset)
            }
        }
        let mut bytes = vec![0u8; 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&152u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[104..108].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[196..200].copy_from_slice(&5u32.to_le_bytes());
        bytes[232..236].copy_from_slice(&400u32.to_le_bytes());
        bytes[236..240].copy_from_slice(&8u32.to_le_bytes());
        bytes[252..256].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[256..260].copy_from_slice(&64u32.to_le_bytes());
        bytes[260..264].copy_from_slice(&320u32.to_le_bytes());
        bytes[276..280].copy_from_slice(&0x20000020u32.to_le_bytes());
        let len = bytes.len() as u64;
        assert_eq!(
            read_portable_architecture(&mut HeaderOnly(Cursor::new(bytes.clone())), len),
            Ok(Architecture::X64)
        );
        assert!(read_executable_header(&mut HeaderOnly(Cursor::new(bytes)), len).is_err());
    }
    #[test]
    fn synthetic_ico_decodes_exact_bgra_and_rejects_mismatched_dimensions() {
        use image::{ExtendedColorType, ImageEncoder, codecs::png::PngEncoder};
        let mut png = Vec::new();
        PngEncoder::new(&mut png)
            .write_image(&[17, 33, 65, 128], 1, 1, ExtendedColorType::Rgba8)
            .expect("encode synthetic pixels");
        let mut ico = vec![0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 32, 0];
        ico.extend((png.len() as u32).to_le_bytes());
        ico.extend(22u32.to_le_bytes());
        ico.extend(png);
        let len = ico.len() as u64;
        assert_eq!(
            read_ico(&mut Cursor::new(&ico), len),
            Ok(Some((1, 1, vec![65, 33, 17, 128])))
        );
        ico[6] = 2;
        assert!(read_ico(&mut Cursor::new(&ico), len).is_err());
    }
    #[test]
    fn architecture_comes_from_bounded_pe_and_malformed_ico_rejected() {
        let mut bytes = vec![0u8; 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&112u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes()); // executable image, not DLL
        bytes[104..108].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[212..216].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[216..220].copy_from_slice(&64u32.to_le_bytes());
        bytes[220..224].copy_from_slice(&256u32.to_le_bytes());
        bytes[236..240].copy_from_slice(&0x20000020u32.to_le_bytes());
        assert_eq!(
            read_pe(&mut Cursor::new(&bytes), bytes.len() as u64).map(|p| p.0),
            Ok(Architecture::X64)
        );
        bytes[86..88].copy_from_slice(&0x2002u16.to_le_bytes());
        assert!(read_pe(&mut Cursor::new(&bytes), bytes.len() as u64).is_err());
        bytes[86..88].copy_from_slice(&2u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        assert!(read_pe(&mut Cursor::new(&bytes), bytes.len() as u64).is_err());
        assert!(read_ico(&mut Cursor::new([0, 0, 1, 0, 1, 0]), 6).is_err());
    }
}
