#![cfg_attr(not(feature = "std"), no_std)]

mod rsrc {
    use core::fmt::Write;
    use thiserror::Error;
    use zerocopy_derive::{FromBytes, Immutable, KnownLayout};

    #[derive(Error, Debug)]
    pub enum PEError {
        #[error("Format not supported: {0}")]
        FormatNotSupported(&'static str),

        #[error("PE file does not contain a resource table")]
        NoResourceTable(),

        #[cfg(feature = "std")]
        #[error("Invalid resource string: {0}")]
        BadResourceString(String),

        #[error("Resource with the provided name / ID not found")]
        ResourceNameNotFound(),

        #[error("The resource data is too small to contain the expected structure (size {0}, offset {1}, required at least {2})")]
        BufferSizeError(usize, usize, usize),
    }

    // Win32 PE/COFF header constants and magic values from winnt.h
    pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
    pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
    pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
    pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

    // Offsets of the DataDirectory array within IMAGE_OPTIONAL_HEADER{32,64}.
    // The standard fields up to and including NumberOfRvaAndSizes take up
    // 96 bytes for PE32 and 112 bytes for PE32+ (the only difference is that
    // several pointer-sized fields are u32 vs u64).
    pub const OPTIONAL_HEADER32_DATA_DIRECTORY_OFFSET: usize = 96;
    pub const OPTIONAL_HEADER64_DATA_DIRECTORY_OFFSET: usize = 112;

    pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
    pub const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14; // CLR runtime header

    // struct _IMAGE_DOS_HEADER, winnt.h
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _ImageDosHeader {
        pub e_magic: u16,
        pub e_cblp: u16,
        pub e_cp: u16,
        pub e_crlc: u16,
        pub e_cparhdr: u16,
        pub e_minalloc: u16,
        pub e_maxalloc: u16,
        pub e_ss: u16,
        pub e_sp: u16,
        pub e_csum: u16,
        pub e_ip: u16,
        pub e_cs: u16,
        pub e_lfarlc: u16,
        pub e_ovno: u16,
        pub e_res: [u16; 4],
        pub e_oemid: u16,
        pub e_oeminfo: u16,
        pub e_res2: [u16; 10],
        pub e_lfanew: u32, // Win32 LONG; offset to the IMAGE_NT_HEADERS signature
    }

    // struct _IMAGE_FILE_HEADER, winnt.h
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _ImageFileHeader {
        pub machine: u16,
        pub number_of_sections: u16,
        pub time_date_stamp: u32,
        pub pointer_to_symbol_table: u32,
        pub number_of_symbols: u32,
        pub size_of_optional_header: u16,
        pub characteristics: u16,
    }

    // struct _IMAGE_DATA_DIRECTORY, winnt.h
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _ImageDataDirectory {
        pub virtual_address: u32,
        pub size: u32,
    }

    // struct _IMAGE_SECTION_HEADER, winnt.h.
    // The first union (Misc) is represented here by its virtual_size variant,
    // which is what every modern PE actually stores.
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _ImageSectionHeader {
        pub name: [u8; 8],
        pub virtual_size: u32,
        pub virtual_address: u32,
        pub size_of_raw_data: u32,
        pub pointer_to_raw_data: u32,
        pub pointer_to_relocations: u32,
        pub pointer_to_line_numbers: u32,
        pub number_of_relocations: u16,
        pub number_of_line_numbers: u16,
        pub characteristics: u32,
    }

    // struct _IMAGE_RESOURCE_DIRECTORY, winnt.h
    #[repr(C)]
    pub struct _ImageResourceDirectory {
        characteristics: u32,         // offset 0
        time_date_stamp: u32,         // offset 4
        major_version: u16,           // offset 8
        minor_version: u16,           // offset 10
        number_of_named_entries: u16, // offset 12
        number_of_id_entries: u16,    // offset 14
                                      // IMAGE_RESOURCE_DIRECTORY_ENTRY DirectoryEntries[]; // offset 16
    }

    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _NamedResourceEntry {
        pub name: u32, // high-bit: 1, bits 0-31: offset
    }

    #[repr(C)]
    pub struct _IdResourceEntry {
        unused: u16,
        pub id: u16,
    }

    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _DataDirectoryEntry {
        pub offset: u32, // high-bit: 0, bits 0-31: offset
    }

    #[repr(C)]
    pub struct _SubDirectoryEntry {
        pub offset: u32, // high-bit: 1, bits 0-31: offset to another _ImageResourceDirectoryEntry
    }

    // struct _IMAGE_RESOURCE_DIRECTORY_ENTRY, winnt.h
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _ImageResourceDirectoryEntry {
        pub u1: _NamedResourceEntry, // union _NamedResourceEntry / _IdResourceEntry
        pub u2: _DataDirectoryEntry, // union _DataDirectoryEntry / _SubDirectoryEntry
    }

    // struct _IMAGE_RESOURCE_DATA_ENTRY, winnt.h
    #[repr(C)]
    #[derive(FromBytes, Immutable, KnownLayout)]
    pub struct _ImageResourceDataEntry {
        pub offset_to_data: u32, // offset 0
        pub size: u32,           // offset 4
        pub code_page: u32,      // offset 8
        _reserved: u32,          // offset 12
    }

    #[allow(dead_code)]
    #[derive(Debug, Clone)]
    pub struct ImageResourceDirectoryEntry<'a> {
        pub id: ResourceIdType<'a>,
        pub code_page: u32,
        pub rva_to_data: usize, // relative to the start of the section / resource directory
        pub data_size: usize,
    }

    #[derive(Debug, Copy, Clone)]
    pub struct IndexedString<'a> {
        buf: &'a [u8],
    }

    impl<'a> IndexedString<'a> {
        pub fn try_parse(buf: &[u8], offset: usize) -> Result<IndexedString<'_>, PEError> {
            let length_end =
                offset
                    .checked_add(size_of::<u16>())
                    .ok_or(PEError::BufferSizeError(
                        buf.len(),
                        offset,
                        size_of::<u16>(),
                    ))?;
            let length = buf.get(offset..length_end).ok_or(PEError::BufferSizeError(
                buf.len(),
                offset,
                size_of::<u16>(),
            ))?;
            let cch = u16::from_le_bytes([length[0], length[1]]) as usize;
            let string_size = cch
                .checked_mul(size_of::<u16>())
                .ok_or(PEError::BufferSizeError(buf.len(), length_end, usize::MAX))?;
            let string_end = length_end
                .checked_add(string_size)
                .ok_or(PEError::BufferSizeError(buf.len(), length_end, string_size))?;
            let string = buf
                .get(length_end..string_end)
                .ok_or(PEError::BufferSizeError(buf.len(), length_end, string_size))?;

            Ok(IndexedString { buf: string })
        }

        pub fn chars(&self) -> impl Iterator<Item = char> + use<'a> {
            char::decode_utf16(
                self.buf
                    .chunks_exact(size_of::<u16>())
                    .map(|c| u16::from_le_bytes([c[0], c[1]])),
            )
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .fuse()
        }
    }

    impl<'a> core::fmt::Display for IndexedString<'a> {
        fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            for c in self.chars() {
                f.write_char(c)?;
            }

            Ok(())
        }
    }

    #[derive(Debug, Copy, Clone)]
    pub enum ResourceIdType<'a> {
        Name(IndexedString<'a>),
        Id(u16),
    }

    // Compare "#012" as 0n12, as described in the MSDN documentation for FindResource.
    // Any string parse errors return false.
    fn compare_str_id<I: IntoIterator<Item = char>>(name: I, id: u16) -> bool {
        let mut chars = name.into_iter();
        if let Some(c) = chars.next() {
            if c == '#' {
                let mut parsed_id: u16 = 0;
                let mut has_value = false;
                for x in chars {
                    match u16::try_from(x) {
                        Err(_) => return false,
                        Ok(x) => {
                            if (48..=57).contains(&x) {
                                // '0' through '9'
                                if let Some(new_parsed_id) = parsed_id
                                    .checked_mul(10)
                                    .and_then(|v| v.checked_add(x - 48))
                                {
                                    parsed_id = new_parsed_id;
                                    has_value = true;
                                } else {
                                    return false;
                                }
                            } else if x == 0 {
                                break;
                            } else {
                                return false;
                            }
                        }
                    }
                }
                return has_value && parsed_id == id;
            }
        }
        false
    }

    fn compare_utf8_utf16_str<T>(lhs: &str, rhs: T) -> bool
    where
        T: Iterator<Item = char>,
    {
        lhs.chars().eq(rhs)
    }

    impl<'a> PartialEq<&str> for ResourceIdType<'a> {
        fn eq(&self, name: &&str) -> bool {
            match self {
                ResourceIdType::Name(x) => compare_utf8_utf16_str(name, x.chars()),
                ResourceIdType::Id(id) => compare_str_id(name.chars(), *id),
            }
        }
    }

    impl<'a> PartialEq<u16> for ResourceIdType<'a> {
        fn eq(&self, id: &u16) -> bool {
            match self {
                ResourceIdType::Id(x) => *x == *id,
                ResourceIdType::Name(name) => compare_str_id(name.chars(), *id),
            }
        }
    }

    impl<'a> core::fmt::Display for ResourceIdType<'a> {
        fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
            match self {
                ResourceIdType::Id(x) => write!(f, "{}", x),
                ResourceIdType::Name(name) => write!(f, "{}", name),
            }
        }
    }
}

pub mod parser {
    pub use crate::rsrc::PEError;
    use crate::rsrc::*;
    use core::iter::FusedIterator;
    use core::mem::size_of;
    use zerocopy::FromBytes;

    #[derive(Debug)]
    enum ImageSource<'data> {
        Borrowed(&'data [u8]),
        #[cfg(feature = "std")]
        Mapped(memmap2::Mmap),
    }

    impl<'data> ImageSource<'data> {
        fn as_slice(&self) -> &[u8] {
            match self {
                ImageSource::Borrowed(buf) => buf,

                #[cfg(feature = "std")]
                ImageSource::Mapped(mapped) => &mapped[..],
            }
        }
    }

    fn checked_slice(buf: &[u8], offset: usize, size: usize) -> Result<&[u8], PEError> {
        let end =
            offset
                .checked_add(size)
                .ok_or(PEError::BufferSizeError(buf.len(), offset, size))?;
        buf.get(offset..end)
            .ok_or(PEError::BufferSizeError(buf.len(), offset, size))
    }

    fn read_u16(buf: &[u8], offset: usize) -> Result<u16, PEError> {
        let value = checked_slice(buf, offset, size_of::<u16>())?;
        Ok(u16::from_le_bytes([value[0], value[1]]))
    }

    fn section_header(
        image_file: &[u8],
        section_headers_offset: usize,
        index: usize,
    ) -> Result<&_ImageSectionHeader, PEError> {
        let relative_offset = index
            .checked_mul(size_of::<_ImageSectionHeader>())
            .ok_or(PEError::FormatNotSupported("section table overflow"))?;
        let offset = section_headers_offset
            .checked_add(relative_offset)
            .ok_or(PEError::FormatNotSupported("section table overflow"))?;
        _ImageSectionHeader::ref_from_bytes(checked_slice(
            image_file,
            offset,
            size_of::<_ImageSectionHeader>(),
        )?)
        .map_err(|_| {
            PEError::BufferSizeError(image_file.len(), offset, size_of::<_ImageSectionHeader>())
        })
    }

    fn file_range_for_rva(
        image_file: &[u8],
        section_headers_offset: usize,
        num_sections: usize,
        rva: u32,
        size: usize,
    ) -> Result<core::ops::Range<usize>, PEError> {
        let rva = rva as usize;
        for index in 0..num_sections {
            let section = section_header(image_file, section_headers_offset, index)?;
            let section_rva = section.virtual_address as usize;
            let Some(relative_offset) = rva.checked_sub(section_rva) else {
                continue;
            };
            let Some(relative_end) = relative_offset.checked_add(size) else {
                continue;
            };
            if relative_end > section.virtual_size as usize
                || relative_end > section.size_of_raw_data as usize
            {
                continue;
            }

            let file_offset = (section.pointer_to_raw_data as usize)
                .checked_add(relative_offset)
                .ok_or(PEError::FormatNotSupported("section file offset overflow"))?;
            let file_end = file_offset
                .checked_add(size)
                .ok_or(PEError::FormatNotSupported("section file range overflow"))?;
            if file_end > image_file.len() {
                return Err(PEError::BufferSizeError(
                    image_file.len(),
                    file_offset,
                    size,
                ));
            }
            return Ok(file_offset..file_end);
        }

        Err(PEError::FormatNotSupported(
            "resource RVA is not backed by section data",
        ))
    }

    #[derive(Debug)]
    pub struct ImageResource<'data> {
        image_file: ImageSource<'data>,
        section_headers_offset: usize,
        num_sections: usize,
        resource_table_offset: usize,
        resource_table_end: usize,
    }

    #[derive(Debug)]
    pub struct ResourceData<'a> {
        pub id: ResourceIdType<'a>, // The resource compiler likes to put the LANGUAGE value as the ID, not the code page
        pub code_page: u32,         // Usually zero?
        pub buf: &'a [u8],
    }

    #[derive(Debug)]
    pub struct Resource<'a> {
        pub name: ResourceIdType<'a>,
        pub id: ResourceIdType<'a>,
        pub data: ResourceData<'a>,
    }

    impl<'data> ImageResource<'data> {
        fn image(&self) -> &[u8] {
            self.image_file.as_slice()
        }
        // Win32 FindResourceW
        // Wrapper around ImageResourceEntry::find that returns only the buffer slice for the found resource
        pub fn find<'a, T, U>(&'a self, name: &T, id: &U) -> Result<ResourceData<'a>, PEError>
        where
            ResourceIdType<'a>: PartialEq<T>,
            ResourceIdType<'a>: PartialEq<U>,
        {
            let resources = self.try_into_iter()?;
            for resource in resources {
                let resource = resource?;
                if resource.name.eq(name) && resource.id.eq(id) {
                    return Ok(resource.data);
                }
            }

            Err(PEError::ResourceNameNotFound())
        }

        pub fn to_chars<'a>(
            &'a self,
            resource_id: ResourceIdType<'a>,
        ) -> impl Iterator<Item = char> + use<'a> {
            match resource_id {
                ResourceIdType::Name(name) => either::Left(name.clone().chars()),
                ResourceIdType::Id(id) => unsafe {
                    let mut val = id;
                    let ones = (val % 10) as u32;
                    val /= 10;
                    let tens = (val % 10) as u32;
                    val /= 10;
                    let hundreds = (val % 10) as u32;
                    val /= 10;
                    let thous = (val % 10) as u32;
                    val /= 10;
                    let ten_thous = (val % 10) as u32;
                    either::Right(IdIter {
                        chars: [
                            char::from_u32_unchecked('0' as u32 + ten_thous),
                            char::from_u32_unchecked('0' as u32 + thous),
                            char::from_u32_unchecked('0' as u32 + hundreds),
                            char::from_u32_unchecked('0' as u32 + tens),
                            char::from_u32_unchecked('0' as u32 + ones),
                        ],
                        index: if ten_thous != 0 {
                            0
                        } else if thous != 0 {
                            1
                        } else if hundreds != 0 {
                            2
                        } else if tens != 0 {
                            3
                        } else {
                            4
                        },
                    })
                },
            }
        }

        // Since we are lazy-parsing, this can fail if the resource is malformed
        pub fn try_into_iter<'a>(&'a self) -> Result<ImageResourceEnumerator<'a>, PEError> {
            ImageResourceEnumerator::try_parse(self)
        }
    }

    struct IdIter {
        chars: [char; 5],
        index: usize,
    }

    impl FusedIterator for IdIter {}

    impl Iterator for IdIter {
        type Item = char;

        fn next(&mut self) -> Option<Self::Item> {
            if self.index >= self.chars.len() {
                return None;
            }

            let ret = Some(self.chars[self.index]);
            self.index += 1;
            ret
        }
    }

    struct CurrentDirectoryState<'a> {
        id: ResourceIdType<'a>,
        directory_offset: usize,
        current_child_index: usize,
        num_children: usize,
    }

    pub struct ImageResourceEnumerator<'a> {
        image_file: &'a [u8],
        section_headers_offset: usize,
        num_sections: usize,
        resource_table_offset: usize,
        resource_table_end: usize,
        current_index: usize,                    // Current index into cur_dir
        cur_dir: [CurrentDirectoryState<'a>; 3], // Arbitrary depth limit of 3 nested directories
        // Malformed images can point many directory entries at the same subdirectory, which makes
        // the number of enumerated entries grow multiplicatively while the file size only grows
        // additively. A well-formed directory never visits more entries than fit in the table.
        entry_budget: usize,
        finished: bool,
    }

    impl<'a> ImageResourceEnumerator<'a> {
        pub fn try_parse(
            image_resource: &'a ImageResource<'_>,
        ) -> Result<ImageResourceEnumerator<'a>, PEError> {
            // Should be a compile-time assert, but Rust doesn't have those yet.
            debug_assert!(size_of::<_ImageResourceDirectory>() >= 16);

            let resource_table_size = image_resource
                .resource_table_end
                .checked_sub(image_resource.resource_table_offset)
                .ok_or(PEError::FormatNotSupported(
                    "invalid resource table file range",
                ))?;
            if resource_table_size < size_of::<_ImageResourceDirectory>() {
                return Err(PEError::BufferSizeError(
                    resource_table_size,
                    0,
                    size_of::<_ImageResourceDirectory>(),
                ));
            }

            let image_file = image_resource.image();
            let buf = checked_slice(
                image_file,
                image_resource.resource_table_offset,
                resource_table_size,
            )?;

            let num_named_entries = read_u16(buf, 12)? as usize;
            let num_id_entries = read_u16(buf, 14)? as usize;

            Ok(ImageResourceEnumerator {
                image_file,
                section_headers_offset: image_resource.section_headers_offset,
                num_sections: image_resource.num_sections,
                resource_table_offset: image_resource.resource_table_offset,
                resource_table_end: image_resource.resource_table_end,
                current_index: 0,
                cur_dir: [
                    CurrentDirectoryState {
                        id: ResourceIdType::Id(0),
                        directory_offset: 0,
                        current_child_index: 0,
                        num_children: num_named_entries.checked_add(num_id_entries).ok_or(
                            PEError::FormatNotSupported("resource directory entry count overflow"),
                        )?,
                    },
                    // These two are lazy-initialized when we descend into subdirectories
                    CurrentDirectoryState {
                        id: ResourceIdType::Id(0),
                        directory_offset: 0,
                        current_child_index: 0,
                        num_children: 0,
                    },
                    CurrentDirectoryState {
                        id: ResourceIdType::Id(0),
                        directory_offset: 0,
                        current_child_index: 0,
                        num_children: 0,
                    },
                ],
                entry_budget: (resource_table_size / size_of::<_ImageResourceDirectoryEntry>())
                    .saturating_add(1),
                finished: false,
            })
        }
    }

    impl<'a> FusedIterator for ImageResourceEnumerator<'a> {}

    impl<'a> Iterator for ImageResourceEnumerator<'a> {
        type Item = Result<Resource<'a>, PEError>;

        fn next(&mut self) -> Option<Self::Item> {
            if self.finished {
                return None;
            }

            let item = self.next_entry();
            // Enumeration cannot meaningfully continue past an error or the end of the tree.
            if !matches!(item, Some(Ok(_))) {
                self.finished = true;
            }
            item
        }
    }

    impl<'a> ImageResourceEnumerator<'a> {
        fn next_entry(&mut self) -> Option<Result<Resource<'a>, PEError>> {
            'entries: loop {
                loop {
                    if self.cur_dir[self.current_index].current_child_index
                        >= self.cur_dir[self.current_index].num_children
                    {
                        // If the last item was the last in this directory, return to the parent directory
                        if self.current_index > 0 {
                            self.current_index -= 1;
                        } else {
                            return None;
                        }
                    } else {
                        break;
                    }
                }

                match self.entry_budget.checked_sub(1) {
                    Some(remaining) => self.entry_budget = remaining,
                    None => {
                        return Some(Err(PEError::FormatNotSupported(
                            "resource directory contains too many entries",
                        )));
                    }
                }

                let resource_table_size = match self
                    .resource_table_end
                    .checked_sub(self.resource_table_offset)
                {
                    Some(size) => size,
                    None => {
                        return Some(Err(PEError::FormatNotSupported(
                            "invalid resource table file range",
                        )));
                    }
                };
                let buf = match checked_slice(
                    self.image_file,
                    self.resource_table_offset,
                    resource_table_size,
                ) {
                    Ok(buf) => buf,
                    Err(error) => return Some(Err(error)),
                };
                let directory_offset = self.cur_dir[self.current_index].directory_offset;
                let i = self.cur_dir[self.current_index].current_child_index;

                self.cur_dir[self.current_index].current_child_index += 1;

                let cur_offset = match i
                    .checked_mul(size_of::<_ImageResourceDirectoryEntry>())
                    .and_then(|entry_offset| {
                        directory_offset
                            .checked_add(size_of::<_ImageResourceDirectory>())
                            .and_then(|offset| offset.checked_add(entry_offset))
                    }) {
                    Some(offset) => offset,
                    None => {
                        return Some(Err(PEError::FormatNotSupported(
                            "resource directory entry offset overflow",
                        )));
                    }
                };

                let entry_bytes =
                    match checked_slice(buf, cur_offset, size_of::<_ImageResourceDirectoryEntry>())
                    {
                        Ok(entry) => entry,
                        Err(error) => return Some(Err(error)),
                    };
                let entry = match _ImageResourceDirectoryEntry::ref_from_bytes(entry_bytes) {
                    Ok(entry) => entry,
                    Err(_) => {
                        return Some(Err(PEError::BufferSizeError(
                            buf.len(),
                            cur_offset,
                            size_of::<_ImageResourceDirectoryEntry>(),
                        )))
                    }
                };

                let id = if entry.u1.name & 0x8000_0000 != 0 {
                    // entry is a _NamedResourceEntry

                    let name_offset = entry.u1.name & 0x7FFF_FFFF;
                    match IndexedString::try_parse(buf, name_offset as usize) {
                        Ok(name) => ResourceIdType::Name(name),
                        Err(error) => return Some(Err(error)),
                    }
                } else {
                    // entry is a _IdResourceEntry
                    ResourceIdType::Id(entry.u1.name as u16)
                };

                if entry.u2.offset & 0x8000_0000 == 0 {
                    // entry is not a subdirectory
                    let offset_to_data_entry = entry.u2.offset as usize;

                    let entry_data_bytes = match checked_slice(
                        buf,
                        offset_to_data_entry,
                        size_of::<_ImageResourceDataEntry>(),
                    ) {
                        Ok(entry_data) => entry_data,
                        Err(error) => return Some(Err(error)),
                    };
                    let entry_data = match _ImageResourceDataEntry::ref_from_bytes(entry_data_bytes)
                    {
                        Ok(entry_data) => entry_data,
                        Err(_) => {
                            return Some(Err(PEError::BufferSizeError(
                                buf.len(),
                                offset_to_data_entry,
                                size_of::<_ImageResourceDataEntry>(),
                            )))
                        }
                    };

                    let rva_to_data = entry_data.offset_to_data;
                    let data_size = entry_data.size as usize;
                    let data_range = match file_range_for_rva(
                        self.image_file,
                        self.section_headers_offset,
                        self.num_sections,
                        rva_to_data,
                        data_size,
                    ) {
                        Ok(range) => range,
                        Err(error) => return Some(Err(error)),
                    };
                    let data = &self.image_file[data_range];

                    let mut rsrc_name = ResourceIdType::Id(0);
                    let mut rsrc_id = ResourceIdType::Id(0);
                    if self.current_index == 2 {
                        rsrc_name = self.cur_dir[1].id;
                        rsrc_id = self.cur_dir[2].id;
                    }

                    return Some(Ok(Resource {
                        name: rsrc_name,
                        id: rsrc_id,
                        data: ResourceData {
                            id,
                            code_page: entry_data.code_page,
                            buf: data,
                        },
                    }));
                } else {
                    if self.current_index >= self.cur_dir.len() - 1 {
                        return Some(Err(PEError::FormatNotSupported(
                            "resource directory nesting is too deep",
                        )));
                    }

                    let offset_to_subdirectory_entry = (entry.u2.offset & 0x7FFF_FFFF) as usize;
                    // A subdirectory that points back at a directory already on the current path
                    // would make the tree cyclic and the traversal non-terminating.
                    if self.cur_dir[..=self.current_index]
                        .iter()
                        .any(|dir| dir.directory_offset == offset_to_subdirectory_entry)
                    {
                        return Some(Err(PEError::FormatNotSupported(
                            "resource directory contains a cycle",
                        )));
                    }

                    let named_entries_offset = match offset_to_subdirectory_entry.checked_add(12) {
                        Some(offset) => offset,
                        None => {
                            return Some(Err(PEError::FormatNotSupported(
                                "resource subdirectory offset overflow",
                            )))
                        }
                    };
                    let id_entries_offset = match offset_to_subdirectory_entry.checked_add(14) {
                        Some(offset) => offset,
                        None => {
                            return Some(Err(PEError::FormatNotSupported(
                                "resource subdirectory offset overflow",
                            )))
                        }
                    };
                    let num_named_entries = match read_u16(buf, named_entries_offset) {
                        Ok(count) => count as usize,
                        Err(error) => return Some(Err(error)),
                    };
                    let num_id_entries = match read_u16(buf, id_entries_offset) {
                        Ok(count) => count as usize,
                        Err(error) => return Some(Err(error)),
                    };
                    let num_children = match num_named_entries.checked_add(num_id_entries) {
                        Some(count) => count,
                        None => {
                            return Some(Err(PEError::FormatNotSupported(
                                "resource directory entry count overflow",
                            )))
                        }
                    };

                    self.current_index += 1;
                    self.cur_dir[self.current_index] = CurrentDirectoryState {
                        id,
                        directory_offset: offset_to_subdirectory_entry,
                        current_child_index: 0,
                        num_children,
                    };

                    continue 'entries;
                }
            }
        }
    }

    #[cfg(feature = "std")]
    pub fn find_resource_directory_from_pe(
        filename: &str,
    ) -> Result<ImageResource<'static>, PEError> {
        let file =
            std::fs::File::open(filename).map_err(|e| PEError::BadResourceString(e.to_string()))?;
        let mapped = unsafe {
            memmap2::Mmap::map(&file).map_err(|e| PEError::BadResourceString(e.to_string()))?
        };
        find_resource_directory_from_source(ImageSource::Mapped(mapped))
    }

    pub fn find_resource_directory_from_bytes<'a>(
        buf: &'a [u8],
    ) -> Result<ImageResource<'a>, PEError> {
        find_resource_directory_from_source(ImageSource::Borrowed(buf))
    }

    fn find_resource_directory_from_source<'data>(
        image_file: ImageSource<'data>,
    ) -> Result<ImageResource<'data>, PEError> {
        let buf = image_file.as_slice();

        // ---- IMAGE_DOS_HEADER ----
        let dos_header_size = size_of::<_ImageDosHeader>();
        if buf.len() < dos_header_size {
            return Err(PEError::BufferSizeError(buf.len(), 0, dos_header_size));
        }

        let dos = _ImageDosHeader::ref_from_bytes(&buf[..dos_header_size])
            .map_err(|_| PEError::BufferSizeError(buf.len(), 0, dos_header_size))?;
        if dos.e_magic != IMAGE_DOS_SIGNATURE {
            return Err(PEError::FormatNotSupported("not a PE/MZ executable"));
        }

        // ---- IMAGE_NT_HEADERS (signature + IMAGE_FILE_HEADER + IMAGE_OPTIONAL_HEADER) ----
        let nt_offset = dos.e_lfanew as usize;
        let file_header_offset = nt_offset
            .checked_add(size_of::<u32>())
            .ok_or(PEError::FormatNotSupported("e_lfanew overflow"))?;
        let optional_header_offset = file_header_offset
            .checked_add(size_of::<_ImageFileHeader>())
            .ok_or(PEError::FormatNotSupported("e_lfanew overflow"))?;

        if buf.len() < optional_header_offset {
            return Err(PEError::BufferSizeError(
                buf.len(),
                nt_offset,
                size_of::<u32>() + size_of::<_ImageFileHeader>(),
            ));
        }

        let signature = *u32::ref_from_bytes(&buf[nt_offset..nt_offset + size_of::<u32>()])
            .map_err(|_| PEError::BufferSizeError(buf.len(), nt_offset, size_of::<u32>()))?;
        if signature != IMAGE_NT_SIGNATURE {
            return Err(PEError::FormatNotSupported("not a PE executable"));
        }

        let file_header = _ImageFileHeader::ref_from_bytes(
            &buf[file_header_offset..file_header_offset + size_of::<_ImageFileHeader>()],
        )
        .map_err(|_| {
            PEError::BufferSizeError(buf.len(), file_header_offset, size_of::<_ImageFileHeader>())
        })?;

        let size_of_optional_header = file_header.size_of_optional_header as usize;
        let optional_header_end = optional_header_offset
            .checked_add(size_of_optional_header)
            .ok_or(PEError::FormatNotSupported("optional header overflow"))?;
        if buf.len() < optional_header_end {
            return Err(PEError::BufferSizeError(
                buf.len(),
                optional_header_offset,
                size_of_optional_header,
            ));
        }

        let optional_header = &buf[optional_header_offset..optional_header_end];

        // ---- IMAGE_OPTIONAL_HEADER magic + DataDirectory ----
        if optional_header.len() < size_of::<u16>() {
            return Err(PEError::BufferSizeError(
                optional_header.len(),
                0,
                size_of::<u16>(),
            ));
        }
        let magic = *u16::ref_from_bytes(&optional_header[..size_of::<u16>()])
            .map_err(|_| PEError::BufferSizeError(optional_header.len(), 0, size_of::<u16>()))?;

        let data_directory_offset = match magic {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => OPTIONAL_HEADER32_DATA_DIRECTORY_OFFSET,
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => OPTIONAL_HEADER64_DATA_DIRECTORY_OFFSET,
            _ => {
                return Err(PEError::FormatNotSupported(
                    "unknown PE optional header magic",
                ));
            }
        };

        // NumberOfRvaAndSizes is the u32 immediately preceding the DataDirectory array.
        let num_rva_offset = data_directory_offset - size_of::<u32>();
        if optional_header.len() < data_directory_offset {
            return Err(PEError::BufferSizeError(
                optional_header.len(),
                num_rva_offset,
                size_of::<u32>(),
            ));
        }
        let number_of_rva_and_sizes = *u32::ref_from_bytes(
            &optional_header[num_rva_offset..num_rva_offset + size_of::<u32>()],
        )
        .map_err(|_| {
            PEError::BufferSizeError(optional_header.len(), num_rva_offset, size_of::<u32>())
        })? as usize;

        let data_dirs = &optional_header[data_directory_offset..];
        let total_dirs_bytes = number_of_rva_and_sizes
            .checked_mul(size_of::<_ImageDataDirectory>())
            .ok_or(PEError::FormatNotSupported("data directory count overflow"))?;
        if data_dirs.len() < total_dirs_bytes {
            return Err(PEError::BufferSizeError(
                optional_header.len(),
                data_directory_offset,
                total_dirs_bytes,
            ));
        }

        let read_data_directory = |index: usize| -> Option<&_ImageDataDirectory> {
            if index >= number_of_rva_and_sizes {
                return None;
            }
            let start = index * size_of::<_ImageDataDirectory>();
            _ImageDataDirectory::ref_from_bytes(
                &data_dirs[start..start + size_of::<_ImageDataDirectory>()],
            )
            .ok()
        };

        // Reject .NET / CLR images, mirroring the previous goblin-based guard.
        if let Some(clr) = read_data_directory(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR) {
            if clr.virtual_address != 0 && clr.size != 0 {
                return Err(PEError::FormatNotSupported(".NET assembly"));
            }
        }

        let resource_table = read_data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
            .filter(|d| d.virtual_address != 0 && d.size != 0)
            .ok_or(PEError::NoResourceTable())?;
        let resource_table_rva = resource_table.virtual_address;
        let resource_table_size = resource_table.size as usize;

        // ---- IMAGE_SECTION_HEADERs ----
        let section_headers_offset = optional_header_end;
        let num_sections = file_header.number_of_sections as usize;
        let sections_total = num_sections
            .checked_mul(size_of::<_ImageSectionHeader>())
            .ok_or(PEError::FormatNotSupported("section count overflow"))?;
        let sections_end = section_headers_offset
            .checked_add(sections_total)
            .ok_or(PEError::FormatNotSupported("section table overflow"))?;
        if buf.len() < sections_end {
            return Err(PEError::BufferSizeError(
                buf.len(),
                section_headers_offset,
                sections_total,
            ));
        }

        // The resource data-directory RVA may begin anywhere in a section. Only
        // bytes backed by SizeOfRawData are available in an on-disk PE image.
        let resource_table_range = file_range_for_rva(
            buf,
            section_headers_offset,
            num_sections,
            resource_table_rva,
            resource_table_size,
        )?;

        Ok(ImageResource {
            image_file,
            section_headers_offset,
            num_sections,
            resource_table_offset: resource_table_range.start,
            resource_table_end: resource_table_range.end,
        })
    }
}
