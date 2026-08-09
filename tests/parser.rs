use pe_resource::parser;

const NT_OFFSET: usize = 0x80;
const OPTIONAL_HEADER_SIZE: usize = 0xE0;
const OPTIONAL_HEADER_OFFSET: usize = NT_OFFSET + 4 + 20;
const SECTION_HEADERS_OFFSET: usize = OPTIONAL_HEADER_OFFSET + OPTIONAL_HEADER_SIZE;
const RESOURCE_RVA: u32 = 0x1040;
const RESOURCE_RAW_OFFSET: usize = 0x240;
const RESOURCE_DIRECTORY_SIZE: u32 = 0x80;
const ROOT_ENTRY_OFFSET: usize = RESOURCE_RAW_OFFSET + 16;
const LEAF_ENTRY_OFFSET: usize = RESOURCE_RAW_OFFSET + 64;
const DATA_ENTRY_OFFSET: usize = RESOURCE_RAW_OFFSET + 72;

fn write_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_section(
    image: &mut [u8],
    index: usize,
    name: &[u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
) {
    let offset = SECTION_HEADERS_OFFSET + index * 40;
    image[offset..offset + 8].copy_from_slice(name);
    write_u32(image, offset + 8, virtual_size);
    write_u32(image, offset + 12, virtual_address);
    write_u32(image, offset + 16, raw_size);
    write_u32(image, offset + 20, raw_offset);
}

fn pe_with_resources(cross_section_payload: bool, resource_virtual_size: u32) -> Vec<u8> {
    let section_count = if cross_section_payload { 2 } else { 1 };
    let mut image = vec![0; if cross_section_payload { 0x600 } else { 0x400 }];

    write_u16(&mut image, 0, 0x5A4D);
    write_u32(&mut image, 60, NT_OFFSET as u32);
    write_u32(&mut image, NT_OFFSET, 0x0000_4550);

    let file_header = NT_OFFSET + 4;
    write_u16(&mut image, file_header, 0x014C);
    write_u16(&mut image, file_header + 2, section_count);
    write_u16(&mut image, file_header + 16, OPTIONAL_HEADER_SIZE as u16);

    write_u16(&mut image, OPTIONAL_HEADER_OFFSET, 0x010B);
    write_u32(&mut image, OPTIONAL_HEADER_OFFSET + 92, 16);
    let resource_directory = OPTIONAL_HEADER_OFFSET + 96 + 2 * 8;
    write_u32(&mut image, resource_directory, RESOURCE_RVA);
    write_u32(&mut image, resource_directory + 4, RESOURCE_DIRECTORY_SIZE);

    write_section(
        &mut image,
        0,
        b".rsrc\0\0\0",
        resource_virtual_size,
        0x1000,
        0x200,
        0x200,
    );
    if cross_section_payload {
        write_section(&mut image, 1, b".data\0\0\0", 0x200, 0x2000, 0x200, 0x400);
    }

    write_u16(&mut image, RESOURCE_RAW_OFFSET + 14, 1);
    write_u32(&mut image, ROOT_ENTRY_OFFSET, 10);
    write_u32(&mut image, ROOT_ENTRY_OFFSET + 4, 0x8000_0018);

    write_u16(&mut image, RESOURCE_RAW_OFFSET + 24 + 14, 1);
    write_u32(&mut image, RESOURCE_RAW_OFFSET + 40, 1);
    write_u32(&mut image, RESOURCE_RAW_OFFSET + 44, 0x8000_0030);

    write_u16(&mut image, RESOURCE_RAW_OFFSET + 48 + 14, 1);
    write_u32(&mut image, LEAF_ENTRY_OFFSET, 0x409);
    write_u32(&mut image, LEAF_ENTRY_OFFSET + 4, 72);

    let (payload_rva, payload_offset) = if cross_section_payload {
        (0x2000, 0x400)
    } else {
        (0x10C0, 0x2C0)
    };
    write_u32(&mut image, DATA_ENTRY_OFFSET, payload_rva);
    write_u32(&mut image, DATA_ENTRY_OFFSET + 4, 4);
    image[payload_offset..payload_offset + 4].copy_from_slice(b"DATA");

    image
}

fn assert_iteration_error(image: &[u8]) {
    let resources = parser::find_resource_directory_from_bytes(image).unwrap();
    let mut entries = resources.try_into_iter().unwrap();
    assert!(matches!(entries.next(), Some(Err(_))));
}

#[test]
fn resource_directory_may_start_inside_a_larger_section() {
    let image = pe_with_resources(false, 0x300);
    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();
    let data = resources.find(&10u16, &1u16).unwrap();

    assert_eq!(data.buf, b"DATA");
    assert_eq!(data.id, 0x409u16);
}

#[test]
fn virtual_section_size_may_exceed_raw_size() {
    let image = pe_with_resources(false, 0x1000);
    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();

    assert_eq!(resources.find(&10u16, &1u16).unwrap().buf, b"DATA");
}

#[test]
fn resource_payload_rva_is_resolved_against_its_own_section() {
    let image = pe_with_resources(true, 0x300);
    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();

    assert_eq!(resources.find(&10u16, &1u16).unwrap().buf, b"DATA");
}

#[test]
fn resource_directory_must_be_backed_by_raw_section_data() {
    let mut image = pe_with_resources(false, 0x1000);
    let resource_directory = OPTIONAL_HEADER_OFFSET + 96 + 2 * 8;
    write_u32(&mut image, resource_directory + 4, 0x200);

    assert!(parser::find_resource_directory_from_bytes(&image).is_err());
}

#[test]
fn resource_directory_must_fit_the_virtual_section_range() {
    let image = pe_with_resources(false, 0x80);

    assert!(parser::find_resource_directory_from_bytes(&image).is_err());
}

#[test]
fn malformed_resource_offsets_return_errors_instead_of_panicking() {
    let mut bad_name = pe_with_resources(false, 0x300);
    write_u32(&mut bad_name, ROOT_ENTRY_OFFSET, 0xFFFF_FFFF);
    assert_iteration_error(&bad_name);

    let mut bad_subdirectory = pe_with_resources(false, 0x300);
    write_u32(&mut bad_subdirectory, ROOT_ENTRY_OFFSET + 4, 0xFFFF_FFFF);
    assert_iteration_error(&bad_subdirectory);

    let mut bad_data_entry = pe_with_resources(false, 0x300);
    write_u32(&mut bad_data_entry, LEAF_ENTRY_OFFSET + 4, 0x7FFF_FFFF);
    assert_iteration_error(&bad_data_entry);

    let mut bad_payload_rva = pe_with_resources(false, 0x300);
    write_u32(&mut bad_payload_rva, DATA_ENTRY_OFFSET, 0x500);
    assert_iteration_error(&bad_payload_rva);
}

#[test]
fn excessive_resource_directory_nesting_returns_an_error() {
    let mut image = pe_with_resources(false, 0x300);
    write_u32(&mut image, LEAF_ENTRY_OFFSET + 4, 0x8000_0058);

    assert_iteration_error(&image);
}

#[test]
fn invalid_name_reports_an_error_and_iterator_remains_fused() {
    let mut image = pe_with_resources(false, 0x300);
    write_u32(&mut image, ROOT_ENTRY_OFFSET, 0xFFFF_FFFF);

    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();
    let mut entries = resources.try_into_iter().unwrap();
    assert!(matches!(entries.next(), Some(Err(_))));
    assert!(entries.next().is_none());
    assert!(entries.next().is_none());
}

#[test]
fn cyclic_resource_directories_return_an_error() {
    // A root entry that points back at the root directory itself.
    let mut self_cycle = pe_with_resources(false, 0x300);
    write_u32(&mut self_cycle, ROOT_ENTRY_OFFSET + 4, 0x8000_0000);
    assert_iteration_error(&self_cycle);

    // A second level entry that points back at the directory containing it.
    let mut nested_cycle = pe_with_resources(false, 0x300);
    write_u32(&mut nested_cycle, RESOURCE_RAW_OFFSET + 44, 0x8000_0018);
    assert_iteration_error(&nested_cycle);
}

#[test]
fn many_empty_sibling_subdirectories_terminate_without_deep_recursion() {
    let mut image = pe_with_resources(false, 0x300);

    // Every root entry descends into the same all-zero (childless) directory at 0x50. Each of
    // these used to add a stack frame, so the depth grew with the sibling count.
    write_u16(&mut image, RESOURCE_RAW_OFFSET + 14, 8);
    for i in 0..8u32 {
        let entry = ROOT_ENTRY_OFFSET + (i as usize) * 8;
        write_u32(&mut image, entry, i);
        write_u32(&mut image, entry + 4, 0x8000_0050);
    }

    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();
    let entries: Vec<_> = resources.try_into_iter().unwrap().collect();

    assert!(entries.is_empty());
}

#[test]
fn repeated_subdirectory_references_are_capped() {
    let mut image = pe_with_resources(false, 0x300);

    // 8 root entries that all descend into the same 2 entry directory. Without a cap the item
    // count is the product of the child counts while the file size is only their sum.
    write_u16(&mut image, RESOURCE_RAW_OFFSET + 14, 8);
    for i in 0..8u32 {
        let entry = ROOT_ENTRY_OFFSET + (i as usize) * 8;
        write_u32(&mut image, entry, i);
        write_u32(&mut image, entry + 4, 0x8000_0050);
    }

    write_u16(&mut image, RESOURCE_RAW_OFFSET + 0x50 + 14, 2);
    for j in 0..2u32 {
        let entry = RESOURCE_RAW_OFFSET + 0x60 + (j as usize) * 8;
        write_u32(&mut image, entry, j);
        write_u32(&mut image, entry + 4, 0x70);
    }

    write_u32(&mut image, RESOURCE_RAW_OFFSET + 0x70, 0x10C0);
    write_u32(&mut image, RESOURCE_RAW_OFFSET + 0x74, 4);

    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();
    let mut entries = resources.try_into_iter().unwrap();

    let mut found = 0;
    let error = loop {
        match entries.next() {
            Some(Ok(_)) => found += 1,
            Some(Err(error)) => break Some(error),
            None => break None,
        }
    };

    assert!(found > 0);
    assert!(error.is_some(), "expected the entry budget to be enforced");
    assert!(found < 16, "expected fewer entries than the 8 x 2 product");
    assert!(entries.next().is_none());
}

#[test]
fn wide_sibling_fan_out_does_not_exhaust_the_stack() {
    // 65535 sibling entries that all descend into the same childless directory. Each descent used
    // to consume a stack frame before the next sibling was processed, so this shape overflowed the
    // stack even though the nesting depth never exceeded one level.
    const RSRC_RAW_OFFSET: usize = 0x400;
    const RSRC_SIZE: u32 = 0x9_0000;
    const ENTRY_COUNT: usize = 0xFFFF;
    const EMPTY_DIR_OFFSET: u32 = 0x8_0000;

    let mut image = vec![0u8; RSRC_RAW_OFFSET + RSRC_SIZE as usize];

    write_u16(&mut image, 0, 0x5A4D);
    write_u32(&mut image, 60, NT_OFFSET as u32);
    write_u32(&mut image, NT_OFFSET, 0x0000_4550);

    let file_header = NT_OFFSET + 4;
    write_u16(&mut image, file_header, 0x014C);
    write_u16(&mut image, file_header + 2, 1);
    write_u16(&mut image, file_header + 16, OPTIONAL_HEADER_SIZE as u16);

    write_u16(&mut image, OPTIONAL_HEADER_OFFSET, 0x010B);
    write_u32(&mut image, OPTIONAL_HEADER_OFFSET + 92, 16);
    let resource_directory = OPTIONAL_HEADER_OFFSET + 96 + 2 * 8;
    write_u32(&mut image, resource_directory, 0x1000);
    write_u32(&mut image, resource_directory + 4, RSRC_SIZE);

    write_section(
        &mut image,
        0,
        b".rsrc\0\0\0",
        RSRC_SIZE,
        0x1000,
        RSRC_SIZE,
        RSRC_RAW_OFFSET as u32,
    );

    write_u16(&mut image, RSRC_RAW_OFFSET + 14, ENTRY_COUNT as u16);
    for i in 0..ENTRY_COUNT {
        let entry = RSRC_RAW_OFFSET + 16 + i * 8;
        write_u32(&mut image, entry, i as u32);
        write_u32(&mut image, entry + 4, 0x8000_0000 | EMPTY_DIR_OFFSET);
    }

    let resources = parser::find_resource_directory_from_bytes(&image).unwrap();
    let entries = resources.try_into_iter().unwrap();

    assert_eq!(entries.count(), 0);
}

#[test]
fn truncated_images_return_errors_instead_of_panicking() {
    assert!(parser::find_resource_directory_from_bytes(&[]).is_err());
    assert!(parser::find_resource_directory_from_bytes(&[0x4D]).is_err());
    assert!(parser::find_resource_directory_from_bytes(&[0x4D, 0x5A]).is_err());
    assert!(parser::find_resource_directory_from_bytes(&[0; 64]).is_err());

    let image = pe_with_resources(false, 0x300);
    for length in [
        0x40,
        NT_OFFSET,
        NT_OFFSET + 4,
        OPTIONAL_HEADER_OFFSET,
        SECTION_HEADERS_OFFSET,
        SECTION_HEADERS_OFFSET + 20,
        RESOURCE_RAW_OFFSET,
        RESOURCE_RAW_OFFSET + 8,
        DATA_ENTRY_OFFSET,
    ] {
        let truncated = &image[..length];
        if let Ok(resources) = parser::find_resource_directory_from_bytes(truncated) {
            if let Ok(entries) = resources.try_into_iter() {
                for entry in entries {
                    let _ = entry;
                }
            }
        }
    }
}

#[test]
fn partially_valid_offsets_return_errors_instead_of_panicking() {
    // A name at a readable offset whose declared length runs past the resource table.
    let mut oversized_name = pe_with_resources(false, 0x300);
    write_u32(&mut oversized_name, ROOT_ENTRY_OFFSET, 0x8000_0070);
    write_u16(&mut oversized_name, RESOURCE_RAW_OFFSET + 0x70, 0xFFFF);
    assert_iteration_error(&oversized_name);

    // A payload RVA inside the section whose size runs past the raw section data.
    let mut oversized_payload = pe_with_resources(false, 0x1000);
    write_u32(&mut oversized_payload, DATA_ENTRY_OFFSET + 4, 0x200);
    assert_iteration_error(&oversized_payload);

    // A payload size that would overflow when added to the section relative offset.
    let mut overflowing_payload = pe_with_resources(false, 0x300);
    write_u32(&mut overflowing_payload, DATA_ENTRY_OFFSET + 4, 0xFFFF_FFF0);
    assert_iteration_error(&overflowing_payload);
}
