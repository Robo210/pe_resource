extern crate pe_resource;
extern crate std;

#[cfg(test)]
mod functional {
    use core::iter::FromIterator;
    use pe_resource::parser;

    fn read_pe_image(filename: &str) -> std::vec::Vec<u8> {
        std::fs::read(filename).expect("failed to read test PE image")
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn wevtapi() -> Result<(), parser::PEError> {
        let image = read_pe_image("C:\\windows\\system32\\wevtapi.dll");
        let resource = parser::find_resource_directory_from_bytes(&image)?;

        let pmres_data = resource.find(&"WEVT_TEMPLATE", &"#1")?;

        assert_eq!(core::str::from_utf8(&pmres_data.buf[0..4]).unwrap(), "CRIM");
        assert!(pmres_data.id.eq(&0x409u16));

        Ok(())
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn wevtsvc() -> Result<(), parser::PEError> {
        let image = read_pe_image("C:\\windows\\system32\\wevtsvc.dll");
        let resource = parser::find_resource_directory_from_bytes(&image)?;

        let pmres_data = resource.find(&"WEVT_TEMPLATE", &"#1")?;

        assert_eq!(core::str::from_utf8(&pmres_data.buf[0..4]).unwrap(), "CRIM");
        assert!(pmres_data.id.eq(&0x409u16));

        Ok(())
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn wevtapi_enum() -> Result<(), parser::PEError> {
        let image = read_pe_image("C:\\windows\\system32\\wevtapi.dll");
        let resources = parser::find_resource_directory_from_bytes(&image)?;

        let resource_iter = resources.try_into_iter()?;
        for resource in resource_iter {
            let resource = resource?;
            std::println!(
                "Enumerated resource: {}/{}/{}",
                resource.name,
                resource.id,
                std::string::String::from_iter(resources.to_chars(resource.data.id))
            );
        }

        Ok(())
    }
}
