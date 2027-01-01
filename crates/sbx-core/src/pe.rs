//! Minimal PE header and export table parsing for selecting and injecting
//! matching-architecture hook DLLs (`sbx_hook.dll` for x64, `sbx_hook32.dll` for x86).

/// 64-bit hook DLL file name.
pub const HOOK_DLL_64: &str = "sbx_hook.dll";
/// 32-bit (WoW64) hook DLL file name.
pub const HOOK_DLL_32: &str = "sbx_hook32.dll";

/// COFF machine type for 32-bit x86 images.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
/// COFF machine type for 64-bit x86-64 images.
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// COFF machine type for 64-bit ARM images.
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

const DOS_MAGIC: &[u8; 2] = b"MZ";
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const PE32_MAGIC: u16 = 0x010b;
const PE32PLUS_MAGIC: u16 = 0x020b;

const DOS_E_LFANEW_OFFSET: usize = 0x3c;
const COFF_HEADER_LEN: usize = 20;
const EXPORT_DIR_MIN_LEN: usize = 40;

/// Supported Windows process/DLL architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X64,
    X86,
}

impl Arch {
    /// Architecture of the currently compiled binary.
    pub const fn current() -> Self {
        if cfg!(target_pointer_width = "64") {
            Arch::X64
        } else {
            Arch::X86
        }
    }

    /// Expected hook DLL filename for this architecture.
    pub const fn hook_dll(self) -> &'static str {
        match self {
            Arch::X64 => HOOK_DLL_64,
            Arch::X86 => HOOK_DLL_32,
        }
    }

    /// Human-readable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Arch::X64 => "x64",
            Arch::X86 => "x86",
        }
    }

    /// Convert a `IsWow64Process` result on 64-bit Windows into a target [`Arch`].
    pub const fn from_wow64(is_wow64: bool) -> Self {
        if is_wow64 {
            Arch::X86
        } else {
            Arch::X64
        }
    }

    /// Map a COFF `Machine` field to a supported [`Arch`].
    pub const fn from_pe_machine(machine: u16) -> Option<Self> {
        match machine {
            IMAGE_FILE_MACHINE_AMD64 => Some(Arch::X64),
            IMAGE_FILE_MACHINE_I386 => Some(Arch::X86),
            _ => None,
        }
    }
}

/// Location of a PE image's export directory (relative to the module base).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportDirectory {
    pub rva: u32,
    pub size: u32,
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn pe_header_offset(bytes: &[u8]) -> Option<usize> {
    if bytes.get(..2)? != DOS_MAGIC {
        return None;
    }
    let e_lfanew = read_u32_le(bytes, DOS_E_LFANEW_OFFSET)? as usize;
    if bytes.get(e_lfanew..e_lfanew.checked_add(4)?)? != PE_SIGNATURE {
        return None;
    }
    Some(e_lfanew)
}

/// Determine the supported [`Arch`] from the leading bytes of a PE image
/// (file on disk or memory mapped at a module base). At least the first
/// `e_lfanew + 24` bytes are required.
pub fn parse_pe_arch(bytes: &[u8]) -> Option<Arch> {
    let pe_off = pe_header_offset(bytes)?;
    let machine = read_u16_le(bytes, pe_off.checked_add(4)?)?;
    Arch::from_pe_machine(machine)
}

/// Parse the [`Arch`] and [`ExportDirectory`] entry from a PE image header buffer.
pub fn parse_export_directory(bytes: &[u8]) -> Option<(Arch, ExportDirectory)> {
    let pe_off = pe_header_offset(bytes)?;
    let coff_off = pe_off.checked_add(4)?;
    let machine = read_u16_le(bytes, coff_off)?;
    let arch = Arch::from_pe_machine(machine)?;
    let opt_size = read_u16_le(bytes, coff_off.checked_add(16)?)? as usize;
    let opt_off = coff_off.checked_add(COFF_HEADER_LEN)?;
    if opt_off.checked_add(opt_size)? > bytes.len() {
        return None;
    }
    let magic = read_u16_le(bytes, opt_off)?;
    let (num_rva_off, data_dir0_off) = match magic {
        PE32_MAGIC => (opt_off.checked_add(92)?, opt_off.checked_add(96)?),
        PE32PLUS_MAGIC => (opt_off.checked_add(108)?, opt_off.checked_add(112)?),
        _ => return None,
    };
    let num_rvas = read_u32_le(bytes, num_rva_off)?;
    if num_rvas == 0 {
        return None;
    }
    let rva = read_u32_le(bytes, data_dir0_off)?;
    let size = read_u32_le(bytes, data_dir0_off.checked_add(4)?)?;
    if rva == 0 || size < EXPORT_DIR_MIN_LEN as u32 {
        return None;
    }
    Some((arch, ExportDirectory { rva, size }))
}

/// Resolve an exported symbol's RVA from a contiguous slice containing the
/// module's export directory starting at `export_base_rva`.
///
/// Forwarded exports (whose target RVA points inside the export directory
/// itself) are rejected and return `None`.
pub fn find_export_rva(export_section: &[u8], export_base_rva: u32, name: &str) -> Option<u32> {
    if export_section.len() < EXPORT_DIR_MIN_LEN {
        return None;
    }
    let export_end_rva = export_base_rva.checked_add(export_section.len() as u32)?;
    let to_offset = |rva: u32| -> Option<usize> {
        if rva < export_base_rva || rva >= export_end_rva {
            return None;
        }
        Some((rva - export_base_rva) as usize)
    };

    let num_functions = read_u32_le(export_section, 20)?;
    let num_names = read_u32_le(export_section, 24)?;
    let addr_functions_rva = read_u32_le(export_section, 28)?;
    let addr_names_rva = read_u32_le(export_section, 32)?;
    let addr_ordinals_rva = read_u32_le(export_section, 36)?;

    let funcs_off = to_offset(addr_functions_rva)?;
    let names_off = to_offset(addr_names_rva)?;
    let ords_off = to_offset(addr_ordinals_rva)?;

    let target_bytes = name.as_bytes();
    for i in 0..num_names {
        let name_rva = read_u32_le(export_section, names_off.checked_add((i as usize).checked_mul(4)?)?)?;
        let name_off = to_offset(name_rva)?;
        let tail = export_section.get(name_off..)?;
        let nul_pos = tail.iter().position(|&b| b == 0)?;
        if &tail[..nul_pos] != target_bytes {
            continue;
        }
        let ord_index = read_u16_le(export_section, ords_off.checked_add((i as usize).checked_mul(2)?)?)?;
        if u32::from(ord_index) >= num_functions {
            return None;
        }
        let fn_rva =
            read_u32_le(export_section, funcs_off.checked_add((ord_index as usize).checked_mul(4)?)?)?;
        // Reject forwarded exports whose RVA points back inside the export directory.
        if fn_rva == 0 || (fn_rva >= export_base_rva && fn_rva < export_end_rva) {
            return None;
        }
        return Some(fn_rva);
    }
    None
}

/// Build the full path to the hook DLL for `target` inside a box `root`.
pub fn hook_dll_for_root(root: &str, target: Arch) -> String {
    format!("{}\\{}", root.trim_end_matches('\\'), target.hook_dll())
}

/// Pick the NUL-terminated UTF-16 DLL path matching `target`.
pub fn select_hook_dll<'a>(
    target: Arch,
    dll_64: Option<&'a [u16]>,
    dll_32: Option<&'a [u16]>,
) -> Result<&'a [u16], &'static str> {
    match target {
        Arch::X64 => dll_64.ok_or("64-bit hook DLL (sbx_hook.dll) is not available"),
        Arch::X86 => dll_32.ok_or(
            "32-bit hook DLL (sbx_hook32.dll) is not available; build it with \
             `cargo build --release -p sbx-hook --target i686-pc-windows-msvc`",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pe(machine: u16, is_pe32plus: bool, export_rva: u32, export_size: u32) -> Vec<u8> {
        let pe_off = 0x80usize;
        let opt_size = if is_pe32plus { 0xf0usize } else { 0xe0usize };
        let mut buf = vec![0u8; pe_off + 4 + COFF_HEADER_LEN + opt_size];
        buf[0..2].copy_from_slice(DOS_MAGIC);
        buf[DOS_E_LFANEW_OFFSET..DOS_E_LFANEW_OFFSET + 4].copy_from_slice(&(pe_off as u32).to_le_bytes());
        buf[pe_off..pe_off + 4].copy_from_slice(PE_SIGNATURE);
        buf[pe_off + 4..pe_off + 6].copy_from_slice(&machine.to_le_bytes());
        buf[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());
        let opt_off = pe_off + 24;
        let magic = if is_pe32plus { PE32PLUS_MAGIC } else { PE32_MAGIC };
        buf[opt_off..opt_off + 2].copy_from_slice(&magic.to_le_bytes());
        let (num_rva_off, dir0_off) =
            if is_pe32plus { (opt_off + 108, opt_off + 112) } else { (opt_off + 92, opt_off + 96) };
        buf[num_rva_off..num_rva_off + 4].copy_from_slice(&16u32.to_le_bytes());
        buf[dir0_off..dir0_off + 4].copy_from_slice(&export_rva.to_le_bytes());
        buf[dir0_off + 4..dir0_off + 8].copy_from_slice(&export_size.to_le_bytes());
        buf
    }

    fn make_export_section(base_rva: u32, entries: &[(&str, u32)]) -> Vec<u8> {
        let count = entries.len() as u32;
        let funcs_off = EXPORT_DIR_MIN_LEN;
        let names_off = funcs_off + entries.len() * 4;
        let ords_off = names_off + entries.len() * 4;
        let mut strings_off = ords_off + entries.len() * 2;
        let mut total = strings_off;
        for (name, _) in entries {
            total += name.len() + 1;
        }
        let mut buf = vec![0u8; total];
        buf[20..24].copy_from_slice(&count.to_le_bytes()); // NumberOfFunctions
        buf[24..28].copy_from_slice(&count.to_le_bytes()); // NumberOfNames
        buf[28..32].copy_from_slice(&(base_rva + funcs_off as u32).to_le_bytes());
        buf[32..36].copy_from_slice(&(base_rva + names_off as u32).to_le_bytes());
        buf[36..40].copy_from_slice(&(base_rva + ords_off as u32).to_le_bytes());

        for (i, (name, fn_rva)) in entries.iter().enumerate() {
            let f = funcs_off + i * 4;
            let n = names_off + i * 4;
            let o = ords_off + i * 2;
            buf[f..f + 4].copy_from_slice(&fn_rva.to_le_bytes());
            buf[n..n + 4].copy_from_slice(&(base_rva + strings_off as u32).to_le_bytes());
            buf[o..o + 2].copy_from_slice(&(i as u16).to_le_bytes());
            buf[strings_off..strings_off + name.len()].copy_from_slice(name.as_bytes());
            buf[strings_off + name.len()] = 0;
            strings_off += name.len() + 1;
        }
        buf
    }

    #[test]
    fn arch_helpers() {
        assert_eq!(Arch::X64.hook_dll(), "sbx_hook.dll");
        assert_eq!(Arch::X86.hook_dll(), "sbx_hook32.dll");
        assert_eq!(Arch::X64.as_str(), "x64");
        assert_eq!(Arch::X86.as_str(), "x86");
        assert_eq!(Arch::from_wow64(true), Arch::X86);
        assert_eq!(Arch::from_wow64(false), Arch::X64);
        assert_eq!(Arch::from_pe_machine(IMAGE_FILE_MACHINE_AMD64), Some(Arch::X64));
        assert_eq!(Arch::from_pe_machine(IMAGE_FILE_MACHINE_I386), Some(Arch::X86));
        assert_eq!(Arch::from_pe_machine(IMAGE_FILE_MACHINE_ARM64), None);
    }

    #[test]
    fn parses_pe32_and_pe32plus_arch_and_exports() {
        let pe32 = make_pe(IMAGE_FILE_MACHINE_I386, false, 0x2000, 0x100);
        assert_eq!(parse_pe_arch(&pe32), Some(Arch::X86));
        assert_eq!(
            parse_export_directory(&pe32),
            Some((Arch::X86, ExportDirectory { rva: 0x2000, size: 0x100 }))
        );

        let pe64 = make_pe(IMAGE_FILE_MACHINE_AMD64, true, 0x4000, 0x240);
        assert_eq!(parse_pe_arch(&pe64), Some(Arch::X64));
        assert_eq!(
            parse_export_directory(&pe64),
            Some((Arch::X64, ExportDirectory { rva: 0x4000, size: 0x240 }))
        );

        let arm64 = make_pe(IMAGE_FILE_MACHINE_ARM64, true, 0x4000, 0x100);
        assert_eq!(parse_pe_arch(&arm64), None);
        assert_eq!(parse_export_directory(&arm64), None);
    }

    #[test]
    fn rejects_invalid_or_truncated_pe_headers() {
        assert_eq!(parse_pe_arch(&[]), None);
        assert_eq!(parse_pe_arch(b"MZ"), None);

        let mut bad_sig = make_pe(IMAGE_FILE_MACHINE_AMD64, true, 0x1000, 0x80);
        bad_sig[0x80] = b'X';
        assert_eq!(parse_pe_arch(&bad_sig), None);

        let no_exports = make_pe(IMAGE_FILE_MACHINE_I386, false, 0, 0);
        assert_eq!(parse_export_directory(&no_exports), None);

        let tiny_exports = make_pe(IMAGE_FILE_MACHINE_I386, false, 0x2000, 12);
        assert_eq!(parse_export_directory(&tiny_exports), None);
    }

    #[test]
    fn finds_export_rva_and_skips_forwarders() {
        let base = 0x50000;
        let forwarder_rva = base + 10;
        let section = make_export_section(
            base,
            &[
                ("LoadLibraryA", 0x12340),
                ("LoadLibraryW", 0x12480),
                ("ForwardedFn", forwarder_rva),
                ("ZeroFn", 0),
            ],
        );
        assert_eq!(find_export_rva(&section, base, "LoadLibraryW"), Some(0x12480));
        assert_eq!(find_export_rva(&section, base, "LoadLibraryA"), Some(0x12340));
        assert_eq!(find_export_rva(&section, base, "MissingFn"), None);
        assert_eq!(find_export_rva(&section, base, "ForwardedFn"), None);
        assert_eq!(find_export_rva(&section, base, "ZeroFn"), None);
        assert_eq!(find_export_rva(&section[..16], base, "LoadLibraryW"), None);
    }

    #[test]
    fn selects_hook_dll_for_arch() {
        let d64: Vec<u16> = r"C:\boxes\a\sbx_hook.dll".encode_utf16().chain([0]).collect();
        let d32: Vec<u16> = r"C:\boxes\a\sbx_hook32.dll".encode_utf16().chain([0]).collect();
        assert_eq!(select_hook_dll(Arch::X64, Some(&d64), Some(&d32)).unwrap(), d64.as_slice());
        assert_eq!(select_hook_dll(Arch::X86, Some(&d64), Some(&d32)).unwrap(), d32.as_slice());
        assert!(select_hook_dll(Arch::X86, Some(&d64), None).is_err());
        assert!(select_hook_dll(Arch::X64, None, Some(&d32)).is_err());
        assert_eq!(hook_dll_for_root(r"C:\boxes\a\", Arch::X64), r"C:\boxes\a\sbx_hook.dll");
        assert_eq!(hook_dll_for_root(r"C:\boxes\a", Arch::X86), r"C:\boxes\a\sbx_hook32.dll");
    }
}
