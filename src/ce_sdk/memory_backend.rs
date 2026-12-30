use crate::ce_sdk::{CeExportedFunctions, resolve_ce_handle, resolve_ce_pid};
use crate::error::{ErrorCode, ToolError, ToolResult};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::RwLock;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Threading::IsWow64Process;

pub const MAX_SINGLE_READ_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub base: u64,
    pub size: usize,
    pub state: u32,
    pub protect: u32,
}

impl MemoryRegion {
    pub fn is_safe_readable(&self) -> bool {
        if self.state != MEM_COMMIT
            || (self.protect & PAGE_GUARD) != 0
            || (self.protect & PAGE_NOACCESS) != 0
        {
            return false;
        }
        let basic = self.protect & 0xFF;
        matches!(
            basic,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        )
    }
}

pub trait MemoryBackend: Send + Sync {
    fn attached_pid(&self) -> Option<u32>;
    fn is_64bit(&self) -> bool;
    fn read_bytes(&self, addr: u64, len: usize) -> ToolResult<Vec<u8>>;
    fn write_bytes(&self, addr: u64, data: &[u8]) -> ToolResult<usize>;
    fn query_regions(&self) -> ToolResult<Vec<MemoryRegion>>;

    fn readable_regions(&self) -> ToolResult<Vec<MemoryRegion>> {
        Ok(self
            .query_regions()?
            .into_iter()
            .filter(MemoryRegion::is_safe_readable)
            .collect())
    }
}

pub fn validate_read_size(len: usize) -> ToolResult<()> {
    if len > MAX_SINGLE_READ_BYTES {
        return Err(ToolError::with_hint(
            ErrorCode::InvalidParams,
            format!("Transfer size {len} exceeds 16 MiB cap ({MAX_SINGLE_READ_BYTES} bytes)"),
            "Split large reads/writes into chunks <= 16 MiB",
        ));
    }
    Ok(())
}

pub fn validate_address_range(addr: u64, len: usize) -> ToolResult<()> {
    if len > 0 && addr.checked_add((len - 1) as u64).is_none() {
        return Err(ToolError::with_hint(
            ErrorCode::InvalidAddress,
            format!("Address range 0x{addr:X} + {len} overflows 64-bit address space"),
            "Provide a valid non-wrapping address and size",
        ));
    }
    Ok(())
}

/// Real Cheat Engine backend forwarding through `ExportedFunctions` (automatically respects DBK/kernel settings).
pub struct CeMemoryBackend {
    ef: CeExportedFunctions,
}

impl CeMemoryBackend {
    pub fn new(ef: CeExportedFunctions) -> Self {
        Self { ef }
    }
}

impl MemoryBackend for CeMemoryBackend {
    fn attached_pid(&self) -> Option<u32> {
        resolve_ce_pid(self.ef.opened_process_id as usize)
    }

    fn is_64bit(&self) -> bool {
        let Some(handle) = resolve_ce_handle(&self.ef) else {
            return true;
        };
        let mut is_wow64: i32 = 0;
        let ok = unsafe { IsWow64Process(handle as *mut std::ffi::c_void, &mut is_wow64) };
        if ok != 0 {
            is_wow64 == 0
        } else {
            true
        }
    }

    fn read_bytes(&self, addr: u64, len: usize) -> ToolResult<Vec<u8>> {
        validate_read_size(len)?;
        validate_address_range(addr, len)?;
        let handle = resolve_ce_handle(&self.ef)
            .ok_or_else(|| ToolError::with_hint(ErrorCode::NoProcess, "No process attached in Cheat Engine", "Open a process in CE first"))?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let rpm_ptr = self.ef.read_process_memory;
        if rpm_ptr.is_null() {
            return Err(ToolError::new(ErrorCode::InternalError, "CE ReadProcessMemory pointer is null"));
        }
        // SAFETY: `rpm_ptr` is CE's pointer-to-pointer to the active ReadProcessMemory implementation.
        let rpm_fn = unsafe { *rpm_ptr }
            .ok_or_else(|| ToolError::new(ErrorCode::InternalError, "CE ReadProcessMemory function is null"))?;

        let mut buf = vec![0u8; len];
        let mut bytes_read: usize = 0;
        let ok = unsafe {
            rpm_fn(
                handle,
                addr as *const std::ffi::c_void,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                len,
                &mut bytes_read,
            )
        };
        if bytes_read == 0 || (ok == 0 && bytes_read == 0) {
            return Err(ToolError::with_hint(
                ErrorCode::InvalidAddress,
                format!("Failed to read {len} bytes at 0x{addr:X}"),
                "Verify the address is mapped and readable",
            ));
        }
        buf.truncate(bytes_read.min(len));
        Ok(buf)
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> ToolResult<usize> {
        validate_read_size(data.len())?;
        validate_address_range(addr, data.len())?;
        let handle = resolve_ce_handle(&self.ef)
            .ok_or_else(|| ToolError::with_hint(ErrorCode::NoProcess, "No process attached in Cheat Engine", "Open a process in CE first"))?;
        if data.is_empty() {
            return Ok(0);
        }
        let wpm_ptr = self.ef.write_process_memory;
        if wpm_ptr.is_null() {
            return Err(ToolError::new(ErrorCode::InternalError, "CE WriteProcessMemory pointer is null"));
        }
        let wpm_fn = unsafe { *wpm_ptr }
            .ok_or_else(|| ToolError::new(ErrorCode::InternalError, "CE WriteProcessMemory function is null"))?;

        let mut bytes_written: usize = 0;
        let ok = unsafe {
            wpm_fn(
                handle,
                addr as *mut std::ffi::c_void,
                data.as_ptr() as *const std::ffi::c_void,
                data.len(),
                &mut bytes_written,
            )
        };
        if ok == 0 {
            return Err(ToolError::with_hint(
                ErrorCode::InvalidAddress,
                format!("Failed to write {} bytes at 0x{addr:X}", data.len()),
                "Check page protection or process attachment",
            ));
        }
        Ok(bytes_written)
    }

    fn query_regions(&self) -> ToolResult<Vec<MemoryRegion>> {
        let handle = resolve_ce_handle(&self.ef)
            .ok_or_else(|| ToolError::with_hint(ErrorCode::NoProcess, "No process attached in Cheat Engine", "Open a process in CE first"))?;
        let vq_ptr = self.ef.virtual_query_ex;
        if vq_ptr.is_null() {
            return Err(ToolError::new(ErrorCode::InternalError, "CE VirtualQueryEx pointer is null"));
        }
        let vq_fn = unsafe { *vq_ptr }
            .ok_or_else(|| ToolError::new(ErrorCode::InternalError, "CE VirtualQueryEx function is null"))?;

        let mut regions = Vec::new();
        let mut cursor: usize = 0;
        let max_addr: usize = 0x7FFF_FFFF_FFFF;

        while cursor < max_addr {
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let ret = unsafe {
                vq_fn(
                    handle,
                    cursor as *const std::ffi::c_void,
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ret == 0 || mbi.RegionSize == 0 {
                break;
            }
            regions.push(MemoryRegion {
                base: mbi.BaseAddress as usize as u64,
                size: mbi.RegionSize,
                state: mbi.State,
                protect: mbi.Protect,
            });
            match (mbi.BaseAddress as usize).checked_add(mbi.RegionSize) {
                Some(next) if next > cursor => cursor = next,
                _ => break,
            }
        }
        Ok(regions)
    }
}

/// Deterministic in-memory backend for unit and integration testing without Cheat Engine.
pub struct MockMemoryBackend {
    pid: RwLock<Option<u32>>,
    is_64: bool,
    memory: RwLock<BTreeMap<u64, u8>>,
    regions: RwLock<Vec<MemoryRegion>>,
}

impl MockMemoryBackend {
    pub fn new(pid: Option<u32>, is_64: bool) -> Self {
        Self {
            pid: RwLock::new(pid),
            is_64,
            memory: RwLock::new(BTreeMap::new()),
            regions: RwLock::new(Vec::new()),
        }
    }

    pub fn set_pid(&self, pid: Option<u32>) {
        *self.pid.write().unwrap_or_else(|e| e.into_inner()) = pid;
    }

    pub fn add_region(&self, region: MemoryRegion) {
        self.regions.write().unwrap_or_else(|e| e.into_inner()).push(region);
    }

    pub fn seed(&self, addr: u64, data: &[u8]) {
        let mut mem = self.memory.write().unwrap_or_else(|e| e.into_inner());
        for (i, b) in data.iter().enumerate() {
            if let Some(a) = addr.checked_add(i as u64) {
                mem.insert(a, *b);
            }
        }
    }
}

impl MemoryBackend for MockMemoryBackend {
    fn attached_pid(&self) -> Option<u32> {
        *self.pid.read().unwrap_or_else(|e| e.into_inner())
    }

    fn is_64bit(&self) -> bool {
        self.is_64
    }

    fn read_bytes(&self, addr: u64, len: usize) -> ToolResult<Vec<u8>> {
        validate_read_size(len)?;
        validate_address_range(addr, len)?;
        if self.attached_pid().is_none() {
            return Err(ToolError::with_hint(
                ErrorCode::NoProcess,
                "No process attached",
                "Call open_process first",
            ));
        }
        let mem = self.memory.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let byte = mem.get(&(addr + i as u64)).copied().unwrap_or(0);
            out.push(byte);
        }
        Ok(out)
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> ToolResult<usize> {
        validate_read_size(data.len())?;
        validate_address_range(addr, data.len())?;
        if self.attached_pid().is_none() {
            return Err(ToolError::with_hint(
                ErrorCode::NoProcess,
                "No process attached",
                "Call open_process first",
            ));
        }
        let mut mem = self.memory.write().unwrap_or_else(|e| e.into_inner());
        for (i, b) in data.iter().enumerate() {
            mem.insert(addr + i as u64, *b);
        }
        Ok(data.len())
    }

    fn query_regions(&self) -> ToolResult<Vec<MemoryRegion>> {
        if self.attached_pid().is_none() {
            return Err(ToolError::with_hint(
                ErrorCode::NoProcess,
                "No process attached",
                "Call open_process first",
            ));
        }
        Ok(self.regions.read().unwrap_or_else(|e| e.into_inner()).clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Memory::PAGE_READWRITE;

    #[test]
    fn test_memory_backend_enforces_16mib_read_cap() {
        let mock = MockMemoryBackend::new(Some(100), true);
        let err = mock
            .read_bytes(0x1000, 17 * 1024 * 1024)
            .expect_err("must reject > 16 MiB read");
        assert_eq!(err.error_code, ErrorCode::InvalidParams);
    }

    #[test]
    fn test_memory_backend_skips_guard_and_noaccess_regions() {
        let mock = MockMemoryBackend::new(Some(100), true);
        mock.add_region(MemoryRegion {
            base: 0x1000,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_READWRITE,
        });
        mock.add_region(MemoryRegion {
            base: 0x2000,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_READWRITE | PAGE_GUARD,
        });
        mock.add_region(MemoryRegion {
            base: 0x3000,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_NOACCESS,
        });

        let safe = mock.readable_regions().expect("readable regions");
        assert_eq!(safe.len(), 1);
        assert_eq!(safe[0].base, 0x1000);
    }

    #[test]
    fn test_mock_memory_read_write_roundtrip() {
        let mock = MockMemoryBackend::new(Some(100), true);
        mock.seed(0x4000, b"HELLO");
        assert_eq!(mock.read_bytes(0x4000, 5).unwrap(), b"HELLO");
        assert_eq!(mock.write_bytes(0x4000, b"WORLD").unwrap(), 5);
        assert_eq!(mock.read_bytes(0x4000, 5).unwrap(), b"WORLD");
    }

    #[test]
    fn test_memory_backend_rejects_u64_address_overflow_and_large_writes() {
        let mock = MockMemoryBackend::new(Some(100), true);
        let err_read = mock
            .read_bytes(u64::MAX - 2, 10)
            .expect_err("must reject 64-bit address wraparound on read");
        assert_eq!(err_read.error_code, ErrorCode::InvalidAddress);

        let err_write = mock
            .write_bytes(u64::MAX - 1, &[1, 2, 3, 4])
            .expect_err("must reject 64-bit address wraparound on write");
        assert_eq!(err_write.error_code, ErrorCode::InvalidAddress);

        let huge = vec![0u8; MAX_SINGLE_READ_BYTES + 1];
        let err_cap = mock
            .write_bytes(0x1000, &huge)
            .expect_err("must reject > 16 MiB write");
        assert_eq!(err_cap.error_code, ErrorCode::InvalidParams);
    }

    #[test]
    fn test_memory_region_rejects_zero_and_execute_only_protect() {
        use windows_sys::Win32::System::Memory::PAGE_EXECUTE;
        let zero = MemoryRegion {
            base: 0x1000,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: 0,
        };
        let exec_only = MemoryRegion {
            base: 0x2000,
            size: 0x1000,
            state: MEM_COMMIT,
            protect: PAGE_EXECUTE,
        };
        assert!(!zero.is_safe_readable());
        assert!(!exec_only.is_safe_readable());
    }
}
