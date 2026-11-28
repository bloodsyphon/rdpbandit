//! Device redirection (RDPDR) backend: shared drive (a local folder) and a spooling printer.
//!
//! Smart cards and serial/parallel ports are NOT supported: IronRDP's RDPDR crate does not
//! provide the required PC/SC / port backends, so they are never advertised to the server.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ironrdp::core::impl_as_any;
use ironrdp::pdu::PduResult;
use ironrdp::rdpdr::backend::RdpdrBackend;
use ironrdp::rdpdr::pdu::RdpdrPdu;
use ironrdp::rdpdr::pdu::efs::{
    Boolean, ClientDriveQueryDirectoryResponse, ClientDriveQueryInformationResponse,
    ClientDriveQueryVolumeInformationResponse, ClientDriveSetInformationResponse,
    DeviceCloseResponse, DeviceControlRequest, DeviceControlResponse, DeviceCreateRequest,
    DeviceCreateResponse, DeviceIoRequest, DeviceIoResponse, DeviceReadResponse,
    DeviceWriteResponse, FileAttributeTagInformation, FileAttributes, FileBasicInformation,
    FileBothDirectoryInformation, FileDirectoryInformation, FileFsAttributeInformation,
    FileFsDeviceInformation, FileFsFullSizeInformation, FileFsSizeInformation,
    FileFsVolumeInformation, FileFullDirectoryInformation, FileInformationClass,
    FileInformationClassLevel, FileNamesInformation, FileStandardInformation,
    FileSystemAttributes, FileSystemInformationClass, FileSystemInformationClassLevel,
    Information, NtStatus, PrinterIoRequest, ServerDeviceAnnounceResponse, ServerDriveIoRequest,
    ServerDriveQueryDirectoryRequest, ServerDriveQueryInformationRequest,
    ServerDriveQueryVolumeInformationRequest, ServerDriveSetInformationRequest,
    Characteristics, CreateDisposition, CreateOptions,
};
use ironrdp::rdpdr::pdu::esc::{ScardCall, ScardIoCtlCode};
use ironrdp::svc::SvcMessage;
use tracing::{debug, warn};

/// RDPDR device id used for the shared drive.
pub const DRIVE_DEVICE_ID: u32 = 2;
/// RDPDR device id used for the virtual printer.
pub const PRINTER_DEVICE_ID: u32 = 1;

const MAX_READ_LEN: u32 = 8 * 1024 * 1024;
const FILETIME_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

pub(crate) fn to_filetime(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => {
            (d.as_secs() as i64 + FILETIME_UNIX_EPOCH_SECS) * 10_000_000
                + i64::from(d.subsec_nanos() / 100)
        }
        Err(_) => 0,
    }
}

struct Times {
    created: i64,
    accessed: i64,
    written: i64,
    changed: i64,
}

fn times_of(md: &fs::Metadata) -> Times {
    let written = md.modified().map(to_filetime).unwrap_or(0);
    Times {
        created: md.created().map(to_filetime).unwrap_or(written),
        accessed: md.accessed().map(to_filetime).unwrap_or(written),
        written,
        changed: written,
    }
}

fn attrs_of(md: &fs::Metadata, name: &str) -> FileAttributes {
    let mut a = if md.is_dir() {
        FileAttributes::FILE_ATTRIBUTE_DIRECTORY
    } else {
        FileAttributes::FILE_ATTRIBUTE_NORMAL
    };
    if md.permissions().readonly() {
        a |= FileAttributes::FILE_ATTRIBUTE_READONLY;
    }
    if name.starts_with('.') && name != "." && name != ".." {
        a |= FileAttributes::FILE_ATTRIBUTE_HIDDEN;
    }
    a
}

fn status_for_io(e: &std::io::Error) -> NtStatus {
    match e.kind() {
        std::io::ErrorKind::NotFound => NtStatus::NO_SUCH_FILE,
        std::io::ErrorKind::PermissionDenied => NtStatus::ACCESS_DENIED,
        std::io::ErrorKind::AlreadyExists => NtStatus::OBJECT_NAME_COLLISION,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

/// Convert a server-supplied `\a\b` path into components, rejecting traversal.
fn split_rdp_path(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for part in path.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => return None,
            p if p.contains('\0') => return None,
            p => out.push(p.to_owned()),
        }
    }
    Some(out)
}

/// Resolve `rdp_path` under `root` (canonical), ensuring symlinks cannot escape the share.
fn resolve_under(root: &Path, rdp_path: &str) -> Result<PathBuf, NtStatus> {
    let comps = split_rdp_path(rdp_path).ok_or(NtStatus::ACCESS_DENIED)?;
    let mut candidate = root.to_path_buf();
    for c in &comps {
        candidate.push(c);
    }
    if comps.is_empty() {
        return Ok(candidate);
    }
    // Canonicalize the existing portion and verify containment.
    let check = if candidate.exists() {
        candidate.canonicalize().map_err(|e| status_for_io(&e))?
    } else {
        let parent = candidate.parent().ok_or(NtStatus::ACCESS_DENIED)?;
        let parent = parent.canonicalize().map_err(|e| status_for_io(&e))?;
        match candidate.file_name() {
            Some(n) => parent.join(n),
            None => return Err(NtStatus::ACCESS_DENIED),
        }
    };
    if !check.starts_with(root) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    // Reject any `..` that might remain (defence in depth).
    if candidate.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(candidate)
}

struct DirListing {
    entries: Vec<(String, fs::Metadata)>,
    pos: usize,
}

struct Handle {
    path: PathBuf,
    is_dir: bool,
    file: Option<File>,
    listing: Option<DirListing>,
    delete_on_close: bool,
}

/// RDPDR backend implementing a shared folder and a print-to-file spooler.
#[derive(Debug)]
pub struct LinuxRdpdrBackend {
    root: Option<PathBuf>,
    spool_dir: Option<PathBuf>,
    handles: HashMap<u32, HandleBox>,
    print_jobs: HashMap<u32, File>,
    next_file_id: u32,
}

struct HandleBox(Handle);
impl std::fmt::Debug for HandleBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle").field("path", &self.0.path).finish()
    }
}

impl_as_any!(LinuxRdpdrBackend);

impl LinuxRdpdrBackend {
    /// `shared_dir`: folder to expose as a drive (must exist). `spool`: enable printer spooling.
    #[must_use]
    pub fn new(shared_dir: Option<&Path>, spool: bool) -> Self {
        let root = shared_dir.and_then(|p| match p.canonicalize() {
            Ok(c) if c.is_dir() => Some(c),
            _ => {
                warn!(path = %p.display(), "shared drive folder missing or not a directory; drive disabled");
                None
            }
        });
        let spool_dir = if spool {
            dirs::data_dir().map(|d| d.join("rdpbandit").join("print-jobs"))
        } else {
            None
        };
        Self {
            root,
            spool_dir,
            handles: HashMap::new(),
            print_jobs: HashMap::new(),
            next_file_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_file_id;
        self.next_file_id = self.next_file_id.wrapping_add(1).max(1);
        id
    }

    fn msg(pdu: RdpdrPdu) -> Vec<SvcMessage> {
        vec![SvcMessage::from(pdu)]
    }

    fn create_failed(req: &DeviceCreateRequest, status: NtStatus) -> Vec<SvcMessage> {
        Self::msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request.clone(), status),
            file_id: 0,
            information: Information::from_bits_retain(0),
        }))
    }

    fn handle_create(&mut self, req: DeviceCreateRequest) -> Vec<SvcMessage> {
        let Some(root) = self.root.clone() else {
            return Self::create_failed(&req, NtStatus::ACCESS_DENIED);
        };
        let path = match resolve_under(&root, &req.path) {
            Ok(p) => p,
            Err(s) => return Self::create_failed(&req, s),
        };
        let disp = req.create_disposition;
        let want_dir = req.create_options.contains(CreateOptions::FILE_DIRECTORY_FILE);
        let md = fs::symlink_metadata(&path).ok();
        let exists = md.is_some();
        let write_bits = req.desired_access.bits() & (0x2 | 0x4 | 0x4000_0000 | 0x1000_0000 | 0x0001_0000);
        let wants_write = write_bits != 0;

        let creating = matches!(
            disp,
            CreateDisposition::FILE_CREATE
                | CreateDisposition::FILE_OPEN_IF
                | CreateDisposition::FILE_OVERWRITE_IF
                | CreateDisposition::FILE_SUPERSEDE
        );
        match disp {
            CreateDisposition::FILE_OPEN | CreateDisposition::FILE_OVERWRITE if !exists => {
                return Self::create_failed(&req, NtStatus::NO_SUCH_FILE);
            }
            CreateDisposition::FILE_CREATE if exists => {
                return Self::create_failed(&req, NtStatus::OBJECT_NAME_COLLISION);
            }
            _ => {}
        }
        if exists && md.as_ref().is_some_and(|m| m.file_type().is_symlink()) {
            // Already contained by resolve_under (canonical check); fine.
        }

        let mut info = Information::FILE_OPENED;
        let is_dir;
        let mut file = None;
        let current_is_dir = path.is_dir();

        if want_dir || (exists && current_is_dir) {
            if exists && !current_is_dir {
                return Self::create_failed(&req, NtStatus::NOT_A_DIRECTORY);
            }
            if !exists {
                if !creating {
                    return Self::create_failed(&req, NtStatus::NO_SUCH_FILE);
                }
                if let Err(e) = fs::create_dir(&path) {
                    return Self::create_failed(&req, status_for_io(&e));
                }
                info = Information::FILE_SUPERSEDED;
            }
            is_dir = true;
        } else {
            let mut oo = OpenOptions::new();
            oo.read(true).mode(0o644);
            if wants_write {
                oo.write(true);
            }
            let truncate = exists
                && matches!(
                    disp,
                    CreateDisposition::FILE_OVERWRITE
                        | CreateDisposition::FILE_OVERWRITE_IF
                        | CreateDisposition::FILE_SUPERSEDE
                );
            if truncate {
                oo.write(true).truncate(true);
                info = Information::FILE_OVERWRITTEN;
            }
            if !exists {
                oo.write(true).create_new(true);
                info = Information::FILE_SUPERSEDED;
            }
            match oo.open(&path) {
                Ok(f) => file = Some(f),
                Err(e) => {
                    // Retry read-only for read-only files opened with write intent.
                    if wants_write && exists && !truncate {
                        match OpenOptions::new().read(true).open(&path) {
                            Ok(f) => file = Some(f),
                            Err(e2) => return Self::create_failed(&req, status_for_io(&e2)),
                        }
                    } else {
                        return Self::create_failed(&req, status_for_io(&e));
                    }
                }
            }
            is_dir = false;
        }

        let id = self.alloc_id();
        self.handles.insert(
            id,
            HandleBox(Handle {
                path,
                is_dir,
                file,
                listing: None,
                delete_on_close: req.create_options.contains(CreateOptions::FILE_DELETE_ON_CLOSE),
            }),
        );
        Self::msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
            device_io_reply: DeviceIoResponse::new(req.device_io_request, NtStatus::SUCCESS),
            file_id: id,
            information: info,
        }))
    }

    fn handle_query_info(&mut self, req: ServerDriveQueryInformationRequest) -> Vec<SvcMessage> {
        let io = req.device_io_request.clone();
        let fail = |s: NtStatus| {
            Self::msg(RdpdrPdu::ClientDriveQueryInformationResponse(
                ClientDriveQueryInformationResponse {
                    device_io_response: DeviceIoResponse::new(io.clone(), s),
                    buffer: None,
                },
            ))
        };
        let Some(h) = self.handles.get(&io.file_id) else {
            return fail(NtStatus::UNSUCCESSFUL);
        };
        let md = match fs::metadata(&h.0.path) {
            Ok(m) => m,
            Err(e) => return fail(status_for_io(&e)),
        };
        let name = h.0.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let t = times_of(&md);
        let attrs = attrs_of(&md, name);
        let buffer = match req.file_info_class_lvl {
            FileInformationClassLevel::FILE_BASIC_INFORMATION => {
                FileInformationClass::Basic(FileBasicInformation {
                    creation_time: t.created,
                    last_access_time: t.accessed,
                    last_write_time: t.written,
                    change_time: t.changed,
                    file_attributes: attrs,
                })
            }
            FileInformationClassLevel::FILE_STANDARD_INFORMATION => {
                FileInformationClass::Standard(FileStandardInformation {
                    allocation_size: md.len() as i64,
                    end_of_file: md.len() as i64,
                    number_of_links: u32::try_from(md.nlink()).unwrap_or(1),
                    delete_pending: Boolean::False,
                    directory: if md.is_dir() { Boolean::True } else { Boolean::False },
                })
            }
            FileInformationClassLevel::FILE_ATTRIBUTE_TAG_INFORMATION => {
                FileInformationClass::AttributeTag(FileAttributeTagInformation {
                    file_attributes: attrs,
                    reparse_tag: 0,
                })
            }
            _ => return fail(NtStatus::NOT_SUPPORTED),
        };
        Self::msg(RdpdrPdu::ClientDriveQueryInformationResponse(
            ClientDriveQueryInformationResponse {
                device_io_response: DeviceIoResponse::new(io, NtStatus::SUCCESS),
                buffer: Some(buffer),
            },
        ))
    }

    fn handle_query_directory(&mut self, req: ServerDriveQueryDirectoryRequest) -> Vec<SvcMessage> {
        let io = req.device_io_request.clone();
        let reply = |s: NtStatus, b: Option<FileInformationClass>| {
            Self::msg(RdpdrPdu::ClientDriveQueryDirectoryResponse(
                ClientDriveQueryDirectoryResponse {
                    device_io_reply: DeviceIoResponse::new(io.clone(), s),
                    buffer: b,
                },
            ))
        };
        let Some(h) = self.handles.get_mut(&io.file_id) else {
            return reply(NtStatus::UNSUCCESSFUL, None);
        };
        let h = &mut h.0;
        if !h.is_dir {
            return reply(NtStatus::NOT_A_DIRECTORY, None);
        }
        if req.initial_query != 0 || h.listing.is_none() {
            let pattern = req
                .path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .to_owned();
            let rd = match fs::read_dir(&h.path) {
                Ok(r) => r,
                Err(e) => return reply(status_for_io(&e), None),
            };
            let mut entries: Vec<(String, fs::Metadata)> = Vec::new();
            if let Ok(m) = fs::metadata(&h.path) {
                entries.push((".".to_owned(), m.clone()));
                entries.push(("..".to_owned(), m));
            }
            for ent in rd.flatten() {
                if let (Some(n), Ok(m)) = (ent.file_name().to_str().map(str::to_owned), ent.metadata()) {
                    entries.push((n, m));
                }
            }
            if !pattern.is_empty() && !pattern.contains(['*', '?', '<', '>', '"']) {
                entries.retain(|(n, _)| n.eq_ignore_ascii_case(&pattern));
            }
            h.listing = Some(DirListing { entries, pos: 0 });
        }
        let Some(listing) = h.listing.as_mut() else {
            return reply(NtStatus::UNSUCCESSFUL, None);
        };
        let Some((name, md)) = listing.entries.get(listing.pos).cloned() else {
            return reply(NtStatus::NO_MORE_FILES, None);
        };
        listing.pos += 1;
        let t = times_of(&md);
        let attrs = attrs_of(&md, &name);
        let size = if md.is_dir() { 0 } else { md.len() as i64 };
        let info = match req.file_info_class_lvl {
            FileInformationClassLevel::FILE_BOTH_DIRECTORY_INFORMATION => {
                FileInformationClass::BothDirectory(FileBothDirectoryInformation::new(
                    t.created, t.accessed, t.written, t.changed, size, attrs, name,
                ))
            }
            FileInformationClassLevel::FILE_FULL_DIRECTORY_INFORMATION => {
                FileInformationClass::FullDirectory(FileFullDirectoryInformation::new(
                    t.created, t.accessed, t.written, t.changed, size, attrs, name,
                ))
            }
            FileInformationClassLevel::FILE_DIRECTORY_INFORMATION => {
                FileInformationClass::Directory(FileDirectoryInformation::new(
                    t.created, t.accessed, t.written, t.changed, size, attrs, name,
                ))
            }
            FileInformationClassLevel::FILE_NAMES_INFORMATION => {
                FileInformationClass::Names(FileNamesInformation::new(name))
            }
            _ => return reply(NtStatus::NOT_SUPPORTED, None),
        };
        reply(NtStatus::SUCCESS, Some(info))
    }

    fn handle_query_volume(&mut self, req: ServerDriveQueryVolumeInformationRequest) -> Vec<SvcMessage> {
        let io = req.device_io_request.clone();
        let respond = |b: Option<FileSystemInformationClass>, s: NtStatus| {
            Self::msg(RdpdrPdu::ClientDriveQueryVolumeInformationResponse(
                ClientDriveQueryVolumeInformationResponse::new(io.clone(), s, b),
            ))
        };
        let Some(root) = self.root.as_ref() else {
            return respond(None, NtStatus::ACCESS_DENIED);
        };
        let (total, avail, bsize) = statvfs_of(root);
        const SECTOR: u32 = 512;
        let sectors_per_unit = u32::try_from((bsize / u64::from(SECTOR)).max(1)).unwrap_or(8);
        let unit_bytes = u64::from(sectors_per_unit) * u64::from(SECTOR);
        let total_units = (total / unit_bytes) as i64;
        let avail_units = (avail / unit_bytes) as i64;
        let label = root
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Share")
            .to_owned();
        let class = match req.fs_info_class_lvl.clone() {
            FileSystemInformationClassLevel::FILE_FS_VOLUME_INFORMATION => {
                FileSystemInformationClass::FileFsVolumeInformation(FileFsVolumeInformation {
                    volume_creation_time: 0,
                    volume_serial_number: 0x5244_5041,
                    supports_objects: Boolean::False,
                    volume_label: label,
                })
            }
            FileSystemInformationClassLevel::FILE_FS_SIZE_INFORMATION => {
                FileSystemInformationClass::FileFsSizeInformation(FileFsSizeInformation {
                    total_alloc_units: total_units,
                    available_alloc_units: avail_units,
                    sectors_per_alloc_unit: sectors_per_unit,
                    bytes_per_sector: SECTOR,
                })
            }
            FileSystemInformationClassLevel::FILE_FS_ATTRIBUTE_INFORMATION => {
                FileSystemInformationClass::FileFsAttributeInformation(FileFsAttributeInformation {
                    file_system_attributes: FileSystemAttributes::FILE_CASE_PRESERVED_NAMES
                        | FileSystemAttributes::FILE_UNICODE_ON_DISK
                        | FileSystemAttributes::FILE_CASE_SENSITIVE_SEARCH,
                    max_component_name_len: 255,
                    file_system_name: "FAT32".to_owned(),
                })
            }
            FileSystemInformationClassLevel::FILE_FS_FULL_SIZE_INFORMATION => {
                FileSystemInformationClass::FileFsFullSizeInformation(FileFsFullSizeInformation {
                    total_alloc_units: total_units,
                    caller_available_alloc_units: avail_units,
                    actual_available_alloc_units: avail_units,
                    sectors_per_alloc_unit: sectors_per_unit,
                    bytes_per_sector: SECTOR,
                })
            }
            FileSystemInformationClassLevel::FILE_FS_DEVICE_INFORMATION => {
                FileSystemInformationClass::FileFsDeviceInformation(FileFsDeviceInformation {
                    device_type: 0x0000_0007, // FILE_DEVICE_DISK
                    characteristics: Characteristics::FILE_REMOTE_DEVICE
                        | Characteristics::FILE_DEVICE_IS_MOUNTED,
                })
            }
            _ => return respond(None, NtStatus::NOT_SUPPORTED),
        };
        respond(Some(class), NtStatus::SUCCESS)
    }

    fn handle_set_info(&mut self, req: ServerDriveSetInformationRequest) -> Vec<SvcMessage> {
        let mut status = NtStatus::SUCCESS;
        let root = self.root.clone();
        match self.handles.get_mut(&req.device_io_request.file_id) {
            None => status = NtStatus::UNSUCCESSFUL,
            Some(h) => {
                let h = &mut h.0;
                match &req.set_buffer {
                    FileInformationClass::EndOfFile(e) => {
                        let len = u64::try_from(e.end_of_file).unwrap_or(0);
                        match h.file.as_ref() {
                            Some(f) => {
                                if let Err(err) = f.set_len(len) {
                                    status = status_for_io(&err);
                                }
                            }
                            None => status = NtStatus::ACCESS_DENIED,
                        }
                    }
                    FileInformationClass::Disposition(d) => {
                        h.delete_on_close = d.delete_pending != 0;
                    }
                    FileInformationClass::Rename(r) => match root.as_deref() {
                        None => status = NtStatus::ACCESS_DENIED,
                        Some(root) => match resolve_under(root, &r.file_name) {
                            Err(s) => status = s,
                            Ok(dest) => {
                                if dest.exists() && !matches!(r.replace_if_exists, Boolean::True) {
                                    status = NtStatus::OBJECT_NAME_COLLISION;
                                } else if let Err(err) = fs::rename(&h.path, &dest) {
                                    status = status_for_io(&err);
                                } else {
                                    h.path = dest;
                                }
                            }
                        },
                    },
                    // Timestamps/attributes/allocation: accepted and ignored.
                    FileInformationClass::Basic(_) | FileInformationClass::Allocation(_) => {}
                    _ => status = NtStatus::NOT_SUPPORTED,
                }
            }
        }
        match ClientDriveSetInformationResponse::new(&req, status) {
            Ok(resp) => Self::msg(RdpdrPdu::ClientDriveSetInformationResponse(resp)),
            Err(_) => Vec::new(),
        }
    }

    fn close_handle(&mut self, io: DeviceIoRequest) -> Vec<SvcMessage> {
        if let Some(HandleBox(h)) = self.handles.remove(&io.file_id) {
            drop(h.file);
            if h.delete_on_close {
                let _ = if h.is_dir {
                    fs::remove_dir(&h.path)
                } else {
                    fs::remove_file(&h.path)
                };
            }
        }
        Self::msg(RdpdrPdu::DeviceCloseResponse(DeviceCloseResponse {
            device_io_response: DeviceIoResponse::new(io, NtStatus::SUCCESS),
        }))
    }
}

fn statvfs_of(path: &Path) -> (u64, u64, u64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return (1 << 40, 1 << 39, 4096);
    };
    // SAFETY: zeroed statvfs is a valid out-parameter; `c` is a valid NUL-terminated string.
    unsafe {
        let mut st: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut st) == 0 {
            let frsize = st.f_frsize as u64;
            return (
                st.f_blocks as u64 * frsize,
                st.f_bavail as u64 * frsize,
                frsize.max(512),
            );
        }
    }
    (1 << 40, 1 << 39, 4096)
}

impl RdpdrBackend for LinuxRdpdrBackend {
    fn handle_server_device_announce_response(&mut self, pdu: ServerDeviceAnnounceResponse) -> PduResult<()> {
        debug!(?pdu, "RDPDR device announce response");
        Ok(())
    }

    fn handle_scard_call(
        &mut self,
        _req: DeviceControlRequest<ScardIoCtlCode>,
        _call: ScardCall,
    ) -> PduResult<()> {
        // Smart cards are never advertised, so this is unreachable in practice.
        Ok(())
    }

    fn handle_drive_io_request(&mut self, req: ServerDriveIoRequest) -> PduResult<Vec<SvcMessage>> {
        Ok(match req {
            ServerDriveIoRequest::ServerCreateDriveRequest(r) => self.handle_create(r),
            ServerDriveIoRequest::ServerDriveQueryInformationRequest(r) => self.handle_query_info(r),
            ServerDriveIoRequest::DeviceCloseRequest(r) => self.close_handle(r.device_io_request),
            ServerDriveIoRequest::ServerDriveQueryDirectoryRequest(r) => self.handle_query_directory(r),
            // Directory change notifications stay pending (never completed).
            ServerDriveIoRequest::ServerDriveNotifyChangeDirectoryRequest(_) => Vec::new(),
            ServerDriveIoRequest::ServerDriveQueryVolumeInformationRequest(r) => self.handle_query_volume(r),
            ServerDriveIoRequest::DeviceControlRequest(r) => Self::msg(RdpdrPdu::DeviceControlResponse(
                DeviceControlResponse::new(r, NtStatus::NOT_SUPPORTED, None),
            )),
            ServerDriveIoRequest::DeviceReadRequest(r) => {
                let io = r.device_io_request.clone();
                let mut data = Vec::new();
                let mut status = NtStatus::SUCCESS;
                match self.handles.get_mut(&io.file_id).and_then(|h| h.0.file.as_mut()) {
                    Some(f) => {
                        let len = r.length.min(MAX_READ_LEN) as usize;
                        data.resize(len, 0);
                        match f.seek(SeekFrom::Start(r.offset)).and_then(|_| read_full(f, &mut data)) {
                            Ok(n) => data.truncate(n),
                            Err(e) => {
                                data.clear();
                                status = status_for_io(&e);
                            }
                        }
                    }
                    None => status = NtStatus::UNSUCCESSFUL,
                }
                Self::msg(RdpdrPdu::DeviceReadResponse(DeviceReadResponse {
                    device_io_reply: DeviceIoResponse::new(io, status),
                    read_data: data,
                }))
            }
            ServerDriveIoRequest::DeviceWriteRequest(r) => {
                let io = r.device_io_request.clone();
                let mut status = NtStatus::SUCCESS;
                let mut written = 0u32;
                match self.handles.get_mut(&io.file_id).and_then(|h| h.0.file.as_mut()) {
                    Some(f) => match f.seek(SeekFrom::Start(r.offset)).and_then(|_| f.write_all(&r.write_data)) {
                        Ok(()) => written = u32::try_from(r.write_data.len()).unwrap_or(u32::MAX),
                        Err(e) => status = status_for_io(&e),
                    },
                    None => status = NtStatus::UNSUCCESSFUL,
                }
                Self::msg(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
                    device_io_reply: DeviceIoResponse::new(io, status),
                    length: written,
                }))
            }
            ServerDriveIoRequest::ServerDriveSetInformationRequest(r) => self.handle_set_info(r),
            ServerDriveIoRequest::ServerDriveLockControlRequest(r) => {
                Self::msg(RdpdrPdu::DeviceCloseResponse(DeviceCloseResponse {
                    device_io_response: DeviceIoResponse::new(r.device_io_request, NtStatus::SUCCESS),
                }))
            }
        })
    }

    fn handle_printer_io_request(&mut self, req: PrinterIoRequest) -> PduResult<Vec<SvcMessage>> {
        Ok(match req {
            PrinterIoRequest::Create(r) => {
                let Some(dir) = self.spool_dir.clone() else {
                    return Ok(Self::create_failed(&r, NtStatus::NOT_SUPPORTED));
                };
                let make = || -> std::io::Result<File> {
                    fs::create_dir_all(&dir)?;
                    let _ = fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700));
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let path = dir.join(format!("job-{ts}-{}.prn", r.device_io_request.completion_id));
                    OpenOptions::new().create_new(true).write(true).mode(0o600).open(path)
                };
                match make() {
                    Ok(f) => {
                        let id = self.alloc_id();
                        self.print_jobs.insert(id, f);
                        Self::msg(RdpdrPdu::DeviceCreateResponse(DeviceCreateResponse {
                            device_io_reply: DeviceIoResponse::new(r.device_io_request, NtStatus::SUCCESS),
                            file_id: id,
                            information: Information::FILE_OPENED,
                        }))
                    }
                    Err(e) => Self::create_failed(&r, status_for_io(&e)),
                }
            }
            PrinterIoRequest::Write(r) => {
                let io = r.device_io_request.clone();
                let (status, len) = match self.print_jobs.get_mut(&io.file_id) {
                    Some(f) => match f.write_all(&r.write_data) {
                        Ok(()) => (NtStatus::SUCCESS, u32::try_from(r.write_data.len()).unwrap_or(u32::MAX)),
                        Err(e) => (status_for_io(&e), 0),
                    },
                    None => (NtStatus::UNSUCCESSFUL, 0),
                };
                Self::msg(RdpdrPdu::DeviceWriteResponse(DeviceWriteResponse {
                    device_io_reply: DeviceIoResponse::new(io, status),
                    length: len,
                }))
            }
            PrinterIoRequest::Close(r) => {
                if let Some(f) = self.print_jobs.remove(&r.device_io_request.file_id) {
                    let _ = f.sync_all();
                }
                Self::msg(RdpdrPdu::DeviceCloseResponse(DeviceCloseResponse {
                    device_io_response: DeviceIoResponse::new(r.device_io_request, NtStatus::SUCCESS),
                }))
            }
        })
    }
}

fn read_full(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = f.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal() {
        assert!(split_rdp_path("\\a\\..\\b").is_none());
        assert_eq!(split_rdp_path("\\a\\b").unwrap(), vec!["a", "b"]);
        assert!(split_rdp_path("\\").unwrap().is_empty());
    }

    #[test]
    fn resolve_blocks_symlink_escape() {
        let base = std::env::temp_dir().join(format!("rdpbandit-dev-{}", uuid::Uuid::new_v4()));
        let share = base.join("share");
        let outside = base.join("outside");
        fs::create_dir_all(&share).unwrap();
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, share.join("link")).unwrap();
        let root = share.canonicalize().unwrap();
        assert!(resolve_under(&root, "\\link\\x").is_err());
        assert!(resolve_under(&root, "\\new.txt").is_ok());
        assert!(resolve_under(&root, "\\..\\outside").is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn filetime_epoch() {
        assert_eq!(to_filetime(UNIX_EPOCH), FILETIME_UNIX_EPOCH_SECS * 10_000_000);
    }
}
