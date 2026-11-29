use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use ironrdp::cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp::cliprdr::pdu::{
    ClipboardFileAttributes, ClipboardFormat, ClipboardFormatId, ClipboardFormatName,
    ClipboardGeneralCapabilityFlags, FileContentsFlags, FileContentsRequest, FileContentsResponse,
    FileDescriptor, FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
use ironrdp::core::{IntoOwned, impl_as_any};
use ironrdp::rdpsnd::client::RdpsndClientHandler;
use ironrdp::rdpsnd::pdu::{AudioFormat, PitchPdu, VolumePdu, WaveFormat};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::model::NodeId;

use super::client::{SessionCommand, SessionEvent};
use super::devices::to_filetime;
mod staging;
use staging::RemoteFileStaging;

const MAX_LOCAL_CLIP_FILES: usize = 10_000;
const MAX_RECURSION_DEPTH: usize = 32;
const MAX_WIRE_FILENAME_LEN: usize = 259;
const MAX_LOCKED_FILE_LISTS: usize = 64;
const MAX_UPLOAD_READ_BYTES: usize = 16 * 1024 * 1024;

/// Latest clipboard payload staged on the Linux host for advertising to remote RDP sessions.
#[derive(Debug, Clone, Default)]
pub enum LocalClipboardContent {
    #[default]
    Empty,
    Text(String),
    Files {
        descriptors: Vec<FileDescriptor>,
        paths: Vec<PathBuf>,
    },
}

/// Foreground activation and generation of one connection's local clipboard offer.
///
/// The CLIPRDR backend consults this before serving text or file data, so an offer stops
/// working as soon as its connection leaves the foreground or is replaced. Every new offer
/// and every revocation advances the generation, invalidating data IDs locked against an
/// earlier offer.
#[derive(Debug, Default)]
pub struct ClipboardOfferState {
    // The low bit marks an active offer; the remaining bits are its generation.
    state: AtomicU64,
}

impl ClipboardOfferState {
    pub fn reserve(&self) -> u64 {
        let old = self.state.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
            Some((state & !1).wrapping_add(2))
        }).expect("reservation always updates the offer state");
        (old & !1).wrapping_add(2)
    }

    pub fn activate_reserved(&self, reservation: u64) -> bool {
        self.state.compare_exchange(reservation, reservation | 1, Ordering::SeqCst, Ordering::SeqCst).is_ok()
    }

    #[cfg(test)]
    fn activate(&self) {
        let reservation = self.reserve();
        assert!(self.activate_reserved(reservation));
    }

    pub fn revoke(&self) {
        self.reserve();
    }

    pub fn is_active(&self) -> bool {
        self.state.load(Ordering::SeqCst) & 1 != 0
    }

    pub fn generation(&self) -> u64 {
        self.state.load(Ordering::SeqCst) >> 1
    }
}

/// Walk `roots` (files and folders, skipping symlinks) and build parallel
/// `(FileDescriptor, PathBuf)` lists suitable for `CLIPRDR` `FileGroupDescriptorW`.
#[must_use]
pub fn collect_local_file_entries(roots: &[PathBuf]) -> (Vec<FileDescriptor>, Vec<PathBuf>) {
    let mut descriptors = Vec::new();
    let mut paths = Vec::new();
    for root in roots {
        collect_entry(root, None, 0, &mut descriptors, &mut paths);
        if descriptors.len() >= MAX_LOCAL_CLIP_FILES {
            break;
        }
    }
    (descriptors, paths)
}

fn collect_entry(
    path: &Path,
    relative_path: Option<&str>,
    depth: usize,
    descriptors: &mut Vec<FileDescriptor>,
    paths: &mut Vec<PathBuf>,
) {
    if depth > MAX_RECURSION_DEPTH || descriptors.len() >= MAX_LOCAL_CLIP_FILES {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    let Some(name_os) = path.file_name() else {
        return;
    };
    let name = name_os.to_string_lossy().into_owned();
    if name.is_empty() {
        return;
    }
    let wire_len = match relative_path {
        Some(rel) if !rel.is_empty() => rel.chars().count() + 1 + name.chars().count(),
        _ => name.chars().count(),
    };
    if wire_len > MAX_WIRE_FILENAME_LEN {
        warn!(path = %path.display(), "Skipping clipboard file with path exceeding 259 chars");
        return;
    }

    let modified_ft = meta
        .modified()
        .ok()
        .and_then(|t| u64::try_from(to_filetime(t)).ok());

    if meta.is_dir() {
        let mut desc =
            FileDescriptor::new(&name).with_attributes(ClipboardFileAttributes::DIRECTORY);
        if let Some(ft) = modified_ft {
            desc = desc.with_last_write_time(ft);
        }
        if let Some(rel) = relative_path {
            desc = desc.with_relative_path(rel);
        }
        descriptors.push(desc);
        paths.push(path.to_path_buf());

        let child_rel = match relative_path {
            Some(rel) if !rel.is_empty() => format!("{rel}\\{name}"),
            _ => name,
        };
        let Ok(rd) = fs::read_dir(path) else {
            return;
        };
        let mut children: Vec<_> = rd.flatten().collect();
        children.sort_by_key(|e| e.file_name());
        for entry in children {
            if descriptors.len() >= MAX_LOCAL_CLIP_FILES {
                break;
            }
            collect_entry(
                &entry.path(),
                Some(&child_rel),
                depth + 1,
                descriptors,
                paths,
            );
        }
    } else if meta.is_file() {
        let mut desc = FileDescriptor::new(&name)
            .with_attributes(ClipboardFileAttributes::ARCHIVE)
            .with_file_size(meta.len());
        if let Some(ft) = modified_ft {
            desc = desc.with_last_write_time(ft);
        }
        if let Some(rel) = relative_path {
            desc = desc.with_relative_path(rel);
        }
        descriptors.push(desc);
        paths.push(path.to_path_buf());
    }
}

/// Clipboard backend bridging IronRDP `CLIPRDR` static virtual channel to the GTK4 UI clipboard
/// (supporting bidirectional plain text and file/folder copy-paste).
#[derive(Debug)]
pub struct GtkCliprdrBackend {
    server_id: NodeId,
    session_id: u64,
    tx_event: async_channel::Sender<SessionEvent>,
    tx_cmd: mpsc::UnboundedSender<SessionCommand>,
    local_clip: Arc<Mutex<LocalClipboardContent>>,
    offer: Arc<ClipboardOfferState>,
    negotiated_caps: ClipboardGeneralCapabilityFlags,
    locked_local_paths: HashMap<u32, (u64, Vec<PathBuf>)>,
    staging: RemoteFileStaging,
    temp_dir: String,
}

impl_as_any!(GtkCliprdrBackend);

impl GtkCliprdrBackend {
    #[must_use]
    pub fn new(
        server_id: NodeId,
        session_id: u64,
        tx_event: async_channel::Sender<SessionEvent>,
        tx_cmd: mpsc::UnboundedSender<SessionCommand>,
        local_clip: Arc<Mutex<LocalClipboardContent>>,
        offer: Arc<ClipboardOfferState>,
    ) -> Self {
        let staging_root = dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("rdpbandit")
            .join("clipboard");
        let temp_dir = std::env::temp_dir().to_string_lossy().into_owned();
        Self {
            server_id,
            session_id,
            tx_event,
            tx_cmd,
            local_clip,
            offer,
            negotiated_caps: ClipboardGeneralCapabilityFlags::empty(),
            locked_local_paths: HashMap::new(),
            staging: RemoteFileStaging::new(staging_root),
            temp_dir,
        }
    }

    fn send_initial_format_list(&self) {
        let formats = if self.offer.is_active() {
            self.local_clip.lock().ok().and_then(|guard| match &*guard {
                LocalClipboardContent::Text(text) if !text.is_empty() => Some(vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]),
                _ => None,
            }).unwrap_or_default()
        } else {
            Vec::new()
        };
        let _ = self.tx_cmd.send(SessionCommand::Cliprdr(ClipboardMessage::SendInitiateCopy(formats)));
    }

    fn advertise_staged_files_if_ready(&self) {
        if self.offer.is_active()
            && let Ok(guard) = self.local_clip.lock()
            && let LocalClipboardContent::Files { descriptors, .. } = &*guard
            && !descriptors.is_empty()
            && self.negotiated_caps.contains(ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED)
        {
            let _ = self.tx_cmd.send(SessionCommand::Cliprdr(ClipboardMessage::SendInitiateFileCopy(descriptors.clone())));
        }
    }

    fn send_file_contents_resp(&self, response: FileContentsResponse<'static>) {
        let _ = self.tx_cmd.send(SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(response)));
    }

    fn emit_staging_outcome(&self, outcome: staging::Outcome) {
        if outcome.failed {
            warn!(%self.server_id, "Remote clipboard staging failed");
        }
        if let Some(request) = outcome.request {
            let _ = self.tx_cmd.send(SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(request)));
        }
        if let Some(paths) = outcome.completed {
            if !paths.is_empty() {
                let _ = self.tx_event.try_send(SessionEvent::RemoteClipboardFiles { server_id: self.server_id, session_id: self.session_id, paths });
            }
        }
    }

    fn resolve_upload_path(&self, index: i32, data_id: Option<u32>) -> Option<PathBuf> {
        if !self.offer.is_active() {
            return None;
        }
        let idx = usize::try_from(index).ok()?;
        if let Some(id) = data_id
            && let Some((locked_generation, snapshot)) = self.locked_local_paths.get(&id)
        {
            if *locked_generation != self.offer.generation() {
                return None;
            }
            return snapshot.get(idx).cloned();
        }
        let guard = self.local_clip.lock().ok()?;
        match &*guard {
            LocalClipboardContent::Files { paths, .. } => paths.get(idx).cloned(),
            _ => None,
        }
    }
}

impl CliprdrBackend for GtkCliprdrBackend {
    fn temporary_directory(&self) -> &str {
        &self.temp_dir
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
            | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
            | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
            | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
            | ClipboardGeneralCapabilityFlags::HUGE_FILE_SUPPORT_ENABLED
    }

    fn on_ready(&mut self) {
        info!(%self.server_id, caps = ?self.negotiated_caps, "CLIPRDR channel ready");
        self.advertise_staged_files_if_ready();
    }

    fn on_request_format_list(&mut self) {
        self.send_initial_format_list();
    }

    fn on_process_negotiated_capabilities(&mut self, capabilities: ClipboardGeneralCapabilityFlags) {
        debug!(?capabilities, "CLIPRDR negotiated capabilities");
        self.negotiated_caps = capabilities;
    }

    fn on_remote_copy(&mut self, available_formats: &[ClipboardFormat]) {
        let file_fmt = self
            .negotiated_caps
            .contains(ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED)
            .then(|| {
                available_formats.iter().find(|f| {
                    f.name
                        .as_ref()
                        .is_some_and(|n| n.value() == ClipboardFormatName::FILE_LIST.value())
                })
            })
            .flatten();

        let preferred = file_fmt.or_else(|| {
            available_formats
                .iter()
                .find(|f| f.id == ClipboardFormatId::CF_UNICODETEXT)
                .or_else(|| {
                    available_formats
                        .iter()
                        .find(|f| f.id == ClipboardFormatId::CF_TEXT)
                })
        });

        if let Some(fmt) = preferred {
            let _ = self.tx_cmd.send(SessionCommand::Cliprdr(
                ClipboardMessage::SendInitiatePaste(fmt.id),
            ));
        }
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let response: OwnedFormatDataResponse = if !self.offer.is_active() {
            FormatDataResponse::new_error().into_owned()
        } else {
            let text = self
                .local_clip
                .lock()
                .ok()
                .and_then(|guard| match &*guard {
                    LocalClipboardContent::Text(t) => Some(t.clone()),
                    _ => None,
                })
                .unwrap_or_default();

            if request.format == ClipboardFormatId::CF_UNICODETEXT {
                FormatDataResponse::new_unicode_string(&text).into_owned()
            } else if request.format == ClipboardFormatId::CF_TEXT {
                FormatDataResponse::new_string(&text).into_owned()
            } else {
                FormatDataResponse::new_error().into_owned()
            }
        };

        let _ = self
            .tx_cmd
            .send(SessionCommand::Cliprdr(ClipboardMessage::SendFormatData(
                response,
            )));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        let decoded = response
            .to_unicode_string()
            .or_else(|_| response.to_string())
            .map(|s| s.trim_end_matches('\0').to_owned());
        if let Ok(text) = decoded {
            let _ = self.tx_event.try_send(SessionEvent::RemoteClipboardText {
                server_id: self.server_id,
                session_id: self.session_id,
                text,
            });
        }
    }

    fn on_file_contents_request(&mut self, request: FileContentsRequest) {
        if !self.offer.is_active() {
            self.send_file_contents_resp(FileContentsResponse::new_error(request.stream_id));
            return;
        }
        let Some(path) = self.resolve_upload_path(request.index, request.data_id) else {
            self.send_file_contents_resp(FileContentsResponse::new_error(request.stream_id));
            return;
        };

        if request.flags.contains(FileContentsFlags::SIZE) {
            match fs::metadata(&path) {
                Ok(meta) if meta.is_file() => {
                    self.send_file_contents_resp(FileContentsResponse::new_size_response(
                        request.stream_id,
                        meta.len(),
                    ));
                }
                _ => {
                    self.send_file_contents_resp(FileContentsResponse::new_error(request.stream_id));
                }
            }
            return;
        }

        if request.flags.contains(FileContentsFlags::RANGE) {
            let to_read = usize::try_from(request.requested_size)
                .unwrap_or(MAX_UPLOAD_READ_BYTES)
                .min(MAX_UPLOAD_READ_BYTES);
            let mut buf = vec![0u8; to_read];
            let read_res = File::open(&path).and_then(|mut f| {
                f.seek(SeekFrom::Start(request.position))?;
                let mut total = 0;
                while total < to_read {
                    let n = f.read(&mut buf[total..])?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                buf.truncate(total);
                Ok(buf)
            });
            match read_res {
                Ok(data) => {
                    self.send_file_contents_resp(FileContentsResponse::new_data_response(
                        request.stream_id,
                        data,
                    ));
                }
                Err(err) => {
                    warn!(path = %path.display(), %err, "Failed reading local file for CLIPRDR");
                    self.send_file_contents_resp(FileContentsResponse::new_error(request.stream_id));
                }
            }
            return;
        }

        self.send_file_contents_resp(FileContentsResponse::new_error(request.stream_id));
    }

    fn on_file_contents_response(&mut self, response: FileContentsResponse<'_>) {
        let outcome = self.staging.response(response);
        self.emit_staging_outcome(outcome);
    }

    fn on_remote_file_list(&mut self, files: &[FileDescriptor], clip_data_id: Option<u32>) {
        let outcome = self.staging.start(files, clip_data_id);
        self.emit_staging_outcome(outcome);
    }

    fn on_lock(&mut self, data_id: LockDataId) {
        if !self.offer.is_active() {
            return;
        }
        if self.locked_local_paths.len() >= MAX_LOCKED_FILE_LISTS {
            return;
        }
        if let Ok(guard) = self.local_clip.lock()
            && let LocalClipboardContent::Files { paths, .. } = &*guard
        {
            self.locked_local_paths.insert(data_id.0, (self.offer.generation(), paths.clone()));
        }
    }

    fn on_unlock(&mut self, data_id: LockDataId) {
        self.locked_local_paths.remove(&data_id.0);
    }
}

/// Non-blocking Linux audio playback backend using `cpal` (ALSA / PipeWire) for `RDPSND`.
/// Falls back silently if no audio output device is available.
#[derive(Debug)]
pub struct CpalRdpsndBackend {
    formats: Vec<AudioFormat>,
    sample_tx: std::sync::mpsc::SyncSender<Vec<i16>>,
    volume_bits: Arc<AtomicU32>,
    _worker: Option<thread::JoinHandle<()>>,
}

impl CpalRdpsndBackend {
    #[must_use]
    pub fn new() -> Self {
        let formats = vec![AudioFormat {
            format: WaveFormat::PCM,
            n_channels: 2,
            n_samples_per_sec: 44_100,
            n_avg_bytes_per_sec: 176_400,
            n_block_align: 4,
            bits_per_sample: 16,
            data: None,
        }];

        let (sample_tx, sample_rx) = std::sync::mpsc::sync_channel::<Vec<i16>>(64);
        let volume_bits = Arc::new(AtomicU32::new(1.0_f32.to_bits()));
        let worker_vol = Arc::clone(&volume_bits);

        let worker = thread::Builder::new()
            .name("rdpbandit-audio".to_owned())
            .spawn(move || run_cpal_audio_thread(sample_rx, worker_vol))
            .ok();

        Self {
            formats,
            sample_tx,
            volume_bits,
            _worker: worker,
        }
    }
}

impl Default for CpalRdpsndBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl RdpsndClientHandler for CpalRdpsndBackend {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn wave(&mut self, _format_no: usize, _ts: u32, data: Cow<'_, [u8]>) {
        if data.len() < 2 {
            return;
        }
        let samples: Vec<i16> = data
            .chunks_exact(2)
            .map(|c| i16::from_le_bytes([c[0], c[1]]))
            .collect();
        let _ = self.sample_tx.try_send(samples);
    }

    fn set_volume(&mut self, volume: VolumePdu) {
        let avg = (f32::from(volume.volume_left) + f32::from(volume.volume_right)) * 0.5 / 65535.0;
        self.volume_bits.store(avg.clamp(0.0, 1.0).to_bits(), Ordering::Relaxed);
    }

    fn set_pitch(&mut self, _pitch: PitchPdu) {}

    fn close(&mut self) {}
}

fn run_cpal_audio_thread(
    sample_rx: std::sync::mpsc::Receiver<Vec<i16>>,
    volume_bits: Arc<AtomicU32>,
) {
    let host = cpal::default_host();
    let Some(device) = host.default_output_device() else {
        warn!("No default audio output device found; remote audio will be muted");
        while sample_rx.recv().is_ok() {}
        return;
    };

    let Ok(default_cfg) = device.default_output_config() else {
        warn!("Unable to query default audio output config; remote audio muted");
        while sample_rx.recv().is_ok() {}
        return;
    };

    let channels = usize::from(default_cfg.channels()).max(1);
    let ring: Arc<Mutex<VecDeque<i16>>> = Arc::new(Mutex::new(VecDeque::with_capacity(44_100 * 2)));
    let ring_cb = Arc::clone(&ring);
    let vol_cb = Arc::clone(&volume_bits);
    let sample_format = default_cfg.sample_format();
    let stream_cfg: cpal::StreamConfig = default_cfg.into();

    let stream = match sample_format {
        cpal::SampleFormat::F32 => device.build_output_stream(
            &stream_cfg,
            move |out: &mut [f32], _| {
                fill_output_f32(out, channels, &ring_cb, &vol_cb);
            },
            |err| warn!(error = %err, "cpal audio output stream error"),
            None,
        ),
        cpal::SampleFormat::I16 => device.build_output_stream(
            &stream_cfg,
            move |out: &mut [i16], _| {
                fill_output_i16(out, channels, &ring_cb, &vol_cb);
            },
            |err| warn!(error = %err, "cpal audio output stream error"),
            None,
        ),
        other => {
            warn!(?other, "Unsupported cpal sample format; muting remote audio");
            while sample_rx.recv().is_ok() {}
            return;
        }
    };

    let Ok(stream) = stream else {
        warn!("Failed to build cpal audio output stream");
        while sample_rx.recv().is_ok() {}
        return;
    };

    if stream.play().is_err() {
        warn!("Failed to start cpal audio output stream");
        while sample_rx.recv().is_ok() {}
        return;
    }

    while let Ok(chunk) = sample_rx.recv() {
        if let Ok(mut buf) = ring.lock() {
            const MAX_SAMPLES: usize = 44_100 * 2;
            while buf.len() + chunk.len() > MAX_SAMPLES {
                buf.pop_front();
            }
            buf.extend(chunk);
        }
    }
    drop(stream);
}

fn fill_output_f32(
    out: &mut [f32],
    out_channels: usize,
    ring: &Arc<Mutex<VecDeque<i16>>>,
    vol_bits: &Arc<AtomicU32>,
) {
    let vol = f32::from_bits(vol_bits.load(Ordering::Relaxed));
    let Ok(mut buf) = ring.lock() else {
        out.fill(0.0);
        return;
    };

    for frame in out.chunks_mut(out_channels) {
        let l = buf.pop_front().unwrap_or(0) as f32 / 32768.0 * vol;
        let r = buf.pop_front().unwrap_or(0) as f32 / 32768.0 * vol;
        for (ch, sample) in frame.iter_mut().enumerate() {
            *sample = if ch % 2 == 0 { l } else { r };
        }
    }
}

fn fill_output_i16(
    out: &mut [i16],
    out_channels: usize,
    ring: &Arc<Mutex<VecDeque<i16>>>,
    vol_bits: &Arc<AtomicU32>,
) {
    let vol = f32::from_bits(vol_bits.load(Ordering::Relaxed));
    let Ok(mut buf) = ring.lock() else {
        out.fill(0);
        return;
    };

    for frame in out.chunks_mut(out_channels) {
        let l = (f32::from(buf.pop_front().unwrap_or(0)) * vol) as i16;
        let r = (f32::from(buf.pop_front().unwrap_or(0)) * vol) as i16;
        for (ch, sample) in frame.iter_mut().enumerate() {
            *sample = if ch % 2 == 0 { l } else { r };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use uuid::Uuid;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-artifacts").join(format!("rdpbandit_clip_test_{tag}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create test temp dir");
        dir
    }

    fn make_backend(
        base: &Path,
        local_clip: Arc<Mutex<LocalClipboardContent>>,
    ) -> (
        GtkCliprdrBackend,
        async_channel::Receiver<SessionEvent>,
        mpsc::UnboundedReceiver<SessionCommand>,
    ) {
        let (tx_event, rx_event) = async_channel::unbounded();
        let (tx_cmd, rx_cmd) = mpsc::unbounded_channel();
        let mut backend = GtkCliprdrBackend::new(
            Uuid::new_v4(),
            42,
            tx_event,
            tx_cmd,
            local_clip,
            Arc::new(ClipboardOfferState::default()),
        );
        backend.staging = RemoteFileStaging::new(base.join("staging"));
        backend.on_process_negotiated_capabilities(
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA
                | ClipboardGeneralCapabilityFlags::HUGE_FILE_SUPPORT_ENABLED,
        );
        (backend, rx_event, rx_cmd)
    }

    #[test]
    fn collect_local_file_entries_walks_folders_and_skips_symlinks() {
        let root = unique_test_dir("collect");
        let folder = root.join("docs");
        let nested = folder.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let f1 = root.join("hello.txt");
        let f2 = nested.join("notes.md");
        let link = root.join("escape_link");
        fs::write(&f1, b"abc").unwrap();
        fs::write(&f2, b"12345").unwrap();
        symlink(&f1, &link).unwrap();

        let (descs, paths) = collect_local_file_entries(&[f1, folder, link]);
        assert_eq!(descs.len(), 4);
        assert_eq!(paths.len(), 4);

        assert_eq!(descs[0].name, "hello.txt");
        assert_eq!(descs[0].relative_path, None);
        assert_eq!(descs[0].file_size, Some(3));

        assert_eq!(descs[1].name, "docs");
        assert_eq!(descs[1].relative_path, None);
        assert!(descs[1]
            .attributes
            .is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY)));

        assert_eq!(descs[2].name, "sub");
        assert_eq!(descs[2].relative_path.as_deref(), Some("docs"));

        assert_eq!(descs[3].name, "notes.md");
        assert_eq!(descs[3].relative_path.as_deref(), Some("docs\\sub"));
        assert_eq!(descs[3].file_size, Some(5));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn resolve_staged_path_rejects_traversal_and_null_bytes() {
        let base = Path::new("/tmp/batch");
        assert_eq!(
            staging::resolve_path(base, None, "file.txt"),
            Some(PathBuf::from("/tmp/batch/file.txt"))
        );
        assert_eq!(
            staging::resolve_path(base, Some("dir\\sub"), "a.bin"),
            Some(PathBuf::from("/tmp/batch/dir/sub/a.bin"))
        );
        assert_eq!(staging::resolve_path(base, Some("..\\etc"), "passwd"), None);
        assert_eq!(staging::resolve_path(base, None, ".."), None);
        assert_eq!(staging::resolve_path(base, None, "bad\0name"), None);
        assert_eq!(staging::resolve_path(base, None, "a/b"), None);
    }

    #[test]
    fn local_upload_serves_size_range_and_lock_snapshot() {
        let root = unique_test_dir("upload");
        let fpath = root.join("sample.bin");
        let payload = b"Hello RDP clipboard file transfer!";
        fs::write(&fpath, payload).unwrap();

        let (descs, paths) = collect_local_file_entries(&[fpath]);
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Files {
            descriptors: descs,
            paths,
        }));
        let (mut backend, _rx_ev, mut rx_cmd) = make_backend(&root, Arc::clone(&clip));

        backend.offer.activate();
        backend.on_lock(LockDataId(77));
        // Mutate live clipboard after lock; locked requests must keep working
        *clip.lock().unwrap() = LocalClipboardContent::Text("replaced".to_owned());

        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 1,
            index: 0,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 8,
            data_id: Some(77),
        });
        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 2,
            index: 0,
            flags: FileContentsFlags::RANGE,
            position: 6,
            requested_size: 13,
            data_id: Some(77),
        });
        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 3,
            index: 99,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 8,
            data_id: Some(77),
        });

        let msg1 = rx_cmd.try_recv().unwrap();
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(r1)) = msg1 else {
            panic!("expected SIZE response");
        };
        assert_eq!(r1.data_as_size().unwrap(), payload.len() as u64);

        let msg2 = rx_cmd.try_recv().unwrap();
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(r2)) = msg2 else {
            panic!("expected RANGE response");
        };
        assert_eq!(r2.data(), b"RDP clipboard");

        let msg3 = rx_cmd.try_recv().unwrap();
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(r3)) = msg3 else {
            panic!("expected error response");
        };
        assert!(r3.is_error());

        backend.on_unlock(LockDataId(77));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_streams_files_and_folders_then_emits_event() {
        let root = unique_test_dir("download");
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Empty));
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, clip);

        let files = vec![
            FileDescriptor::new("empty_dir").with_attributes(ClipboardFileAttributes::DIRECTORY),
            FileDescriptor::new("zero.txt")
                .with_attributes(ClipboardFileAttributes::ARCHIVE)
                .with_file_size(0),
            FileDescriptor::new("data.bin")
                .with_attributes(ClipboardFileAttributes::ARCHIVE)
                .with_relative_path("empty_dir")
                .with_file_size(10),
        ];

        backend.on_remote_file_list(&files, Some(9));

        // 1st file: zero.txt -> expects SIZE request
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(req1)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected SIZE request for zero.txt");
        };
        assert_eq!(req1.index, 1);
        assert!(req1.flags.contains(FileContentsFlags::SIZE));
        backend.on_file_contents_response(FileContentsResponse::new_size_response(
            req1.stream_id,
            0,
        ));

        // 2nd file: empty_dir\data.bin -> expects SIZE request
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(req2)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected SIZE request for data.bin");
        };
        assert_eq!(req2.index, 2);
        backend.on_file_contents_response(FileContentsResponse::new_size_response(
            req2.stream_id,
            10,
        ));

        // Chunk 1 of data.bin (4 bytes)
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(req3)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected first RANGE request");
        };
        assert!(req3.flags.contains(FileContentsFlags::RANGE));
        assert_eq!(req3.position, 0);
        backend.on_file_contents_response(FileContentsResponse::new_data_response(
            req3.stream_id,
            b"ABCD".to_vec(),
        ));

        // Chunk 2 of data.bin (remaining 6 bytes from offset 4)
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(req4)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected second RANGE request");
        };
        assert_eq!(req4.position, 4);
        assert_eq!(req4.requested_size, 6);
        backend.on_file_contents_response(FileContentsResponse::new_data_response(
            req4.stream_id,
            b"EFGHIJ".to_vec(),
        ));

        // Batch complete -> RemoteClipboardFiles emitted with only top-level paths
        let ev = rx_ev.try_recv().unwrap();
        let SessionEvent::RemoteClipboardFiles { server_id, session_id, paths } = ev else {
            panic!("expected RemoteClipboardFiles event");
        };
        assert_eq!(server_id, backend.server_id);
        assert_eq!(session_id, backend.session_id);
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].file_name().unwrap(), "empty_dir");
        assert_eq!(paths[1].file_name().unwrap(), "zero.txt");
        assert_eq!(fs::read(&paths[1]).unwrap(), b"");
        assert_eq!(fs::read(paths[0].join("data.bin")).unwrap(), b"ABCDEFGHIJ");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&paths[1]).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(paths[0].parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_rejects_empty_and_oversized_ranges_without_completion() {
        for (tag, payload) in [("empty_range", Vec::new()), ("oversized_range", b"four".to_vec())] {
            let root = unique_test_dir(tag);
            let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
            let files = [FileDescriptor::new("file.bin").with_file_size(3)];
            backend.on_remote_file_list(&files, Some(17));
            let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(size_req)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
            backend.on_file_contents_response(FileContentsResponse::new_size_response(size_req.stream_id, 3));
            let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(range_req)) = rx_cmd.try_recv().unwrap() else { panic!("expected RANGE request"); };
            backend.on_file_contents_response(FileContentsResponse::new_data_response(range_req.stream_id, payload));
            assert!(rx_ev.try_recv().is_err(), "failed transfer must not publish partial paths");
            assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 0, "failed batch should be removed");
            let _ = fs::remove_dir_all(root);
        }
    }

    #[test]
    fn remote_download_limits_descriptor_size_and_reported_size() {
        let root = unique_test_dir("limits");
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
        let files = [FileDescriptor::new("too_large.bin").with_file_size(256 * 1024 * 1024 + 1)];
        backend.on_remote_file_list(&files, Some(31));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(req)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
        backend.on_file_contents_response(FileContentsResponse::new_size_response(req.stream_id, 256 * 1024 * 1024 + 1));
        assert!(rx_ev.try_recv().is_err());
        assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 0);

        let files = [FileDescriptor::new("reported_large.bin")];
        backend.on_remote_file_list(&files, Some(32));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(req)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
        backend.on_file_contents_response(FileContentsResponse::new_size_response(req.stream_id, 256 * 1024 * 1024 + 1));
        assert!(rx_ev.try_recv().is_err());
        assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_size_uses_descriptor_minimum() {
        let root = unique_test_dir("size_minimum");
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
        let files = [FileDescriptor::new("minimum.bin").with_file_size(2)];
        backend.on_remote_file_list(&files, Some(34));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(size)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
        backend.on_file_contents_response(FileContentsResponse::new_size_response(size.stream_id, 9));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(range)) = rx_cmd.try_recv().unwrap() else { panic!("expected RANGE request"); };
        assert_eq!(range.requested_size, 2);
        backend.on_file_contents_response(FileContentsResponse::new_data_response(range.stream_id, b"ok".to_vec()));
        assert!(matches!(rx_ev.try_recv().unwrap(), SessionEvent::RemoteClipboardFiles { .. }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_replacement_errors_and_stale_responses_clean_up() {
        let root = unique_test_dir("replacement");
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
        backend.on_remote_file_list(&[FileDescriptor::new("old.bin")], Some(41));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(old_size)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
        backend.on_file_contents_response(FileContentsResponse::new_size_response(old_size.stream_id, 3));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(old_range)) = rx_cmd.try_recv().unwrap() else { panic!("expected RANGE request"); };
        backend.on_remote_file_list(&[FileDescriptor::new("new.bin")], Some(42));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(new_size)) = rx_cmd.try_recv().unwrap() else { panic!("expected replacement SIZE request"); };
        assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 1);
        backend.on_file_contents_response(FileContentsResponse::new_size_response(old_range.stream_id, 3));
        backend.on_file_contents_response(FileContentsResponse::new_error(new_size.stream_id));
        assert!(rx_ev.try_recv().is_err());
        assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 0);
        backend.on_file_contents_response(FileContentsResponse::new_size_response(new_size.stream_id, 4));
        assert!(rx_ev.try_recv().is_err());
        assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_directory_only_empty_and_retention_are_safe() {
        let root = unique_test_dir("retention");
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
        backend.on_remote_file_list(&[FileDescriptor::new("folder").with_attributes(ClipboardFileAttributes::DIRECTORY)], Some(51));
        let SessionEvent::RemoteClipboardFiles { paths, .. } = rx_ev.try_recv().unwrap() else { panic!("expected directory completion"); };
        assert!(paths[0].is_dir());
        backend.on_remote_file_list(&[], Some(52));
        assert!(rx_cmd.try_recv().is_err());
        assert!(rx_ev.try_recv().is_err());
        let unrelated = root.join("staging/unrelated");
        fs::create_dir_all(&unrelated).unwrap();
        for i in 0..3 {
            backend.on_remote_file_list(&[FileDescriptor::new(format!("dir{i}")).with_attributes(ClipboardFileAttributes::DIRECTORY)], Some(60 + i));
            assert!(matches!(rx_ev.try_recv().unwrap(), SessionEvent::RemoteClipboardFiles { .. }));
            let count = fs::read_dir(root.join("staging")).unwrap().count();
            assert_eq!(count, (i as usize + 2).min(2) + 1);
        }
        assert!(unrelated.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_filesystem_conflicts_fail_without_orphans() {
        let root = unique_test_dir("fs_failure");
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
        backend.on_remote_file_list(&[
            FileDescriptor::new("blocker").with_attributes(ClipboardFileAttributes::DIRECTORY),
            FileDescriptor::new("blocker"),
        ], Some(71));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(size)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
        backend.on_file_contents_response(FileContentsResponse::new_size_response(size.stream_id, 1));
        assert!(rx_ev.try_recv().is_err());
        assert_eq!(fs::read_dir(root.join("staging")).unwrap().count(), 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn remote_download_ignores_wrong_stream_without_losing_active_transfer() {
        let root = unique_test_dir("wrong_stream");
        let (mut backend, rx_ev, mut rx_cmd) = make_backend(&root, Arc::new(Mutex::new(LocalClipboardContent::Empty)));
        let files = [FileDescriptor::new("file.bin").with_file_size(3)];
        backend.on_remote_file_list(&files, Some(17));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(size_req)) = rx_cmd.try_recv().unwrap() else { panic!("expected SIZE request"); };
        backend.on_file_contents_response(FileContentsResponse::new_size_response(size_req.stream_id.wrapping_add(10), 3));
        backend.on_file_contents_response(FileContentsResponse::new_size_response(size_req.stream_id, 3));
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsRequest(range_req)) = rx_cmd.try_recv().unwrap() else { panic!("expected RANGE request"); };
        assert!(range_req.flags.contains(FileContentsFlags::RANGE));
        assert_eq!(range_req.data_id, Some(17));
        backend.on_file_contents_response(FileContentsResponse::new_data_response(range_req.stream_id, b"abc".to_vec()));
        assert!(matches!(rx_ev.try_recv().unwrap(), SessionEvent::RemoteClipboardFiles { .. }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cliprdr_initialization_handshake_transitions_to_ready_even_when_clipboard_empty() {
        use ironrdp::cliprdr::CliprdrClient;
        use ironrdp::cliprdr::pdu::{
            Capabilities, ClipboardFormatName, ClipboardPdu, ClipboardProtocolVersion, FormatList,
            FormatListResponse,
        };
        use ironrdp::core::encode_vec;
        use ironrdp::svc::SvcProcessor;

        let root = unique_test_dir("handshake");
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Empty));
        let (backend, _rx_ev, mut rx_cmd) = make_backend(&root, Arc::clone(&clip));
        let mut client = CliprdrClient::new(Box::new(backend));

        // 1. Server sends Capabilities (with file streaming) + MonitorReady while local clip is Empty.
        let server_caps = ClipboardPdu::Capabilities(Capabilities::new(
            ClipboardProtocolVersion::V2,
            ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
                | ClipboardGeneralCapabilityFlags::STREAM_FILECLIP_ENABLED
                | ClipboardGeneralCapabilityFlags::FILECLIP_NO_FILE_PATHS
                | ClipboardGeneralCapabilityFlags::CAN_LOCK_CLIPDATA,
        ));
        client
            .process(&encode_vec(&server_caps).unwrap())
            .expect("process server capabilities");
        client
            .process(&encode_vec(&ClipboardPdu::MonitorReady).unwrap())
            .expect("process monitor ready");

        // Backend must respond with SendInitiateCopy so CliprdrClient sends initial handshake PDUs.
        let SessionCommand::Cliprdr(ClipboardMessage::SendInitiateCopy(initial_formats)) =
            rx_cmd.try_recv().expect("expected SendInitiateCopy on MonitorReady")
        else {
            panic!("expected SendInitiateCopy");
        };
        assert!(initial_formats.is_empty());

        let init_vec: Vec<ironrdp::svc::SvcMessage> = client
            .initiate_copy(&initial_formats)
            .expect("initiate_copy in Initialization state")
            .into();
        assert_eq!(init_vec.len(), 3);

        // 2. Server acknowledges with FormatListResponse::Ok -> channel becomes Ready.
        let ack = ClipboardPdu::FormatListResponse(FormatListResponse::Ok);
        client
            .process(&encode_vec(&ack).unwrap())
            .expect("process FormatListResponse::Ok");

        // Local file copy must now succeed without "clipboard channel is not in Ready state".
        let fpath = root.join("doc.txt");
        fs::write(&fpath, b"test").unwrap();
        let (descs, _) = collect_local_file_entries(&[fpath]);
        assert!(client.initiate_file_copy(descs).is_ok());

        // 3. Server sends FileGroupDescriptorW FormatList -> backend must request paste via initiate_paste.
        let remote_formats = [ClipboardFormat::new(ClipboardFormatId::new(0xC001))
            .with_name(ClipboardFormatName::FILE_LIST)];
        let remote_fl = ClipboardPdu::FormatList(
            FormatList::new_unicode(&remote_formats, true).expect("build server FormatList"),
        );
        client
            .process(&encode_vec(&remote_fl).unwrap())
            .expect("process server FormatList");

        let SessionCommand::Cliprdr(ClipboardMessage::SendInitiatePaste(fmt_id)) =
            rx_cmd.try_recv().expect("expected SendInitiatePaste for remote FILE_LIST")
        else {
            panic!("expected SendInitiatePaste");
        };
        assert!(client.initiate_paste(fmt_id).is_ok());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_background_connection_does_not_advertise_staged_files() {
        let root = unique_test_dir("background_advertise");
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Files {
            descriptors: vec![FileDescriptor::new("staged.txt")],
            paths: vec![root.join("staged.txt")],
        }));
        let (mut backend, _rx_ev, mut rx_cmd) = make_backend(&root, clip);

        backend.on_ready();
        assert!(
            rx_cmd.try_recv().is_err(),
            "an inactive offer must not be advertised to the remote"
        );

        backend.offer.activate();
        backend.on_ready();
        let SessionCommand::Cliprdr(ClipboardMessage::SendInitiateFileCopy(descriptors)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected a foreground file offer");
        };
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].name, "staged.txt");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn revoked_offer_refuses_text_and_file_reads_at_the_cliprdr_seam() {
        let root = unique_test_dir("revoked");
        let fpath = root.join("secret.bin");
        let payload = b"private clipboard data";
        fs::write(&fpath, payload).unwrap();

        let (descs, paths) = collect_local_file_entries(&[fpath]);
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Files {
            descriptors: descs,
            paths,
        }));
        let (mut backend, _rx_ev, mut rx_cmd) = make_backend(&root, Arc::clone(&clip));
        backend.offer.activate();
        backend.on_lock(LockDataId(5));

        // The foreground offer serves a locked read.
        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 1,
            index: 0,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 0,
            data_id: Some(5),
        });
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(active)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected active SIZE response");
        };
        assert_eq!(active.data_as_size().unwrap(), payload.len() as u64);

        // Moving the connection to the background revokes the offer. The gate must refuse
        // every later CLIPRDR request on its own, even before the staged clip is cleared.
        backend.offer.revoke();

        backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId::CF_UNICODETEXT,
        });
        let SessionCommand::Cliprdr(ClipboardMessage::SendFormatData(text_response)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected format data response");
        };
        assert!(text_response.is_error());

        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 2,
            index: 0,
            flags: FileContentsFlags::RANGE,
            position: 0,
            requested_size: payload.len() as u32,
            data_id: Some(5),
        });
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(file_response)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected file contents response");
        };
        assert!(file_response.is_error());

        // A lock accepted while background must not create a snapshot for later offers.
        backend.on_lock(LockDataId(6));
        assert!(!backend.locked_local_paths.contains_key(&6));
        assert!(rx_cmd.try_recv().is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_new_offer_generation_rejects_stale_locked_file_snapshots() {
        let root = unique_test_dir("offer_generation");
        let old_path = root.join("old.bin");
        let new_path = root.join("new.bin");
        fs::write(&old_path, b"old").unwrap();
        fs::write(&new_path, b"new-data").unwrap();

        let (old_descs, old_paths) = collect_local_file_entries(&[old_path]);
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Files {
            descriptors: old_descs,
            paths: old_paths,
        }));
        let (mut backend, _rx_ev, mut rx_cmd) = make_backend(&root, Arc::clone(&clip));
        backend.offer.activate();
        backend.on_lock(LockDataId(9));

        backend.offer.revoke();
        let (new_descs, new_paths) = collect_local_file_entries(&[new_path]);
        *clip.lock().unwrap() = LocalClipboardContent::Files {
            descriptors: new_descs,
            paths: new_paths,
        };
        backend.offer.activate();
        backend.on_lock(LockDataId(10));

        // The lock from the previous offer is stale even though the same data id is asked for.
        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 1,
            index: 0,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 0,
            data_id: Some(9),
        });
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(stale)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected stale response");
        };
        assert!(stale.is_error());

        backend.on_file_contents_request(FileContentsRequest {
            stream_id: 2,
            index: 0,
            flags: FileContentsFlags::SIZE,
            position: 0,
            requested_size: 0,
            data_id: Some(10),
        });
        let SessionCommand::Cliprdr(ClipboardMessage::SendFileContentsResponse(current)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected current response");
        };
        assert_eq!(current.data_as_size().unwrap(), 8);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn inactive_offer_does_not_advertise_or_answer_text() {
        let root = unique_test_dir("inactive");
        let clip = Arc::new(Mutex::new(LocalClipboardContent::Text(
            "must not leak".to_owned(),
        )));
        let (mut backend, _rx_ev, mut rx_cmd) = make_backend(&root, clip);

        backend.send_initial_format_list();
        let SessionCommand::Cliprdr(ClipboardMessage::SendInitiateCopy(formats)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected format list");
        };
        assert!(formats.is_empty(), "background connection has nothing to advertise");

        backend.on_format_data_request(FormatDataRequest {
            format: ClipboardFormatId::CF_UNICODETEXT,
        });
        let SessionCommand::Cliprdr(ClipboardMessage::SendFormatData(response)) =
            rx_cmd.try_recv().unwrap()
        else {
            panic!("expected format data response");
        };
        assert!(response.is_error());
        assert!(rx_cmd.try_recv().is_err());

        let _ = fs::remove_dir_all(root);
    }
}
