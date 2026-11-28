use std::collections::VecDeque;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use ironrdp::cliprdr::pdu::{ClipboardFileAttributes, FileContentsFlags, FileContentsRequest, FileContentsResponse, FileDescriptor};

const MAX_CLIPBOARD_FILE_SIZE: u64 = 256 * 1024 * 1024;
const MAX_CLIPBOARD_TOTAL_SIZE: u64 = 512 * 1024 * 1024;
const DOWNLOAD_CHUNK_SIZE: usize = 64 * 1024;
const MAX_STAGING_BATCHES: usize = 2;

#[derive(Debug)]
struct QueuedFile { index: i32, dest: PathBuf, descriptor_size: Option<u64> }
#[derive(Debug)]
enum Transfer { Size { index: i32, dest: PathBuf, descriptor_size: Option<u64> }, Data { index: i32, file: File, offset: u64, target: u64 } }
#[derive(Debug)]
struct Batch { dir: PathBuf, data_id: Option<u32>, top_paths: Vec<PathBuf>, queue: VecDeque<QueuedFile>, total: u64, in_flight: Option<(u32, Transfer)> }
#[derive(Debug, Default)]
pub(super) struct RemoteFileStaging { root: PathBuf, retained: VecDeque<PathBuf>, active: Option<Batch>, next_id: u32 }
#[derive(Debug, Default)]
pub(super) struct Outcome { pub request: Option<FileContentsRequest>, pub completed: Option<Vec<PathBuf>>, pub failed: bool }

impl RemoteFileStaging {
    pub fn new(root: PathBuf) -> Self { Self { root, retained: VecDeque::new(), active: None, next_id: 1 } }
    fn request_for_next(&mut self) -> Outcome {
        let Some(batch) = self.active.as_mut() else { return Outcome::default() };
        let data_id = batch.data_id;
        let Some(item) = batch.queue.pop_front() else {
            let Some(batch) = self.active.take() else { return Outcome::default() };
            let completed = (!batch.top_paths.is_empty()).then_some(batch.top_paths);
            self.retained.push_back(batch.dir);
            while self.retained.len() > MAX_STAGING_BATCHES { if let Some(path) = self.retained.pop_front() { let _ = fs::remove_dir_all(path); } }
            return Outcome { completed, ..Outcome::default() };
        };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let request = FileContentsRequest { stream_id: id, index: item.index, flags: FileContentsFlags::SIZE, position: 0, requested_size: 8, data_id };
        batch.in_flight = Some((id, Transfer::Size { index: item.index, dest: item.dest, descriptor_size: item.descriptor_size }));
        Outcome { request: Some(request), ..Outcome::default() }
    }
    pub fn start(&mut self, files: &[FileDescriptor], data_id: Option<u32>) -> Outcome {
        self.abort();
        if files.is_empty() { return Outcome::default(); }
        if fs::create_dir_all(&self.root).is_err() { return Outcome { failed: true, ..Outcome::default() }; }
        let dir = self.root.join(Uuid::new_v4().to_string());
        if DirBuilder::new().mode(0o700).create(&dir).is_err() { return Outcome { failed: true, ..Outcome::default() }; }
        let mut top_paths = Vec::new(); let mut queue = VecDeque::new();
        for (idx, desc) in files.iter().enumerate() {
            let Some(dest) = resolve_path(&dir, desc.relative_path.as_deref(), &desc.name) else {
                let _ = fs::remove_dir_all(&dir);
                return Outcome { failed: true, ..Outcome::default() };
            };
            if desc.relative_path.is_none() && !top_paths.contains(&dest) { top_paths.push(dest.clone()); }
            if desc.attributes.is_some_and(|a| a.contains(ClipboardFileAttributes::DIRECTORY)) {
                if fs::create_dir_all(&dest).is_err() { let _ = fs::remove_dir_all(&dir); return Outcome { failed: true, ..Outcome::default() }; }
            } else if let Ok(index) = i32::try_from(idx) { queue.push_back(QueuedFile { index, dest, descriptor_size: desc.file_size }); }
        }
        self.active = Some(Batch { dir, data_id, top_paths, queue, total: 0, in_flight: None });
        self.request_for_next()
    }
    pub fn response(&mut self, response: FileContentsResponse<'_>) -> Outcome {
        let Some(batch) = self.active.as_mut() else { return Outcome::default() };
        let Some((expected, state)) = batch.in_flight.take() else { return Outcome::default() };
        if expected != response.stream_id() { batch.in_flight = Some((expected, state)); return Outcome::default(); }
        if response.is_error() { self.abort(); return Outcome { failed: true, ..Outcome::default() }; }
        match state {
            Transfer::Size { index, dest, descriptor_size } => {
                let Ok(size) = response.data_as_size() else { self.abort(); return Outcome { failed: true, ..Outcome::default() }; };
                let target = descriptor_size.map_or(size, |d| size.min(d));
                if target > MAX_CLIPBOARD_FILE_SIZE || batch.total.saturating_add(target) > MAX_CLIPBOARD_TOTAL_SIZE { self.abort(); return Outcome { failed: true, ..Outcome::default() }; }
                batch.total += target;
                if let Some(parent) = dest.parent() { if fs::create_dir_all(parent).is_err() { self.abort(); return Outcome { failed: true, ..Outcome::default() }; } }
                let file = match OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&dest) { Ok(f) => f, Err(_) => { self.abort(); return Outcome { failed: true, ..Outcome::default() }; } };
                if target == 0 { drop(file); return self.request_for_next(); }
                let id = self.next_id; self.next_id = self.next_id.wrapping_add(1).max(1); let data_id = batch.data_id; let amount = target.min(DOWNLOAD_CHUNK_SIZE as u64) as u32;
                batch.in_flight = Some((id, Transfer::Data { index, file, offset: 0, target }));
                Outcome { request: Some(FileContentsRequest { stream_id: id, index, flags: FileContentsFlags::RANGE, position: 0, requested_size: amount, data_id }), ..Outcome::default() }
            }
            Transfer::Data { index, mut file, mut offset, target } => {
                let data = response.data();
                if data.is_empty() || data.len() as u64 > target.saturating_sub(offset) {
                    drop(file);
                    self.abort();
                    return Outcome { failed: true, ..Outcome::default() };
                }
                if file.write_all(data).is_err() { drop(file); self.abort(); return Outcome { failed: true, ..Outcome::default() }; }
                offset = offset.saturating_add(data.len() as u64);
                if offset >= target {
                    if file.flush().is_err() { drop(file); self.abort(); return Outcome { failed: true, ..Outcome::default() }; }
                    drop(file); self.request_for_next()
                } else {
                    let id = self.next_id; self.next_id = self.next_id.wrapping_add(1).max(1); let data_id = batch.data_id; let amount = (target-offset).min(DOWNLOAD_CHUNK_SIZE as u64) as u32;
                    batch.in_flight = Some((id, Transfer::Data { index, file, offset, target }));
                    Outcome { request: Some(FileContentsRequest { stream_id: id, index, flags: FileContentsFlags::RANGE, position: offset, requested_size: amount, data_id }), ..Outcome::default() }
                }
            }
        }
    }
    fn abort(&mut self) { if let Some(batch) = self.active.take() { let _ = fs::remove_dir_all(batch.dir); } }
}
pub(super) fn resolve_path(root: &Path, relative: Option<&str>, name: &str) -> Option<PathBuf> {
    fn valid(s: &str) -> bool { !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', '\0']) }
    if !valid(name) { return None; }
    let mut path = root.to_path_buf();
    if let Some(relative) = relative { for part in relative.split(['\\', '/']) { if part.is_empty() { continue; } if !valid(part) { return None; } path.push(part); } }
    path.push(name); Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp::cliprdr::pdu::FileContentsResponse;

    fn test_root(tag: &str) -> PathBuf {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-artifacts")
            .join(format!("staging_{tag}_{}", Uuid::new_v4()));
        fs::create_dir_all(&root).expect("create project-local test root");
        root
    }

    fn take_request(outcome: Outcome) -> FileContentsRequest {
        outcome.request.expect("expected next file-content request")
    }

    #[test]
    fn cumulative_limit_rejects_next_file_before_creating_it() {
        let root = test_root("cumulative_limit");
        let files = [FileDescriptor::new("first.bin"), FileDescriptor::new("second.bin")];
        let mut staging = RemoteFileStaging::new(root.clone());
        let size_request = take_request(staging.start(&files, Some(9)));
        let range_request = take_request(staging.response(FileContentsResponse::new_size_response(size_request.stream_id, 1)));
        let next_size_request = take_request(staging.response(FileContentsResponse::new_data_response(range_request.stream_id, b"x".to_vec())));

        // Seed the private counter near the production ceiling to avoid allocating a huge fixture.
        staging.active.as_mut().unwrap().total = MAX_CLIPBOARD_TOTAL_SIZE - 1;
        let failed = staging.response(FileContentsResponse::new_size_response(next_size_request.stream_id, 2));

        assert!(failed.failed);
        assert!(staging.active.is_none());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0, "rejected cumulative total removes the batch");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn abort_drops_open_file_and_removes_partial_batch() {
        let root = test_root("open_file_cleanup");
        let mut staging = RemoteFileStaging::new(root.clone());
        let size_request = take_request(staging.start(&[FileDescriptor::new("partial.bin")], Some(10)));
        let range_request = take_request(staging.response(FileContentsResponse::new_size_response(size_request.stream_id, 4)));
        let batch_dir = fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
        let partial = batch_dir.join("partial.bin");
        assert!(partial.exists());

        let failed = staging.response(FileContentsResponse::new_error(range_request.stream_id));

        assert!(failed.failed);
        assert!(staging.active.is_none());
        assert!(!batch_dir.exists(), "abort removes the batch while its transfer owned an open file");
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }
}
