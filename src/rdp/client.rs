use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use ironrdp::cliprdr::Cliprdr;
use ironrdp::cliprdr::backend::ClipboardMessage;
use ironrdp::connector::connection_activation::ConnectionActivationState;
use ironrdp::connector::sspi::generator::NetworkRequest;
use ironrdp::connector::{
    BitmapConfig, ClientConnector, Config, ConnectionResult, ConnectorResult, Credentials,
    DesktopSize, ServerName,
};
use ironrdp::core::WriteBuf;
use ironrdp::displaycontrol::client::DisplayControlClient;
use ironrdp::displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp::dvc::DrdynvcClient;
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{Database, Operation};
use ironrdp::pdu::gcc::KeyboardType;
use ironrdp::pdu::input::fast_path::FastPathInputEvent;
use ironrdp::pdu::rdp::capability_sets::{MajorPlatformType, client_codecs_capabilities};
use ironrdp::pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
use ironrdp::rdpdr::Rdpdr;
use ironrdp::rdpsnd::client::{NoopRdpsndBackend, Rdpsnd};
use ironrdp::session::image::DecodedImage;
use ironrdp::session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, fast_path};
use ironrdp_tokio::{
    NetworkClient, TokioFramed, connect_begin, connect_finalize, mark_as_upgraded,
    single_sequence_step_read, split_tokio_framed,
};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{
    AudioMode, EffectiveCodec, EffectiveSettings, NodeId, ResizePolicy, TrustedCert,
    normalize_rdp_dimensions,
};

use super::cert::{self, CertDecision, CertInfo};
use super::devices::{DRIVE_DEVICE_ID, LinuxRdpdrBackend, PRINTER_DEVICE_ID};
use super::channels::{
    ClipboardOfferState, CpalRdpsndBackend, GtkCliprdrBackend, LocalClipboardContent,
    collect_local_file_entries,
};
use super::attempt::{CancelToken, Cancelled, SetupGuard, SetupStage, await_cert_decision};
use super::frames::{FramePublish, FrameSlot};
use super::tls::{CertificateInspector, TlsStream};
use super::input::ctrl_alt_del_events;

/// Decoded RGBA8888 framebuffer emitted to the GTK4 display canvas.
#[derive(Debug, Clone)]
pub struct FrameBuffer {
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// Cursor visibility updates sent from the remote session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerShape {
    Default,
    Hidden,
}

/// Connection lifecycle state for a server node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStatus {
    Disconnected,
    Connecting,
    Connected { width: u16, height: u16 },
    Error(String),
}

/// Commands sent from the GTK4 UI (or channel callbacks) into a running RDP session task.
#[derive(Debug)]
pub enum SessionCommand {
    Input(Vec<Operation>),
    SendCtrlAltDel,
    Resize { width: u16, height: u16 },
    LocalClipboardChanged(u64, String),
    LocalClipboardFiles(u64, Vec<PathBuf>),
    /// Drop the local offer after its connection left the foreground or was replaced.
    RevokeLocalClipboardOffer,
    Cliprdr(ClipboardMessage),
    Disconnect,
}

/// Events emitted from a running RDP session task to the GTK4 UI thread.
#[derive(Debug)]
pub enum SessionEvent {
    StateChanged {
        server_id: NodeId,
        session_id: u64,
        state: SessionStatus,
    },
    /// A wake notification for one connection generation's replaceable frame slot.
    ///
    /// The frame itself lives in [`FrameSlot`], so a slow consumer can never accumulate
    /// one full desktop allocation per graphics update.
    FrameReady {
        server_id: NodeId,
        session_id: u64,
    },
    PointerChanged {
        server_id: NodeId,
        session_id: u64,
        shape: PointerShape,
    },
    CertPrompt {
        server_id: NodeId,
        session_id: u64,
        cert: CertInfo,
        responder: oneshot::Sender<CertDecision>,
    },
    PersistTrustedCert {
        profile_id: Uuid,
        server_id: NodeId,
        session_id: u64,
        cert: TrustedCert,
    },
    RemoteClipboardText {
        server_id: NodeId,
        session_id: u64,
        text: String,
    },
    RemoteClipboardFiles {
        server_id: NodeId,
        session_id: u64,
        paths: Vec<PathBuf>,
    },
    /// The remote desktop could not be resized through Display Control. The session stays
    /// connected and the existing framebuffer is scaled locally to fit the pane.
    ResizeUnavailable {
        server_id: NodeId,
        session_id: u64,
    },
}

/// Parameters required to launch one RDP session.
pub struct SessionLaunchParams {
    pub profile_id: Uuid,
    pub server_id: NodeId,
    pub host: String,
    pub port: u16,
    pub initial_width: u16,
    pub initial_height: u16,
    pub settings: EffectiveSettings,
    pub decrypted_password: Zeroizing<String>,
    pub trusted_fingerprints: Vec<String>,
}

struct NoopNetworkClient;

impl NetworkClient for NoopNetworkClient {
    async fn send(&mut self, _network_request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ironrdp::connector::general_err!(
            "HTTP/KDC proxy requests are not supported without a configured proxy"
        ))
    }
}

/// Run the full connect + active RDP loop for one server until disconnect, cancellation, or error.
pub async fn run_session(
    session_id: u64,
    params: SessionLaunchParams,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
    cmd_tx_internal: mpsc::UnboundedSender<SessionCommand>,
    event_tx: async_channel::Sender<SessionEvent>,
    frames: Arc<FrameSlot>,
    cancel: CancelToken,
    clipboard_offer: Arc<ClipboardOfferState>,
) {
    let server_id = params.server_id;
    if cancel.is_cancelled() {
        // The attempt was cancelled before its worker started: never advertise Connecting.
        let _ = event_tx
            .send(SessionEvent::StateChanged {
                server_id,
                session_id,
                state: SessionStatus::Disconnected,
            })
            .await;
        return;
    }
    let _ = event_tx
        .send(SessionEvent::StateChanged {
            server_id,
            session_id,
            state: SessionStatus::Connecting,
        })
        .await;

    let local_clip = Arc::new(Mutex::new(LocalClipboardContent::Empty));
    let (mut target_width, mut target_height) =
        normalize_rdp_dimensions(params.initial_width, params.initial_height);
    let resize_policy = params.settings.display.resize_policy();
    let mut trusted_fps = params.trusted_fingerprints.clone();

    loop {
        match connect_once(
            session_id,
            &params,
            target_width,
            target_height,
            &trusted_fps,
            &local_clip,
            &clipboard_offer,
            &cmd_tx_internal,
            &event_tx,
            &cancel,
        )
        .await
        {
            Ok(setup) => {
                let SetupSuccess {
                    connection_result: conn_res,
                    framed,
                    newly_trusted,
                } = setup;
                if let Some(fp) = newly_trusted {
                    trusted_fps.push(fp);
                }
                if cancel.is_cancelled() {
                    // RDP activation completed, but cancellation won the race. Close the
                    // established session politely and never publish Connected.
                    let _ = run_active_stage(
                        server_id,
                        session_id,
                        conn_res,
                        framed,
                        resize_policy,
                        &mut cmd_rx,
                        &local_clip,
                        &clipboard_offer,
                        &event_tx,
                        &cancel,
                        &frames,
                    )
                    .await;
                    let _ = event_tx
                        .send(SessionEvent::StateChanged {
                            server_id,
                            session_id,
                            state: SessionStatus::Disconnected,
                        })
                        .await;
                    break;
                }

                let actual_w = conn_res.desktop_size.width;
                let actual_h = conn_res.desktop_size.height;
                let _ = event_tx
                    .send(SessionEvent::StateChanged {
                        server_id,
                        session_id,
                        state: SessionStatus::Connected {
                            width: actual_w,
                            height: actual_h,
                        },
                    })
                    .await;

                match run_active_stage(
                    server_id,
                    session_id,
                    conn_res,
                    framed,
                    resize_policy,
                    &mut cmd_rx,
                    &local_clip,
                    &clipboard_offer,
                    &event_tx,
                    &cancel,
                    &frames,
                )
                .await
                {
                    Ok(LoopOutcome::ReconnectSize { width, height }) => {
                        // A re-established connection must not serve the previous offer: its
                        // remote clipboard and file data ids no longer refer to this state.
                        if let Ok(mut guard) = local_clip.lock() {
                            *guard = LocalClipboardContent::Empty;
                        }
                        clipboard_offer.revoke();
                        frames.clear_pending();
                        info!(%server_id, width, height, "Reconnecting session with updated resolution");
                        target_width = width;
                        target_height = height;
                        continue;
                    }
                    Ok(LoopOutcome::Disconnected) => {
                        let _ = event_tx
                            .send(SessionEvent::StateChanged {
                                server_id,
                                session_id,
                                state: SessionStatus::Disconnected,
                            })
                            .await;
                        break;
                    }
                    Err(e) => {
                        let state = if cancel.is_cancelled() {
                            SessionStatus::Disconnected
                        } else {
                            SessionStatus::Error(format!("{e:#}"))
                        };
                        let _ = event_tx
                            .send(SessionEvent::StateChanged {
                                server_id,
                                session_id,
                                state,
                            })
                            .await;
                        break;
                    }
                }
            }
            Err(SetupError::Cancelled) => {
                let _ = event_tx
                    .send(SessionEvent::StateChanged {
                        server_id,
                        session_id,
                        state: SessionStatus::Disconnected,
                    })
                    .await;
                break;
            }
            Err(SetupError::Failed(e)) => {
                let state = if cancel.is_cancelled() {
                    SessionStatus::Disconnected
                } else {
                    SessionStatus::Error(format!("{e:#}"))
                };
                let _ = event_tx
                    .send(SessionEvent::StateChanged {
                        server_id,
                        session_id,
                        state,
                    })
                    .await;
                break;
            }
        }
    }
}

fn build_connector_config(
    params: &SessionLaunchParams,
    width: u16,
    height: u16,
) -> Result<Config> {
    let exp = &params.settings.experience;
    let res = &params.settings.resources;
    let creds = &params.settings.credentials;

    let mut perf_flags = PerformanceFlags::empty();
    if !exp.desktop_wallpaper {
        perf_flags |= PerformanceFlags::DISABLE_WALLPAPER;
    }
    if !exp.full_window_drag {
        perf_flags |= PerformanceFlags::DISABLE_FULLWINDOWDRAG;
    }
    if !exp.menu_animations {
        perf_flags |= PerformanceFlags::DISABLE_MENUANIMATIONS;
    }
    if !exp.visual_themes {
        perf_flags |= PerformanceFlags::DISABLE_THEMING;
    }
    if exp.font_smoothing {
        perf_flags |= PerformanceFlags::ENABLE_FONT_SMOOTHING;
    }

    // The pinned ironrdp-connector 0.10 has no bitmap-cache configuration: it always emits an
    // empty BitmapCache capability. The saved `bitmap_caching` preference is therefore retained
    // for profile compatibility but is intentionally not consumed here.
    let graphics = exp.graphics_capabilities();
    let codec_args: &[&str] = match graphics.codec {
        EffectiveCodec::Automatic => &["remotefx:on"],
        EffectiveCodec::Uncompressed => &["remotefx:off"],
    };
    let codecs = client_codecs_capabilities(codec_args)
        .map_err(|msg| anyhow!("failed to build codec capabilities: {msg}"))?;

    let compression_type = exp.bulk_compression.then_some(CompressionType::Rdp61);
    let username = creds.username.trim().to_owned();
    let domain = if creds.domain.trim().is_empty()
        || username.contains('\\')
        || username.contains('@')
    {
        None
    } else {
        Some(creds.domain.trim().to_owned())
    };

    Ok(Config {
        credentials: Credentials::UsernamePassword {
            username,
            password: params.decrypted_password.as_str().to_owned(),
        },
        domain,
        enable_tls: true,
        enable_credssp: true,
        keyboard_type: KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width, height },
        desktop_scale_factor: 0,
        bitmap: Some(BitmapConfig {
            lossy_compression: graphics.lossy_bitmap_compression,
            color_depth: u32::from(exp.color_depth.bits()),
            codecs,
        }),
        client_build: 0,
        client_name: "rdpbandit-linux".to_owned(),
        client_dir: String::new(),
        platform: MajorPlatformType::UNIX,
        enable_server_pointer: true,
        pointer_software_rendering: true,
        request_data: None,
        autologon: false,
        enable_audio_playback: res.audio_redirection == AudioMode::Local,
        compression_type,
        multitransport_flags: None,
        performance_flags: perf_flags,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        alternate_shell: String::new(),
        work_dir: String::new(),
    })
}

enum SetupError {
    Cancelled,
    Failed(anyhow::Error),
}

impl From<Cancelled> for SetupError {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

impl From<anyhow::Error> for SetupError {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error)
    }
}

struct SetupSuccess {
    connection_result: ConnectionResult,
    framed: TokioFramed<TlsStream<TcpStream>>,
    newly_trusted: Option<String>,
}

async fn connect_once(
    session_id: u64,
    params: &SessionLaunchParams,
    width: u16,
    height: u16,
    trusted_fps: &[String],
    local_clip: &Arc<Mutex<LocalClipboardContent>>,
    clipboard_offer: &Arc<ClipboardOfferState>,
    cmd_tx: &mpsc::UnboundedSender<SessionCommand>,
    event_tx: &async_channel::Sender<SessionEvent>,
    cancel: &CancelToken,
) -> Result<SetupSuccess, SetupError> {
    let guard = SetupGuard::new(cancel);
    guard.enter(SetupStage::Tcp)?;
    let config = build_connector_config(params, width, height)?;
    let addr = format!("{}:{}", params.host, params.port);
    let tcp_stream = guard
        .race(TcpStream::connect(&addr))
        .await?
        .with_context(|| format!("TCP connect to {addr}"))?;
    let _ = tcp_stream.set_nodelay(true);
    let client_addr = tcp_stream.local_addr().context("socket local address")?;

    let drdynvc = DrdynvcClient::new()
        .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));

    let mut connector =
        ClientConnector::new(config, client_addr).with_static_channel(drdynvc);

    let res = &params.settings.resources;
    match res.audio_redirection {
        AudioMode::Local => {
            connector.attach_static_channel(Rdpsnd::new(Box::new(CpalRdpsndBackend::new())));
        }
        AudioMode::Remote | AudioMode::Disabled => {
            if res.printers || res.drives {
                // Per [MS-RDPEFS] Appendix A, rdpsnd should accompany rdpdr.
                connector.attach_static_channel(Rdpsnd::new(Box::new(NoopRdpsndBackend)));
            }
        }
    }

    // Smart cards and ports are not supported by the IronRDP RDPDR backend; never advertise them.
    if res.smart_cards || res.ports {
        warn!("Smart card and port redirection are not supported and will not be redirected");
    }
    let shared_dir = if res.drives {
        res.shared_drive_path
            .as_ref()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .map(std::path::PathBuf::from)
    } else {
        None
    };
    if res.drives && shared_dir.is_none() {
        warn!("Drive redirection enabled but no shared folder path configured");
    }
    if shared_dir.is_some() || res.printers {
        let backend = LinuxRdpdrBackend::new(shared_dir.as_deref(), res.printers);
        let mut rdpdr = Rdpdr::new(Box::new(backend), "rdpbandit-linux".to_owned());
        if res.printers {
            rdpdr = rdpdr.with_printer(PRINTER_DEVICE_ID, "RDP Bandit Print-to-File".to_owned());
        }
        if let Some(dir) = shared_dir.as_ref() {
            let label = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("Share")
                .to_owned();
            rdpdr = rdpdr.with_drives(Some(vec![(DRIVE_DEVICE_ID, label)]));
        }
        connector.attach_static_channel(rdpdr);
    }

    if res.clipboard {
        let backend = GtkCliprdrBackend::new(
            params.server_id,
            session_id,
            event_tx.clone(),
            cmd_tx.clone(),
            Arc::clone(local_clip),
            Arc::clone(clipboard_offer),
        );
        connector.attach_static_channel(Cliprdr::new(Box::new(backend)));
    }

    let mut framed = TokioFramed::new(tcp_stream);
    guard.enter(SetupStage::Negotiation)?;
    let should_upgrade = guard
        .race(connect_begin(&mut framed, &mut connector))
        .await?
        .context("RDP connection initiation failed")?;
    let (initial_stream, leftover) = framed.into_inner();

    // Certificate inspection happens before CredSSP / credentials. The async verifier records
    // a failed certificate without blocking a runtime worker; the user decision is awaited
    // below and raced against cancellation instead of inside a synchronous TLS callback.
    guard.enter(SetupStage::Tls)?;
    let inspector = CertificateInspector::new();
    let (tls_stream, tls_cert) = guard
        .race(super::tls::upgrade(initial_stream, &params.host, &inspector))
        .await?
        .context("TLS handshake failed")?;

    guard.enter(SetupStage::Certificate)?;
    let mut newly_trusted_fp = None;
    let mut trust_to_persist = None;
    if let Some(inspected) = inspector.take() {
        let info = cert::parse_cert_info(
            &inspected.der,
            &params.host,
            params.port,
            &inspected.validation_error,
        );
        let already_trusted = trusted_fps
            .iter()
            .any(|fp| fp.eq_ignore_ascii_case(&info.sha256_fingerprint));
        if !already_trusted {
            let (resp_tx, resp_rx) = oneshot::channel();
            if event_tx
                .send(SessionEvent::CertPrompt {
                    server_id: params.server_id,
                    session_id,
                    cert: info.clone(),
                    responder: resp_tx,
                })
                .await
                .is_err()
            {
                return Err(SetupError::Failed(anyhow!(
                    "UI event loop closed during the certificate prompt"
                )));
            }
            let decision = await_cert_decision(resp_rx, cancel)
                .await
                .ok_or(SetupError::Cancelled)?;
            match decision {
                CertDecision::Reject => {
                    return Err(SetupError::Failed(anyhow!(
                        "server certificate was rejected"
                    )));
                }
                CertDecision::TrustOnce => {}
                CertDecision::TrustForever => {
                    newly_trusted_fp = Some(info.sha256_fingerprint.clone());
                    trust_to_persist = Some(TrustedCert {
                        host: info.host,
                        port: info.port,
                        sha256_fingerprint: info.sha256_fingerprint,
                        subject: info.subject,
                        trusted_at_utc: chrono::Utc::now().to_rfc3339(),
                    });
                }
            }
        }
    }

    guard.enter(SetupStage::Authentication)?;
    if let Some(cert) = trust_to_persist {
        // The UI generation gate rejects this too; checking here avoids even offering a trust
        // record from an attempt that was cancelled while its prompt was open.
        if cancel.check().is_ok() {
            let _ = event_tx
                .send(SessionEvent::PersistTrustedCert {
                    profile_id: params.profile_id,
                    server_id: params.server_id,
                    session_id,
                    cert,
                })
                .await;
        }
    }
    cancel.check()?;

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut upgraded_framed = TokioFramed::new_with_leftover(tls_stream, leftover);

    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&tls_cert)
        .ok_or_else(|| anyhow!("unable to extract server SPKI public key from TLS certificate"))?
        .to_owned();

    let mut network_client = NoopNetworkClient;
    let connection_result = guard
        .race(connect_finalize(
            upgraded,
            connector,
            &mut upgraded_framed,
            &mut network_client,
            ServerName::new(&params.host),
            server_public_key,
            None,
        ))
        .await?
        .context("RDP connection finalization / authentication failed")?;

    guard.enter(SetupStage::Active)?;

    Ok(SetupSuccess {
        connection_result,
        framed: upgraded_framed,
        newly_trusted: newly_trusted_fp,
    })
}

enum LoopOutcome {
    ReconnectSize { width: u16, height: u16 },
    Disconnected,
}

/// Delay used to coalesce a burst of pane resize commands into one Display Control update.
const RESIZE_COALESCE_DELAY: Duration = Duration::from_millis(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResizePlan {
    /// Nothing to send: fixed mode, unchanged dimensions, or a duplicate request.
    Ignored,
    /// A Display Control request is pending and should be flushed after the coalesce delay.
    Scheduled,
    /// Legacy explicit reconnect at the requested size.
    Reconnect { width: u16, height: u16 },
}

/// Tracks the pane target, the last request sent, and the last observed desktop size.
///
/// Keeping this state separate from the active RDP stage makes the command-specific resize
/// behavior testable with a fake negotiator and without a live server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResizeScheduler {
    current: (u16, u16),
    pending: Option<(u16, u16)>,
    requested: Option<(u16, u16)>,
    readiness_retries: u8,
}

impl ResizeScheduler {
    const fn new(width: u16, height: u16) -> Self {
        Self {
            current: (width, height),
            pending: None,
            requested: None,
            readiness_retries: 0,
        }
    }

    fn note_current(&mut self, width: u16, height: u16) {
        self.current = (width, height);
        if self.requested == Some(self.current) {
            self.requested = None;
        }
    }

    /// Record the newest pane target. Returns `false` for unchanged or redundant sizes.
    fn offer(&mut self, width: u16, height: u16) -> bool {
        let target = normalize_resize_dimensions(width, height);
        if target == self.current || self.requested == Some(target) {
            // The user dragged back to the size already shown or already requested: cancel any
            // older pending target instead of applying a stale intermediate size.
            self.pending = None;
            return false;
        }
        if self.pending == Some(target) {
            return false;
        }
        self.pending = Some(target);
        self.readiness_retries = 5;
        true
    }

    /// Take the newest coalesced target, dropping it if it became redundant meanwhile.
    fn take_pending(&mut self) -> Option<(u16, u16)> {
        let target = self.pending.take()?;
        if target == self.current || self.requested == Some(target) {
            None
        } else {
            Some(target)
        }
    }

    fn note_sent(&mut self, width: u16, height: u16) {
        self.requested = Some((width, height));
    }

    fn retry_unready(&mut self, target: (u16, u16)) -> bool {
        if self.readiness_retries == 0 {
            return false;
        }
        self.readiness_retries -= 1;
        self.pending = Some(target);
        true
    }
}

fn normalize_resize_dimensions(width: u16, height: u16) -> (u16, u16) {
    let (width, height) = MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
    (
        u16::try_from(width).unwrap_or(u16::MAX),
        u16::try_from(height).unwrap_or(u16::MAX),
    )
}

fn plan_resize(
    policy: ResizePolicy,
    scheduler: &mut ResizeScheduler,
    width: u16,
    height: u16,
) -> ResizePlan {
    match policy {
        ResizePolicy::Fixed => ResizePlan::Ignored,
        ResizePolicy::Reconnect => {
            let target = normalize_resize_dimensions(width, height);
            if target == scheduler.current {
                ResizePlan::Ignored
            } else {
                ResizePlan::Reconnect {
                    width: target.0,
                    height: target.1,
                }
            }
        }
        ResizePolicy::InPlace => {
            if scheduler.offer(width, height) {
                ResizePlan::Scheduled
            } else {
                ResizePlan::Ignored
            }
        }
    }
}

trait ResizeNegotiator {
    /// Encode a Display Control monitor-layout request for the existing connection.
    /// Returns `None` when the server did not negotiate Display Control or the channel is not
    /// ready. Any `Err` is treated as a failed resize, never as a reason to reconnect.
    fn request_resize(&mut self, width: u16, height: u16) -> Result<Option<Vec<u8>>>;
}

struct ActiveStageResizeNegotiator<'a> {
    active_stage: &'a mut ActiveStage,
}

impl ResizeNegotiator for ActiveStageResizeNegotiator<'_> {
    fn request_resize(&mut self, width: u16, height: u16) -> Result<Option<Vec<u8>>> {
        let display_control_ready = self
            .active_stage
            .get_dvc::<DisplayControlClient>()
            .is_some_and(|dvc| {
                dvc.channel_id().is_some()
                    && dvc
                        .channel_processor_downcast_ref::<DisplayControlClient>()
                        .is_some_and(|client| client.ready())
            });
        if !display_control_ready {
            return Ok(None);
        }
        match self
            .active_stage
            .encode_resize(u32::from(width), u32::from(height), None, None)
        {
            Some(Ok(frame)) => Ok(Some(frame)),
            Some(Err(err)) => Err(anyhow!("Display Control monitor layout request failed: {err}")),
            None => Ok(None),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ResizeFlushOutcome {
    Idle,
    Sent(Vec<u8>),
    AwaitingCapabilities,
    Unavailable,
    Failed(String),
}

fn flush_resize(
    scheduler: &mut ResizeScheduler,
    negotiator: &mut impl ResizeNegotiator,
) -> ResizeFlushOutcome {
    let Some((width, height)) = scheduler.take_pending() else {
        return ResizeFlushOutcome::Idle;
    };
    match negotiator.request_resize(width, height) {
        Ok(Some(frame)) => {
            scheduler.note_sent(width, height);
            ResizeFlushOutcome::Sent(frame)
        }
        Ok(None) if scheduler.retry_unready((width, height)) => {
            ResizeFlushOutcome::AwaitingCapabilities
        }
        Ok(None) => ResizeFlushOutcome::Unavailable,
        Err(err) => ResizeFlushOutcome::Failed(format!("{err:#}")),
    }
}

async fn run_active_stage(
    server_id: NodeId,
    session_id: u64,
    connection_result: ConnectionResult,
    framed: TokioFramed<TlsStream<TcpStream>>,
    resize_policy: ResizePolicy,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    local_clip: &Arc<Mutex<LocalClipboardContent>>,
    clipboard_offer: &Arc<ClipboardOfferState>,
    event_tx: &async_channel::Sender<SessionEvent>,
    cancel: &CancelToken,
    frames: &Arc<FrameSlot>,
) -> Result<LoopOutcome> {
    let (mut reader, mut writer) = split_tokio_framed(framed);
    let desktop_size = connection_result.desktop_size;
    let mut image = DecodedImage::new(
        PixelFormat::RgbA32,
        desktop_size.width,
        desktop_size.height,
    );
    let activation_factory = connection_result.activation_factory;

    let negotiated_compression = connection_result.compression_type;
    let mut active_stage = ActiveStageBuilder {
        static_channels: connection_result.static_channels,
        user_channel_id: connection_result.user_channel_id,
        io_channel_id: connection_result.io_channel_id,
        message_channel_id: connection_result.message_channel_id,
        share_id: connection_result.share_id,
        compression_type: connection_result.compression_type,
        enable_server_pointer: connection_result.enable_server_pointer,
        pointer_software_rendering: connection_result.pointer_software_rendering,
    }
    .build();

    let mut input_db = Database::new();
    let mut cleanup_interval = tokio::time::interval(Duration::from_secs(5));
    let mut resize_scheduler = ResizeScheduler::new(desktop_size.width, desktop_size.height);
    let mut resize_deadline: Option<tokio::time::Instant> = None;

    // The attempt may be cancelled between finalizing activation and entering this loop.
    // Close the freshly established session politely instead of treating it as a handshake.
    if cancel.is_cancelled() {
        if let Ok(mut guard) = local_clip.lock() {
            *guard = LocalClipboardContent::Empty;
        }
        clipboard_offer.revoke();
        let outputs = active_stage.graceful_shutdown()?;
        for out in outputs {
            if let ActiveStageOutput::ResponseFrame(frame) = out {
                ironrdp_tokio::FramedWrite::write_all(&mut writer, &frame)
                    .await
                    .context("writing graceful shutdown frame")?;
            }
        }
        return Ok(LoopOutcome::Disconnected);
    }
    let mut cancel_selected = false;

    loop {
        // The framebuffer is authoritative after a Deactivate-All/activation sequence or a
        // server-initiated size change, so refresh the scheduler before accepting commands.
        resize_scheduler.note_current(image.width(), image.height());
        let resize_deadline_snapshot = resize_deadline;
        let resize_timer = async move {
            match resize_deadline_snapshot {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(resize_timer);

        let outputs = tokio::select! {
            frame_res = reader.read_pdu() => {
                let (action, payload) = frame_res.context("reading RDP PDU")?;
                active_stage.process(&mut image, action, &payload).context("processing RDP PDU")?
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    return Ok(LoopOutcome::Disconnected);
                };
                match cmd {
                    SessionCommand::Input(ops) => {
                        let events: Vec<FastPathInputEvent> = input_db.apply(ops).into_iter().collect();
                        active_stage.process_fastpath_input(&mut image, &events)?
                    }
                    SessionCommand::SendCtrlAltDel => {
                        let events = ctrl_alt_del_events(&mut input_db);
                        active_stage.process_fastpath_input(&mut image, &events)?
                    }
                    SessionCommand::Resize { width, height } => {
                        match plan_resize(resize_policy, &mut resize_scheduler, width, height) {
                            ResizePlan::Ignored => {
                                // Returning to the current/requested size cancels a stale
                                // intermediate target still waiting for the coalesce timer.
                                if resize_scheduler.pending.is_none() {
                                    resize_deadline = None;
                                }
                                Vec::new()
                            }
                            ResizePlan::Scheduled => {
                                // Reset the quiet period on every new target; a rapid drag then
                                // sends only the newest dimensions once it settles.
                                resize_deadline = Some(
                                    tokio::time::Instant::now() + RESIZE_COALESCE_DELAY,
                                );
                                Vec::new()
                            }
                            ResizePlan::Reconnect { width, height } => {
                                return Ok(LoopOutcome::ReconnectSize { width, height });
                            }
                        }
                    }
                    SessionCommand::LocalClipboardChanged(reservation, text) => {
                        if let Ok(mut guard) = local_clip.lock() {
                            *guard = LocalClipboardContent::Text(text);
                        }
                        if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp::cliprdr::CliprdrClient>() {
                            let formats = [ironrdp::cliprdr::pdu::ClipboardFormat::new(
                                ironrdp::cliprdr::pdu::ClipboardFormatId::CF_UNICODETEXT,
                            )];
                            if !clipboard_offer.activate_reserved(reservation) {
                                continue;
                            }
                            match cliprdr.initiate_copy(&formats) {
                                Ok(svc_msgs) => {
                                    let frame = active_stage.process_svc_processor_messages(svc_msgs)?;
                                    vec![ActiveStageOutput::ResponseFrame(frame)]
                                }
                                Err(err) => {
                                    warn!(%err, "CLIPRDR initiate_copy failed");
                                    Vec::new()
                                }
                            }
                        } else {
                            Vec::new()
                        }
                    }
                    SessionCommand::LocalClipboardFiles(reservation, roots) => {
                        let (descriptors, paths) = collect_local_file_entries(&roots);
                        if descriptors.is_empty() {
                            Vec::new()
                        } else {
                            if let Ok(mut guard) = local_clip.lock() {
                                *guard = LocalClipboardContent::Files {
                                    descriptors: descriptors.clone(),
                                    paths,
                                };
                            }
                            if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp::cliprdr::CliprdrClient>() {
                                if !clipboard_offer.activate_reserved(reservation) {
                                    continue;
                                }
                                match cliprdr.initiate_file_copy(descriptors) {
                                    Ok(svc_msgs) => {
                                        let frame = active_stage.process_svc_processor_messages(svc_msgs)?;
                                        vec![ActiveStageOutput::ResponseFrame(frame)]
                                    }
                                    Err(err) => {
                                        warn!(%err, "CLIPRDR initiate_file_copy failed");
                                        Vec::new()
                                    }
                                }
                            } else {
                                Vec::new()
                            }
                        }
                    }
                    SessionCommand::RevokeLocalClipboardOffer => {
                        if let Ok(mut guard) = local_clip.lock() {
                            *guard = LocalClipboardContent::Empty;
                        }
                        if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp::cliprdr::CliprdrClient>() {
                            // An empty FormatList replaces the previous offer on the remote.
                            match cliprdr.initiate_copy(&[]) {
                                Ok(svc_msgs) => {
                                    let frame = active_stage.process_svc_processor_messages(svc_msgs)?;
                                    if frame.is_empty() {
                                        Vec::new()
                                    } else {
                                        vec![ActiveStageOutput::ResponseFrame(frame)]
                                    }
                                }
                                Err(err) => {
                                    debug!(%err, "CLIPRDR offer revocation skipped");
                                    Vec::new()
                                }
                            }
                        } else {
                            Vec::new()
                        }
                    }
                    SessionCommand::Cliprdr(msg) => {
                        if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp::cliprdr::CliprdrClient>() {
                            let res = match msg {
                                ClipboardMessage::SendInitiateCopy(f) => cliprdr.initiate_copy(&f).map(Some),
                                ClipboardMessage::SendInitiateFileCopy(files) => cliprdr.initiate_file_copy(files).map(Some),
                                ClipboardMessage::SendFormatData(resp) => cliprdr.submit_format_data(resp).map(Some),
                                ClipboardMessage::SendInitiatePaste(fmt) => cliprdr.initiate_paste(fmt).map(Some),
                                ClipboardMessage::SendFileContentsRequest(req) => cliprdr.request_file_contents(req).map(Some),
                                ClipboardMessage::SendFileContentsResponse(resp) => cliprdr.submit_file_contents(resp).map(Some),
                                ClipboardMessage::Error(err) => {
                                    warn!(%err, "Clipboard backend error");
                                    Ok(None)
                                }
                            };
                            match res {
                                Ok(Some(svc_msgs)) => {
                                    let frame = active_stage.process_svc_processor_messages(svc_msgs)?;
                                    vec![ActiveStageOutput::ResponseFrame(frame)]
                                }
                                Ok(None) => Vec::new(),
                                Err(err) => {
                                    warn!(%err, "CLIPRDR command skipped due to error");
                                    Vec::new()
                                }
                            }
                        } else {
                            Vec::new()
                        }
                    }
                    SessionCommand::Disconnect => {
                        if let Ok(mut guard) = local_clip.lock() {
                            *guard = LocalClipboardContent::Empty;
                        }
                        clipboard_offer.revoke();
                        active_stage.graceful_shutdown()?
                    }
                }
            }
            _ = &mut resize_timer, if resize_deadline.is_some() => {
                resize_deadline = None;
                let mut negotiator = ActiveStageResizeNegotiator {
                    active_stage: &mut active_stage,
                };
                match flush_resize(&mut resize_scheduler, &mut negotiator) {
                    ResizeFlushOutcome::Idle => Vec::new(),
                    ResizeFlushOutcome::AwaitingCapabilities => {
                        // Display Control can finish negotiating after Connected is shown.
                        resize_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(400));
                        Vec::new()
                    }
                    ResizeFlushOutcome::Sent(frame) => {
                        vec![ActiveStageOutput::ResponseFrame(frame)]
                    }
                    ResizeFlushOutcome::Unavailable => {
                        warn!(
                            %server_id,
                            "Display Control resize unavailable; keeping the session and scaling locally"
                        );
                        let _ = event_tx
                            .send(SessionEvent::ResizeUnavailable {
                                server_id,
                                session_id,
                            })
                            .await;
                        Vec::new()
                    }
                    ResizeFlushOutcome::Failed(err) => {
                        warn!(
                            %server_id,
                            %err,
                            "Display Control resize failed; keeping the session and scaling locally"
                        );
                        let _ = event_tx
                            .send(SessionEvent::ResizeUnavailable {
                                server_id,
                                session_id,
                            })
                            .await;
                        Vec::new()
                    }
                }
            }
            _ = cancel.cancelled() => {
                cancel_selected = true;
                if let Ok(mut guard) = local_clip.lock() {
                    *guard = LocalClipboardContent::Empty;
                }
                clipboard_offer.revoke();
                active_stage.graceful_shutdown()?
            }
            _ = cleanup_interval.tick() => {
                if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp::cliprdr::CliprdrClient>() {
                    if let Ok(svc_msgs) = cliprdr.drive_timeouts() {
                        let frame = active_stage.process_svc_processor_messages(svc_msgs)?;
                        if frame.is_empty() {
                            Vec::new()
                        } else {
                            vec![ActiveStageOutput::ResponseFrame(frame)]
                        }
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                }
            }
        };

        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => {
                    ironrdp_tokio::FramedWrite::write_all(&mut writer, &frame)
                        .await
                        .context("writing RDP response frame")?;
                }
                ActiveStageOutput::GraphicsUpdate(_) => {
                    // Replace the single pending frame rather than copying one full desktop
                    // allocation per update into the event queue. Only the first update since
                    // the last drain sends a wake notification; the UI reads the slot.
                    if frames.publish_from(image.width(), image.height(), image.data())
                        == FramePublish::Wake
                    {
                        let _ = event_tx.try_send(SessionEvent::FrameReady {
                            server_id,
                            session_id,
                        });
                    }
                }
                ActiveStageOutput::PointerDefault => {
                    let _ = event_tx.try_send(SessionEvent::PointerChanged {
                        server_id,
                        session_id,
                        shape: PointerShape::Default,
                    });
                }
                ActiveStageOutput::PointerHidden => {
                    let _ = event_tx.try_send(SessionEvent::PointerChanged {
                        server_id,
                        session_id,
                        shape: PointerShape::Hidden,
                    });
                }
                ActiveStageOutput::DeactivateAll => {
                    debug!(%server_id, "Handling Deactivation-Reactivation sequence");
                    let mut activation = activation_factory.create();
                    let mut buf = WriteBuf::new();
                    loop {
                        let written =
                            single_sequence_step_read(&mut reader, &mut activation, &mut buf)
                                .await
                                .context("deactivation-reactivation step")?;
                        if written.size().is_some() {
                            ironrdp_tokio::FramedWrite::write_all(&mut writer, buf.filled())
                                .await
                                .context("write deactivation-reactivation step")?;
                        }
                        if let ConnectionActivationState::Finalized {
                            desktop_size,
                            share_id,
                            enable_server_pointer,
                            pointer_software_rendering,
                        } = activation.connection_activation_state()
                        {
                            image = DecodedImage::new(
                                PixelFormat::RgbA32,
                                desktop_size.width,
                                desktop_size.height,
                            );
                            resize_scheduler.note_current(
                                desktop_size.width,
                                desktop_size.height,
                            );
                            if negotiated_compression.is_none() {
                                active_stage.set_fastpath_processor(
                                    fast_path::ProcessorBuilder {
                                        io_channel_id: activation.io_channel_id(),
                                        user_channel_id: activation.user_channel_id(),
                                        share_id,
                                        enable_server_pointer,
                                        pointer_software_rendering,
                                        bulk_decompressor: None,
                                    }
                                    .build(),
                                );
                            }
                            active_stage.set_share_id(share_id);
                            active_stage.set_enable_server_pointer(enable_server_pointer);
                            let _ = event_tx
                                .send(SessionEvent::StateChanged {
                                    server_id,
                                    session_id,
                                    state: SessionStatus::Connected {
                                        width: desktop_size.width,
                                        height: desktop_size.height,
                                    },
                                })
                                .await;
                            break;
                        }
                    }
                }
                ActiveStageOutput::Terminate(reason) => {
                    info!(%server_id, %reason, "RDP session terminated");
                    return Ok(LoopOutcome::Disconnected);
                }
                _ => {}
            }
        }

        if cancel_selected {
            return Ok(LoopOutcome::Disconnected);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CodecPreference, ColorDepth, ExperienceData, ExperiencePreset,
    };
    use ironrdp::pdu::rdp::capability_sets::CodecProperty;

    fn params(experience: ExperienceData) -> SessionLaunchParams {
        SessionLaunchParams {
            profile_id: Uuid::nil(),
            server_id: Uuid::nil(),
            host: "127.0.0.1".to_owned(),
            port: 3389,
            initial_width: 1024,
            initial_height: 768,
            settings: EffectiveSettings {
                experience,
                ..EffectiveSettings::default()
            },
            decrypted_password: Zeroizing::new(String::new()),
            trusted_fingerprints: Vec::new(),
        }
    }

    fn assert_graphics(config: &Config, expected_codec: EffectiveCodec, expected_lossy: bool) {
        let bitmap = config.bitmap.as_ref().expect("bitmap configuration");
        assert_eq!(bitmap.lossy_compression, expected_lossy);
        match expected_codec {
            EffectiveCodec::Automatic => {
                assert_eq!(bitmap.codecs.0.len(), 1, "RemoteFX is advertised");
                assert!(matches!(
                    bitmap.codecs.0[0].property,
                    CodecProperty::RemoteFx(_)
                ));
            }
            EffectiveCodec::Uncompressed => {
                assert!(
                    bitmap.codecs.0.is_empty(),
                    "no bitmap codecs are advertised for uncompressed preference"
                );
            }
        }
    }

    #[test]
    fn connector_graphics_match_the_shared_experience_mapping() {
        for preference in [
            CodecPreference::Auto,
            CodecPreference::Avc444Quality,
            CodecPreference::Avc420Smooth,
            CodecPreference::RemoteFxProgressive,
            CodecPreference::Uncompressed,
        ] {
            let exp = ExperienceData {
                codec_preference: preference,
                bitmap_caching: true,
                ..ExperienceData::default()
            };
            let expected = exp.graphics_capabilities();
            let config = build_connector_config(&params(exp), 1280, 720).expect("build config");
            assert_graphics(
                &config,
                expected.codec,
                expected.lossy_bitmap_compression,
            );
        }
    }

    #[test]
    fn legacy_codec_preference_round_trips_while_connector_uses_fallback() {
        let saved = r#"{"codec_preference":"Avc444Quality","bitmap_caching":false}"#;
        let exp: ExperienceData = serde_json::from_str(saved).expect("legacy experience");
        assert_eq!(exp.codec_preference, CodecPreference::Avc444Quality);
        assert!(!exp.bitmap_caching);

        let config = build_connector_config(&params(exp.clone()), 1024, 768).expect("build config");
        assert_graphics(&config, EffectiveCodec::Uncompressed, false);

        let round_trip = serde_json::to_string(&exp).expect("serialize experience");
        assert!(round_trip.contains("\"Avc444Quality\""));
        assert!(round_trip.contains("\"bitmap_caching\":false"));
    }

    #[test]
    fn saved_bitmap_caching_does_not_change_connector_capabilities() {
        let mut exp = ExperienceData {
            bitmap_caching: true,
            ..ExperienceData::default()
        };
        let enabled = build_connector_config(&params(exp.clone()), 1024, 768)
            .expect("build config")
            .bitmap
            .expect("bitmap configuration");
        exp.bitmap_caching = false;
        let disabled = build_connector_config(&params(exp), 1024, 768)
            .expect("build config")
            .bitmap
            .expect("bitmap configuration");

        assert_eq!(enabled.codecs, disabled.codecs);
        assert_eq!(enabled.lossy_compression, disabled.lossy_compression);
    }

    #[test]
    fn connector_keeps_color_depth_performance_flags_and_bulk_compression() {
        let exp = ExperienceData::from_preset(ExperiencePreset::LowSpeedFast);
        let config = build_connector_config(&params(exp), 1024, 768).expect("build config");

        assert_eq!(
            config.bitmap.as_ref().expect("bitmap configuration").color_depth,
            u32::from(ColorDepth::Bpp16.bits())
        );
        assert!(config.performance_flags.contains(PerformanceFlags::DISABLE_WALLPAPER));
        assert!(config.performance_flags.contains(PerformanceFlags::DISABLE_FULLWINDOWDRAG));
        assert!(!config.performance_flags.contains(PerformanceFlags::ENABLE_FONT_SMOOTHING));
        assert_eq!(config.compression_type, Some(CompressionType::Rdp61));
    }
}

#[cfg(test)]
mod resize_tests {
    use super::*;

    #[derive(Debug)]
    struct FakeResizeNegotiator {
        available: bool,
        fail: bool,
        requests: Vec<(u16, u16)>,
    }

    impl FakeResizeNegotiator {
        fn available() -> Self {
            Self {
                available: true,
                fail: false,
                requests: Vec::new(),
            }
        }

        fn unavailable() -> Self {
            Self {
                available: false,
                fail: false,
                requests: Vec::new(),
            }
        }

        fn failing() -> Self {
            Self {
                available: true,
                fail: true,
                requests: Vec::new(),
            }
        }
    }

    impl ResizeNegotiator for FakeResizeNegotiator {
        fn request_resize(&mut self, width: u16, height: u16) -> Result<Option<Vec<u8>>> {
            self.requests.push((width, height));
            if self.fail {
                return Err(anyhow!("fake display-control failure"));
            }
            if !self.available {
                return Ok(None);
            }
            Ok(Some(vec![0xa5]))
        }
    }

    #[test]
    fn in_place_resize_uses_the_existing_connection_without_reconnect() {
        let mut scheduler = ResizeScheduler::new(1024, 768);
        let mut negotiator = FakeResizeNegotiator::available();

        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1601, 901),
            ResizePlan::Scheduled
        );
        assert_eq!(
            flush_resize(&mut scheduler, &mut negotiator),
            ResizeFlushOutcome::Sent(vec![0xa5])
        );

        assert_eq!(negotiator.requests, vec![(1600, 901)]);
        assert_eq!(scheduler.requested, Some((1600, 901)));
        assert!(
            !matches!(
                plan_resize(ResizePolicy::InPlace, &mut scheduler, 1601, 901),
                ResizePlan::Reconnect { .. }
            ),
            "an in-place request must never fall back to reconnecting"
        );
    }

    #[test]
    fn rapid_resize_burst_settles_on_the_newest_dimensions_without_redundant_requests() {
        let mut scheduler = ResizeScheduler::new(1024, 768);
        let mut negotiator = FakeResizeNegotiator::available();

        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1024, 768),
            ResizePlan::Ignored,
            "unchanged pane dimensions do not send anything"
        );
        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1281, 721),
            ResizePlan::Scheduled
        );
        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1441, 901),
            ResizePlan::Scheduled
        );
        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1920, 1080),
            ResizePlan::Scheduled
        );

        assert_eq!(
            flush_resize(&mut scheduler, &mut negotiator),
            ResizeFlushOutcome::Sent(vec![0xa5])
        );
        assert_eq!(
            negotiator.requests,
            vec![(1920, 1080)],
            "the coalesced burst sends only the newest normalized size"
        );

        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1920, 1080),
            ResizePlan::Ignored,
            "an already requested size is not sent twice"
        );
        scheduler.note_current(1920, 1080);
        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1920, 1080),
            ResizePlan::Ignored,
            "the applied desktop size is not requested again"
        );
        assert_eq!(
            flush_resize(&mut scheduler, &mut negotiator),
            ResizeFlushOutcome::Idle
        );
        assert_eq!(negotiator.requests.len(), 1);
    }

    #[test]
    fn returning_to_the_current_size_cancels_a_stale_pending_target() {
        let mut scheduler = ResizeScheduler::new(1024, 768);
        let mut negotiator = FakeResizeNegotiator::available();

        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1600, 900),
            ResizePlan::Scheduled
        );
        assert_eq!(
            plan_resize(ResizePolicy::InPlace, &mut scheduler, 1024, 768),
            ResizePlan::Ignored,
            "the newest pane size is the original current size"
        );
        assert_eq!(scheduler.pending, None);
        assert_eq!(
            flush_resize(&mut scheduler, &mut negotiator),
            ResizeFlushOutcome::Idle,
            "the stale intermediate target must not be sent"
        );
        assert!(negotiator.requests.is_empty());
    }

    #[test]
    fn unavailable_or_failed_resize_preserves_the_session_and_scales_locally() {
        for mut negotiator in [
            FakeResizeNegotiator::unavailable(),
            FakeResizeNegotiator::failing(),
        ] {
            let mut scheduler = ResizeScheduler::new(1024, 768);
            assert_eq!(
                plan_resize(ResizePolicy::InPlace, &mut scheduler, 1600, 900),
                ResizePlan::Scheduled
            );

            let mut outcome = flush_resize(&mut scheduler, &mut negotiator);
            for _ in 0..5 {
                if outcome != ResizeFlushOutcome::AwaitingCapabilities {
                    break;
                }
                outcome = flush_resize(&mut scheduler, &mut negotiator);
            }
            assert!(matches!(
                outcome,
                ResizeFlushOutcome::Unavailable | ResizeFlushOutcome::Failed(_)
            ));
            assert_eq!(scheduler.pending, None);
            assert_eq!(
                plan_resize(ResizePolicy::InPlace, &mut scheduler, 1366, 768),
                ResizePlan::Scheduled,
                "a later resize may try Display Control again, but never reconnects"
            );
        }
    }

    #[test]
    fn display_control_can_become_ready_after_the_first_resize_flush() {
        let mut scheduler = ResizeScheduler::new(1024, 768);
        assert!(scheduler.offer(1600, 900));
        assert_eq!(
            flush_resize(&mut scheduler, &mut FakeResizeNegotiator::unavailable()),
            ResizeFlushOutcome::AwaitingCapabilities
        );
        let mut ready = FakeResizeNegotiator::available();
        assert!(matches!(flush_resize(&mut scheduler, &mut ready), ResizeFlushOutcome::Sent(_)));
        assert_eq!(ready.requests, vec![(1600, 900)]);
    }

    #[test]
    fn fixed_and_explicit_modes_ignore_pane_changes_while_legacy_reconnect_stays_explicit() {
        let mut scheduler = ResizeScheduler::new(1024, 768);
        assert_eq!(
            plan_resize(ResizePolicy::Fixed, &mut scheduler, 1600, 900),
            ResizePlan::Ignored
        );
        assert_eq!(scheduler.pending, None);
        assert_eq!(scheduler.requested, None);

        assert_eq!(
            plan_resize(ResizePolicy::Reconnect, &mut scheduler, 1601, 901),
            ResizePlan::Reconnect {
                width: 1600,
                height: 901,
            }
        );
        assert_eq!(
            plan_resize(ResizePolicy::Reconnect, &mut scheduler, 1024, 768),
            ResizePlan::Ignored,
            "legacy reconnect is not requested when the size is unchanged"
        );
    }
}
