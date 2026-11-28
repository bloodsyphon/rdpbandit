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
use ironrdp::session::{ActiveStageBuilder, ActiveStageOutput, fast_path};
use ironrdp_tls::CertificateValidationCallback;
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
    AudioMode, CodecPreference, EffectiveSettings, NodeId, TrustedCert, normalize_rdp_dimensions,
};

use super::cert::{self, CertDecision, CertInfo};
use super::devices::{DRIVE_DEVICE_ID, LinuxRdpdrBackend, PRINTER_DEVICE_ID};
use super::channels::{
    CpalRdpsndBackend, GtkCliprdrBackend, LocalClipboardContent, collect_local_file_entries,
};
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
    LocalClipboardChanged(String),
    LocalClipboardFiles(Vec<PathBuf>),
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
    Frame {
        server_id: NodeId,
        session_id: u64,
        frame: Arc<FrameBuffer>,
    },
    PointerChanged {
        server_id: NodeId,
        session_id: u64,
        shape: PointerShape,
    },
    CertPrompt {
        cert: CertInfo,
        responder: oneshot::Sender<CertDecision>,
    },
    PersistTrustedCert {
        profile_id: Uuid,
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

/// Run the full connect + active RDP loop for one server until disconnect or error.
pub async fn run_session(
    session_id: u64,
    params: SessionLaunchParams,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
    cmd_tx_internal: mpsc::UnboundedSender<SessionCommand>,
    event_tx: async_channel::Sender<SessionEvent>,
) {
    let server_id = params.server_id;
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
    let mut trusted_fps = params.trusted_fingerprints.clone();

    loop {
        match connect_once(
            session_id,
            &params,
            target_width,
            target_height,
            &trusted_fps,
            &local_clip,
            &cmd_tx_internal,
            &event_tx,
        )
        .await
        {
            Ok((conn_res, framed, newly_trusted)) => {
                if let Some(fp) = newly_trusted {
                    trusted_fps.push(fp);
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
                    &mut cmd_rx,
                    &local_clip,
                    &event_tx,
                )
                .await
                {
                    Ok(LoopOutcome::ReconnectSize { width, height }) => {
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
                        let _ = event_tx
                            .send(SessionEvent::StateChanged {
                                server_id,
                                session_id,
                                state: SessionStatus::Error(format!("{e:#}")),
                            })
                            .await;
                        break;
                    }
                }
            }
            Err(e) => {
                let _ = event_tx
                    .send(SessionEvent::StateChanged {
                        server_id,
                        session_id,
                        state: SessionStatus::Error(format!("{e:#}")),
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

    let codec_args: &[&str] = match exp.codec_preference {
        CodecPreference::Uncompressed => &["remotefx:off"],
        CodecPreference::Auto
        | CodecPreference::Avc444Quality
        | CodecPreference::Avc420Smooth
        | CodecPreference::RemoteFxProgressive => &["remotefx:on"],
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
            lossy_compression: matches!(
                exp.codec_preference,
                CodecPreference::Avc420Smooth
                    | CodecPreference::RemoteFxProgressive
                    | CodecPreference::Auto
            ),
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

async fn connect_once(
    session_id: u64,
    params: &SessionLaunchParams,
    width: u16,
    height: u16,
    trusted_fps: &[String],
    local_clip: &Arc<Mutex<LocalClipboardContent>>,
    cmd_tx: &mpsc::UnboundedSender<SessionCommand>,
    event_tx: &async_channel::Sender<SessionEvent>,
) -> Result<(
    ConnectionResult,
    TokioFramed<ironrdp_tls::TlsStream<TcpStream>>,
    Option<String>,
)> {
    let config = build_connector_config(params, width, height)?;
    let addr = format!("{}:{}", params.host, params.port);
    let tcp_stream = TcpStream::connect(&addr)
        .await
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
        );
        connector.attach_static_channel(Cliprdr::new(Box::new(backend)));
    }

    let mut framed = TokioFramed::new(tcp_stream);
    let should_upgrade = connect_begin(&mut framed, &mut connector)
        .await
        .context("RDP connection initiation failed")?;
    let (initial_stream, leftover) = framed.into_inner();

    // Certificate inspection and trust prompt BEFORE CredSSP / credentials!
    let trusted_vec = trusted_fps.to_vec();
    let host = params.host.clone();
    let port = params.port;
    let profile_id = params.profile_id;
    let event_tx_cb = event_tx.clone();
    let pending_trust: Arc<Mutex<Option<(CertInfo, CertDecision)>>> = Arc::new(Mutex::new(None));
    let pending_trust_cb = Arc::clone(&pending_trust);

    let cert_callback: CertificateValidationCallback =
        Arc::new(move |der: &[u8], _endpoint: &str, err_desc: &str| {
            let info = cert::parse_cert_info(der, &host, port, err_desc);
            if trusted_vec
                .iter()
                .any(|fp| fp.eq_ignore_ascii_case(&info.sha256_fingerprint))
            {
                return true;
            }
            let (resp_tx, resp_rx) = oneshot::channel();
            if event_tx_cb
                .send_blocking(SessionEvent::CertPrompt {
                    cert: info.clone(),
                    responder: resp_tx,
                })
                .is_err()
            {
                return false;
            }
            let decision = tokio::task::block_in_place(|| resp_rx.blocking_recv())
                .unwrap_or(CertDecision::Reject);
            if let Ok(mut guard) = pending_trust_cb.lock() {
                *guard = Some((info, decision));
            }
            matches!(decision, CertDecision::TrustOnce | CertDecision::TrustForever)
        });

    let endpoint = format!("{}:{}", params.host, params.port);
    let (tls_stream, tls_cert) =
        ironrdp_tls::upgrade_with_certificate_validation_callback_for_endpoint(
            initial_stream,
            &params.host,
            &endpoint,
            cert_callback,
        )
        .await
        .context("TLS handshake failed or server certificate rejected")?;

    let mut newly_trusted_fp = None;
    let trust_record = pending_trust.lock().ok().and_then(|mut g| g.take());
    if let Some((cert_info, CertDecision::TrustForever)) = trust_record {
        newly_trusted_fp = Some(cert_info.sha256_fingerprint.clone());
        let _ = event_tx
            .send(SessionEvent::PersistTrustedCert {
                profile_id,
                cert: TrustedCert {
                    host: cert_info.host,
                    port: cert_info.port,
                    sha256_fingerprint: cert_info.sha256_fingerprint,
                    subject: cert_info.subject,
                    trusted_at_utc: chrono::Utc::now().to_rfc3339(),
                },
            })
            .await;
    }

    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);
    let mut upgraded_framed = TokioFramed::new_with_leftover(tls_stream, leftover);

    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&tls_cert)
        .ok_or_else(|| anyhow!("unable to extract server SPKI public key from TLS certificate"))?
        .to_owned();

    let mut network_client = NoopNetworkClient;
    let connection_result = connect_finalize(
        upgraded,
        connector,
        &mut upgraded_framed,
        &mut network_client,
        ServerName::new(&params.host),
        server_public_key,
        None,
    )
    .await
    .context("RDP connection finalization / authentication failed")?;

    Ok((connection_result, upgraded_framed, newly_trusted_fp))
}

enum LoopOutcome {
    ReconnectSize { width: u16, height: u16 },
    Disconnected,
}

async fn run_active_stage(
    server_id: NodeId,
    session_id: u64,
    connection_result: ConnectionResult,
    framed: TokioFramed<ironrdp_tls::TlsStream<TcpStream>>,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    local_clip: &Arc<Mutex<LocalClipboardContent>>,
    event_tx: &async_channel::Sender<SessionEvent>,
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

    loop {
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
                        let (adj_w, adj_h) = MonitorLayoutEntry::adjust_display_size(u32::from(width), u32::from(height));
                        let req_w = u16::try_from(adj_w).unwrap_or(1024);
                        let req_h = u16::try_from(adj_h).unwrap_or(768);
                        if (req_w, req_h) == (image.width(), image.height()) {
                            Vec::new()
                        } else {
                            return Ok(LoopOutcome::ReconnectSize {
                                width: req_w,
                                height: req_h,
                            });
                        }
                    }
                    SessionCommand::LocalClipboardChanged(text) => {
                        if let Ok(mut guard) = local_clip.lock() {
                            *guard = LocalClipboardContent::Text(text);
                        }
                        if let Some(cliprdr) = active_stage.get_svc_processor_mut::<ironrdp::cliprdr::CliprdrClient>() {
                            let formats = [ironrdp::cliprdr::pdu::ClipboardFormat::new(
                                ironrdp::cliprdr::pdu::ClipboardFormatId::CF_UNICODETEXT,
                            )];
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
                    SessionCommand::LocalClipboardFiles(roots) => {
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
                        active_stage.graceful_shutdown()?
                    }
                }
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
                    let fb = Arc::new(FrameBuffer {
                        width: image.width(),
                        height: image.height(),
                        rgba: image.data().to_vec(),
                    });
                    let _ = event_tx.try_send(SessionEvent::Frame {
                        server_id,
                        session_id,
                        frame: fb,
                    });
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
    }
}
