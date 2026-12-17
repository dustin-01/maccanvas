#[cfg(windows)]
use maccanvas::updates::{self, Updater};
#[cfg(windows)]
mod cursor_capture;
mod desktop_events;
mod desktops;
mod files_ui;
mod keyboard;

use desktops::Desktop;

use std::{
    cell::RefCell,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use serde_json::json;
use slint::{
    ComponentHandle, Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, VecModel,
    language::{PointerEventButton, PointerEventKind},
};
use uuid::Uuid;

use maccanvas::{
    audit::{Level, Scope},
    auth::Credentials,
    clipboard::native,
    credentials::{AuditedVault, CredentialSource, CredentialStore},
    error::{Error, Result},
    framebuffer::Framebuffer,
    geometry::{Extent, Viewport},
    input::{self, Command},
    profiles::{self, AuthMode, Profile, Settings},
    render::{Job, Renderer},
    session::{Event, Frames, Request, Session},
    streaming::{
        Encoding, StreamSettings, VIRTUAL_DISPLAY_RESOLUTIONS, encoding_name,
        parse_hevc_bitrate_mbps, raw_estimate,
    },
    telemetry::{self, Monitor},
    theme,
};

use crate::{App, CodecGuide, Machine, SavedMac, TrafficBar};

struct Reconnect {
    profile: Profile,
    credentials: CredentialSource,
    retry_at: Instant,
    previous: Arc<telemetry::Counters>,
}

fn reconnect_delay(attempt: u32) -> Duration {
    Duration::from_secs((1_u64 << attempt.saturating_sub(1).min(5)).min(30))
}

struct AudioInstall {
    generation: Option<u64>,
    result: mpsc::Receiver<Result<PathBuf>>,
}

struct State {
    settings: Settings,
    path: PathBuf,
    #[cfg(windows)]
    restart_data_directory: Option<PathBuf>,
    selected: Option<usize>,
    active: Desktop,
    background: Vec<Desktop>,
    next_generation: u64,
    preview_at: Instant,
    wanted: Option<Uuid>,
    draft_id: Uuid,
    retired: Vec<Session>,
    retired_files: Vec<files_ui::Files>,
    audit: Scope,
    audit_reported: bool,
    audio_install: Option<AudioInstall>,
    audio_persist_at: Option<Instant>,
    clipboard: native::Watcher,
    pending_clipboard: Option<(u32, zeroize::Zeroizing<String>)>,
    gpu_renderer: bool,
    renderer: Renderer,
    ticket: u64,
    layout: (f32, f32, f32),
    buttons: u8,
    pointer: (u16, u16),
    pending_pointer: Option<(u16, u16)>,
    scroll: input::ScrollAccumulator,
    scroll_scale: input::ScrollScale,
    keyboard: keyboard::Keyboard,
    theme_checked: Instant,
    #[cfg(windows)]
    updater: Updater,
}

impl State {
    fn installing_update(&self) -> bool {
        #[cfg(windows)]
        {
            self.updater.installing
        }
        #[cfg(target_os = "macos")]
        {
            false
        }
    }
    fn select_profile(&mut self, id: Uuid) {
        self.selected = self
            .settings
            .profiles
            .iter()
            .position(|profile| profile.id == id);
        self.draft_id = id;
    }

    fn persist(&self) -> Result<()> {
        self.audit.critical(
            "configuration.save.requested",
            Level::Info,
            json!({"configuration.file.path":self.path}),
        )?;
        if let Err(error) = self.settings.save(&self.path) {
            self.audit.critical(
                "configuration.save.failed",
                Level::Error,
                maccanvas::audit::error_attributes(&error),
            )?;
            return Err(error);
        }
        self.audit.event("configuration.saved", Level::Info, json!({
            "profile.count":self.settings.profiles.len(), "ui.sidebar_open":self.settings.sidebar_open,
            "ui.show_fps":self.settings.show_fps, "input.ctrl_as_command":self.settings.ctrl_as_command,
            "input.windows_word_editing":self.settings.windows_word_editing,
            "ui.fit_view":self.settings.fit_view,
            "security.require_windows_hello":self.settings.require_windows_hello,
            "rfb.streaming":self.settings.streaming,
            "audio.playback":self.settings.audio,
        }))
    }

    fn send(&self, command: Command) -> Result<()> {
        self.active
            .session
            .as_ref()
            .ok_or_else(|| Error::Protocol("No active connection".into()))?
            .send(command)
    }

    fn flush_pointer(&mut self) -> Result<()> {
        if let Some((x, y)) = self.pending_pointer.take() {
            self.pointer = (x, y);
            self.send(Command::Pointer {
                x,
                y,
                buttons: self.buttons,
            })?;
        }
        Ok(())
    }

    fn release(&mut self) -> Result<()> {
        self.active.files.cancel_clipboard_paste();
        self.pending_pointer = None;
        self.scroll.clear();
        let keyboard = std::mem::take(&mut self.keyboard);
        let buttons = std::mem::take(&mut self.buttons);
        if self.active.session.as_ref().is_none_or(Session::is_closed) {
            return Ok(());
        }
        keyboard.release(|command| self.send(command))?;
        if buttons != 0 {
            self.send(Command::Pointer {
                x: self.pointer.0,
                y: self.pointer.1,
                buttons: 0,
            })?;
        }
        Ok(())
    }

    fn flush_scroll(&mut self) -> Result<()> {
        let steps = self.scroll.drain();
        if !steps.is_empty() {
            self.send(Command::Scroll {
                x: self.pointer.0,
                y: self.pointer.1,
                buttons: self.buttons,
                steps,
            })?;
        }
        Ok(())
    }
}

fn notify(app: &App, error: impl std::fmt::Display) {
    app.set_error_text(error.to_string().into());
}

fn model(app: &App, state: &State) {
    let saved_macs = state
        .settings
        .profiles_by_recency()
        .into_iter()
        .map(|profile| SavedMac {
            connecting: state.desktop(profile.id).is_some_and(|d| !d.connected),
            profile_id: profile.id.to_string().into(),
            name: profile.name.as_str().into(),
        });
    if app.get_saved_macs().iter().ne(saved_macs.clone()) {
        app.set_saved_macs(ModelRc::new(VecModel::from(saved_macs.collect::<Vec<_>>())));
    }
    let profiles = filtered_profiles(app, state);
    let rows: Vec<_> = profiles
        .iter()
        .map(|profile| {
            let desktop = state.desktop(profile.id);
            Machine {
                profile_id: profile.id.to_string().into(),
                name: profile.name.as_str().into(),
                detail: format!("{}:{}", profile.host, profile.port).into(),
                saved: profile.has_saved_credentials,
                active: state.active.id() == Some(profile.id),
                connected: desktop.is_some_and(|d| d.connected),
                connecting: desktop.is_some_and(|d| !d.connected),
                thumbnail: desktop.map(|d| d.thumbnail.clone()).unwrap_or_default(),
            }
        })
        .collect();
    let existing = app.get_machines();
    if existing
        .iter()
        .map(|m| m.profile_id)
        .eq(rows.iter().map(|m| m.profile_id.clone()))
    {
        for (index, machine) in rows.into_iter().enumerate() {
            if existing.row_data(index).as_ref() != Some(&machine) {
                existing.set_row_data(index, machine);
            }
        }
    } else {
        app.set_machines(ModelRc::new(VecModel::from(rows)));
    }
    let editing = state.editing_id();
    app.set_selected(
        profiles
            .iter()
            .position(|p| p.id == editing)
            .map_or(-1, |index| index as i32),
    );
    let selected = state.desktop(editing);
    app.set_selected_busy(selected.is_some());
    app.set_selected_connecting(selected.is_some_and(|d| !d.connected));

    let connected: Vec<_> = state.connected_profiles().collect();
    let names: Vec<slint::SharedString> = connected
        .iter()
        .map(|profile| {
            if connected
                .iter()
                .any(|other| other.id != profile.id && other.name == profile.name)
            {
                format!("{} ({}:{})", profile.name, profile.host, profile.port).into()
            } else {
                profile.name.as_str().into()
            }
        })
        .collect();
    if app.get_connected_macs().iter().ne(names.iter().cloned()) {
        app.set_connected_macs(ModelRc::new(VecModel::from(names)));
    }
    let foreground = connected
        .iter()
        .position(|profile| Some(profile.id) == state.active.id());
    app.set_active_mac_index(foreground.map_or(-1, |index| index as i32));
}

fn filtered_profiles<'a>(app: &App, state: &'a State) -> Vec<&'a Profile> {
    let query = app.get_machine_filter().trim().to_lowercase();
    let unsaved = std::iter::once(&state.active)
        .chain(&state.background)
        .filter_map(|desktop| desktop.connection_profile.as_ref())
        .filter(|profile| {
            !state
                .settings
                .profiles
                .iter()
                .any(|saved| saved.id == profile.id)
        });
    state
        .settings
        .profiles
        .iter()
        .chain(unsaved)
        .filter(|profile| {
            profile.name.to_lowercase().contains(&query)
                || profile.host.to_lowercase().contains(&query)
        })
        .collect()
}

fn row_id(app: &App, index: i32) -> Result<Uuid> {
    usize::try_from(index)
        .ok()
        .and_then(|index| app.get_machines().row_data(index))
        .and_then(|machine| Uuid::parse_str(machine.profile_id.as_str()).ok())
        .ok_or_else(|| Error::Configuration("The selected Mac is no longer in this list".into()))
}

fn profile_from_form(app: &App, state: &State) -> Result<Profile> {
    let secondary_host = app.get_secondary_host().trim().to_owned();
    let host = app.get_host().trim().to_owned();
    let name = app.get_machine_name().trim().to_owned();
    let port = app
        .get_port()
        .parse::<u16>()
        .map_err(|_| Error::Configuration("Port must be between 1 and 65535".into()))?;
    let authentication = match app.get_auth_mode() {
        0 => AuthMode::MacLogin,
        1 => AuthMode::VncPassword,
        _ => {
            return Err(Error::Configuration(
                "Choose a supported login method".into(),
            ));
        }
    };
    let previous = state
        .selected
        .and_then(|index| state.settings.profiles.get(index));
    if let Some(previous) = previous
        && previous.has_saved_credentials
        && (previous.host != host
            || previous.secondary_host != secondary_host
            || previous.port != port
            || previous.authentication != authentication)
    {
        return Err(Error::Configuration(
                "This saved login is tied to the original address and login method. Create a new machine rather than sending it to a different endpoint.".into()
            ));
    }
    let profile = Profile {
        id: previous.map_or(state.draft_id, |profile| profile.id),
        name: if name.is_empty() { host.clone() } else { name },
        host,
        secondary_host,
        port,
        authentication,
        has_saved_credentials: previous.is_some_and(|profile| profile.has_saved_credentials),
    };
    profile.validate()?;
    Ok(profile)
}

fn set_profile_form(app: &App, profile: Option<&Profile>) {
    if let Some(profile) = profile {
        app.set_machine_name(profile.name.as_str().into());
        app.set_host(profile.host.as_str().into());
        app.set_secondary_host(profile.secondary_host.as_str().into());
        app.set_port(profile.port.to_string().into());
        app.set_auth_mode(if profile.authentication == AuthMode::MacLogin {
            0
        } else {
            1
        });
        app.set_has_saved(profile.has_saved_credentials);
        app.set_use_saved(profile.has_saved_credentials);
    } else {
        app.set_machine_name("".into());
        app.set_host("".into());
        app.set_secondary_host("".into());
        app.set_port("5900".into());
        app.set_auth_mode(0);
        app.set_has_saved(false);
        app.set_use_saved(false);
    }
    app.set_username("".into());
    app.set_password("".into());
    app.set_remember_password(false);
    app.set_confirm_delete(false);
}

fn select(app: &App, state: &Rc<RefCell<State>>, id: Option<Uuid>, edit: bool) -> Result<()> {
    let profile = {
        let mut state = state.borrow_mut();
        let profile = id
            .map(|id| {
                state
                    .settings
                    .profiles
                    .iter()
                    .find(|profile| profile.id == id)
                    .or_else(|| state.desktop(id)?.connection_profile.as_ref())
                    .cloned()
                    .ok_or_else(|| Error::Configuration("The selected Mac no longer exists".into()))
            })
            .transpose()?;
        if state.wanted != id {
            state.wanted = None;
        }
        state.select_profile(id.unwrap_or_else(Uuid::new_v4));
        profile
    };
    set_profile_form(app, profile.as_ref());
    app.set_editor_open(edit);
    if edit {
        app.set_sidebar_open(true);
    }
    app.set_error_text("".into());
    model(app, &state.borrow());
    Ok(())
}

fn preferences(app: &App, state: &Rc<RefCell<State>>) -> Result<()> {
    let mut state = state.borrow_mut();
    let previous_hello = state.settings.require_windows_hello;
    state.settings.require_windows_hello = app.get_require_windows_hello();
    state.settings.auto_clipboard_ssh = app.get_auto_clipboard_ssh();
    state.settings.auto_clipboard_sync = app.get_auto_clipboard_sync();
    state.settings.capture_cursor_fullscreen = app.get_capture_cursor_fullscreen();
    state.settings.ctrl_as_command = app.get_ctrl_as_command();
    state.settings.windows_word_editing = app.get_windows_word_editing();
    let scroll_position = app.get_scroll_speed_position().round() as u8;
    if scroll_position != state.settings.scroll_speed_position {
        state.scroll.clear();
        state.settings.scroll_speed_position = scroll_position;
    }
    state.settings.sidebar_open = app.get_sidebar_open();
    state.settings.show_fps = app.get_show_fps();
    state.settings.fit_view = app.get_fit_view();
    state.persist().inspect_err(|_| {
        state.settings.require_windows_hello = previous_hello;
        app.set_require_windows_hello(previous_hello);
    })
}

fn refresh_layout(app: &App, state: &Rc<RefCell<State>>) -> Result<()> {
    let width = app.get_canvas_width();
    let height = app.get_canvas_height();
    let dpi = app.window().scale_factor();
    if width <= 0.0 || height <= 0.0 {
        return Ok(());
    }
    let viewport = {
        let mut state = state.borrow_mut();
        let Some(size) = state.active.source_size else {
            return Ok(());
        };
        let viewport = Viewport::for_canvas(size, width, height, dpi, app.get_fit_view())?;
        state.layout = (width, height, dpi);
        state.active.viewport = Some(viewport);
        state.ticket += 1;
        if let Some(frame) = state.active.frame.clone() {
            if state.gpu_renderer {
                let mut pixels =
                    SharedPixelBuffer::<Rgba8Pixel>::new(frame.size.width, frame.size.height);
                pixels.make_mut_bytes().copy_from_slice(&frame.rgba);
                app.set_frame_image(slint::Image::from_rgba8(pixels));
            } else {
                state.renderer.request(Job {
                    frame,
                    viewport,
                    generation: state.active.generation,
                    ticket: state.ticket,
                    frame_number: state.active.frame_number,
                })?;
            }
        }
        viewport
    };
    app.set_draw_left(viewport.left);
    app.set_draw_top(viewport.top);
    app.set_draw_width(viewport.width);
    app.set_draw_height(viewport.height);
    let scaling = if state.borrow().gpu_renderer {
        "GPU fit"
    } else {
        "Lanczos fit"
    };
    app.set_desktop_description(
        format!(
            "{} x {}  |  {scaling}",
            viewport.source.width, viewport.source.height
        )
        .into(),
    );
    Ok(())
}

fn disconnect(app: &App, state: &Rc<RefCell<State>>) -> Result<()> {
    let closed = close_stream(app, state);
    {
        let mut state = state.borrow_mut();
        state.active.connection_profile = None;
        state.active.files.stop(app);
        if state.active.files.active() {
            let retired = std::mem::take(&mut state.active.files);
            state.retired_files.push(retired);
        }
    }
    app.set_files_open(false);
    closed.and(desktops::restore_survivor(app, state))
}

fn tick_video(app: &App, state: &Rc<RefCell<State>>) -> Result<()> {
    let changed = {
        let mut state = state.borrow_mut();
        let software = !state.gpu_renderer;
        let old_size = state.active.source_size;
        let changed = state.active.receive_frame(software)?;
        if changed {
            if let Some(size) = state.active.source_size {
                app.set_remote_cursor_frame_width(size.width as f32);
            }
            if old_size != state.active.source_size {
                guide(app, state.active.source_size);
            }
            app.window().request_redraw();
        }
        changed
    };
    let layout = (
        app.get_canvas_width(),
        app.get_canvas_height(),
        app.window().scale_factor(),
    );
    if changed || layout != state.borrow().layout {
        refresh_layout(app, state)?;
    }
    if changed && state.borrow().active.frame_number == 1 {
        let state = state.borrow();
        #[cfg(windows)]
        let gpu = state.active.gpu_frame.is_some();
        #[cfg(target_os = "macos")]
        let gpu = false;
        state.audit.event(
            "media.hevc.presentation.frame_ready",
            Level::Info,
            json!({
                "media.frame.width":state.active.source_size.map(|size| size.width),
                "media.frame.height":state.active.source_size.map(|size| size.height),
                "media.renderer.gpu":state.gpu_renderer,
                "media.frame.gpu":gpu,
                "media.draw.width":app.get_draw_width(),
                "media.draw.height":app.get_draw_height(),
            }),
        )?;
    }
    let rendered = state.borrow().renderer.take()?;
    if let Some(rendered) = rendered {
        let valid = {
            let state = state.borrow();
            rendered.generation == state.active.generation
                && !state.gpu_renderer
                && rendered.ticket <= state.ticket
                && state.active.viewport == Some(rendered.viewport)
        };
        if valid {
            let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(
                rendered.viewport.pixels.width,
                rendered.viewport.pixels.height,
            );
            pixels.make_mut_bytes().copy_from_slice(&rendered.rgba);
            app.set_frame_image(slint::Image::from_rgba8(pixels));
            let mut state = state.borrow_mut();
            if rendered.frame_number != state.active.last_displayed_frame {
                state.active.last_displayed_frame = rendered.frame_number;
                state.active.monitor.displayed();
            }
        }
    }
    Ok(())
}

fn close_stream(app: &App, state: &Rc<RefCell<State>>) -> Result<()> {
    let result = {
        let mut state = state.borrow_mut();
        let release = state.release();
        let session = state.active.session.take();
        state.active.generation = 0;
        state.active.connected = false;
        state.active.status = "Disconnected".into();
        state.active.frame = None;
        #[cfg(windows)]
        {
            state.active.gpu_frame = None;
        }
        state.active.source_size = None;
        state.active.viewport = None;
        state.active.monitor = Monitor::new(Instant::now());
        state.active.frame_number = 0;
        state.active.last_displayed_frame = 0;
        state.active.connection_credentials = None;
        state.active.reconnect = None;
        state.active.reconnect_attempt = 0;
        state.active.audio_restart = false;
        state.active.files.clear_pending_clipboard();
        state.clipboard = native::Watcher::default();
        state.pending_clipboard = None;
        let clear_frames = state
            .active
            .frames
            .lock()
            .map(|mut frames| {
                frames.take();
            })
            .map_err(|_| Error::Display("Frame queue is unavailable".into()));
        let close = if let Some(session) = session {
            let recorded =
                session
                    .scope()
                    .critical("session.disconnect.requested", Level::Info, json!({}));
            let close = session.close();
            state.retired.push(session);
            recorded.and(close)
        } else {
            Ok(())
        };
        release.and(clear_frames).and(close)
    };
    app.set_connected(false);
    app.set_hevc_active(false);
    app.set_clipboard_shared(state.borrow().settings.clipboard_enabled);
    app.set_connecting(false);
    app.set_clipboard_open(false);
    app.set_audio_open(false);
    app.set_audio_status("Audio is available with HEVC.".into());
    app.set_frame_image(slint::Image::default());
    app.set_active_encoding("Waiting for pixels".into());
    app.set_status("Disconnected".into());
    app.set_desktop_description("".into());
    app.set_download_rate("0.0 kbps".into());
    app.set_upload_rate("0.0 kbps".into());
    app.set_fps_text("0 FPS".into());
    app.set_traffic(ModelRc::from(Rc::new(VecModel::from(
        vec![TrafficBar::default(); telemetry::HISTORY],
    ))));
    result
}

#[allow(clippy::too_many_arguments)]
fn open_desktop(
    app: &App,
    state: &mut State,
    profile: Profile,
    credentials: CredentialSource,
    remember: bool,
    streaming: StreamSettings,
    foreground: bool,
    events: &mpsc::Sender<(u64, Event)>,
) -> Result<Desktop> {
    if state.installing_update() || state.audit.audit().failure().is_some() {
        return Err(Error::Configuration(
            "Connections are currently unavailable".into(),
        ));
    }
    if state.retired.len() >= 8 {
        return Err(Error::Protocol(
            "Wait for the previous connections to finish closing".into(),
        ));
    }
    profile.validate()?;
    streaming.validate_authentication(profile.authentication)?;
    let hwnd = window_handle(app)?;
    let reconnect_credentials = credentials.clone();
    let mut desktop = Desktop::new(streaming);
    state.next_generation += 1;
    desktop.generation = state.next_generation;
    desktop.audio_missing = app.get_audio_codec_missing();
    let request = Request {
        audit: state.audit.child(json!({
            "profile.id":profile.id, "server.address":profile.host, "server.port":profile.port,
            "vnc.session.generation":desktop.generation,
        })),
        clipboard: foreground && state.settings.clipboard_enabled,
        profile: profile.clone(),
        credentials,
        streaming,
        audio: state.settings.audio,
        remember,
        require_windows_hello: state.settings.require_windows_hello,
        window: hwnd,
        generation: desktop.generation,
    };
    let session = Session::start(request, events.clone(), desktop.frames.clone())?;
    session.set_foreground(foreground);
    let weak = Arc::new(Mutex::new(app.as_weak()));
    let queued = Arc::new(AtomicBool::new(false));
    session.set_frame_notifier(Arc::new(move || {
        if queued.swap(true, Ordering::AcqRel) {
            return;
        }
        let Ok(weak) = weak.lock() else {
            queued.store(false, Ordering::Release);
            return;
        };
        let pending = queued.clone();
        if weak
            .clone()
            .upgrade_in_event_loop(move |app| {
                pending.store(false, Ordering::Release);
                app.invoke_video_frame_ready();
            })
            .is_err()
        {
            queued.store(false, Ordering::Release);
        }
    }))?;
    desktop.connection_profile = Some(profile);
    desktop.connection_credentials = Some(reconnect_credentials);
    desktop.session = Some(session);
    desktop.status = "Verifying and connecting...".into();
    Ok(desktop)
}

fn start_connection(
    app: &App,
    state: &mut State,
    profile: Profile,
    source: CredentialSource,
    remember: bool,
    events: &mpsc::Sender<(u64, Event)>,
) -> Result<()> {
    if state.desktop(profile.id).is_some() {
        return Err(Error::Configuration(
            "This Mac already has an open connection".into(),
        ));
    }
    let id = profile.id;
    let foreground = state.active.id().is_none();
    let desktop = open_desktop(
        app,
        state,
        profile,
        source,
        remember,
        state.settings.streaming,
        foreground,
        events,
    )?;
    if foreground {
        state.active = desktop;
        state.clipboard = Default::default();
        state.pending_clipboard = None;
        desktops::show(app, state);
    } else {
        state.background.push(desktop);
        state.wanted = Some(id);
    }
    model(app, state);
    Ok(())
}

fn apply_streaming(
    app: &App,
    state: &Rc<RefCell<State>>,
    settings: StreamSettings,
    restart_audio: bool,
) -> Result<()> {
    if app.get_connecting() {
        return Err(Error::Configuration(
            "Finish or cancel the current connection before applying stream settings".into(),
        ));
    }
    let reconnect = {
        let mut state = state.borrow_mut();
        let reconnect = if let Some(session) = state
            .active
            .session
            .as_ref()
            .filter(|session| session.requires_reconnect(settings) || restart_audio)
        {
            let profile = state.active.connection_profile.clone().ok_or_else(|| {
                Error::Protocol("The active connection profile is unavailable".into())
            })?;
            settings.validate_authentication(profile.authentication)?;
            let credentials = state.active.connection_credentials.clone().ok_or_else(|| {
                Error::Credential("The active connection cannot be restarted".into())
            })?;
            state.audit.critical(
                "session.reconnect.requested",
                Level::Info,
                json!({
                    "profile.id":profile.id, "rfb.streaming.previous":state.active.streaming,
                    "rfb.streaming":settings, "vnc.session.generation":state.active.generation,
                    "session.reconnect.reason":if restart_audio { "audio" } else { "stream_settings" },
                }),
            )?;
            Some(Reconnect {
                previous: session.counters.clone(),
                profile,
                credentials,
                retry_at: Instant::now(),
            })
        } else {
            None
        };
        let previous = state.settings.streaming;
        state.settings.streaming = settings;
        if let Err(error) = state.persist() {
            state.settings.streaming = previous;
            return Err(error);
        }
        state.active.streaming = settings;
        if reconnect.is_none()
            && let Some(session) = &state.active.session
        {
            session.send(Command::Configure(settings))?;
        }
        reconnect
    };
    let mut closed = Ok(());
    if let Some(reconnect) = reconnect {
        closed = close_stream(app, state);
        {
            let mut state = state.borrow_mut();
            state.active.reconnect = Some(reconnect);
            state.active.reconnect_attempt = 1;
        }
        app.set_connecting(true);
        state.borrow_mut().active.status = format!("Switching to {}...", settings.encoding.label());
        app.set_status(state.borrow().active.status.as_str().into());
        model(app, &state.borrow());
    }
    stream_summary(app, settings);
    app.set_quality_open(false);
    app.set_error_text("".into());
    closed
}

fn paste_windows(app: &App, state: &mut State) -> Result<()> {
    if state
        .active
        .session
        .as_ref()
        .is_some_and(Session::uses_hevc)
    {
        return Err(Error::Clipboard(
            "Use the encrypted SSH controls in Clipboard while using HEVC".into(),
        ));
    }
    let owner = window_handle(app)?;
    if let Some((sequence, text)) = state.clipboard.paste(owner)? {
        let session = state
            .active
            .session
            .as_ref()
            .ok_or_else(|| Error::Clipboard("Connect to your Mac first".into()))?;
        session.send_clipboard(text)?;
        state.clipboard.sent(sequence);
    }
    Ok(())
}

fn tick_clipboard(app: &App, state: &mut State) -> Result<()> {
    let Some(session) = &state.active.session else {
        return Ok(());
    };
    if session.uses_hevc() {
        app.set_clipboard_mode("HEVC uses the encrypted SSH clipboard.".into());
        return Ok(());
    }
    app.set_clipboard_mode(
        if session.clipboard_utf8() {
            "UTF-8 negotiated: Unicode plain text is available."
        } else {
            "Standard VNC: Latin-1 text only. Use SSH for other Unicode characters."
        }
        .into(),
    );
    if !state.settings.clipboard_enabled {
        return Ok(());
    }
    if state.settings.auto_clipboard_sync && app.get_files_connected() {
        // SSH is authoritative while both clipboard transports are available.
        session.take_clipboard()?;
        state.pending_clipboard = None;
        return Ok(());
    }
    if let Some(text) = session.take_clipboard()? {
        state.pending_clipboard = Some((native::sequence(), text));
    }
    let owner = window_handle(app)?;
    if !native::foreground(owner) || !app.get_canvas_focused() || app.get_modal_open() {
        return Ok(());
    }
    if let Some((sequence, text)) = state.pending_clipboard.take() {
        if sequence != native::sequence() {
            session.scope().event(
                "clipboard.superseded",
                Level::Info,
                json!({"clipboard.reason":"windows_clipboard_changed"}),
            )?;
        } else {
            state.clipboard.receive(owner, &text)?;
            session.scope().event(
                "clipboard.applied",
                Level::Info,
                json!({
                    "clipboard.direction":"mac_to_windows", "clipboard.text_bytes":text.len(),
                }),
            )?;
        }
    }
    Ok(())
}

fn mac_display_choices() -> impl Iterator<Item = Option<[u16; 2]>> {
    std::iter::once(None).chain(VIRTUAL_DISPLAY_RESOLUTIONS.map(Some))
}

fn stream_form(app: &App, settings: StreamSettings) {
    app.set_encoding_index(settings.encoding.index());
    app.set_mac_display_index(
        mac_display_choices()
            .position(|choice| choice == settings.virtual_display)
            .unwrap_or(0) as i32,
    );
    app.set_compression_level(f32::from(settings.compression));
    app.set_jpeg_quality(f32::from(settings.jpeg_quality));
    app.set_manual_bandwidth(settings.target_kbps != 0);
    app.set_manual_hevc_bitrate(settings.hevc_bitrate_bps != 0);
    app.set_hevc_mbps(
        if settings.hevc_bitrate_bps == 0 {
            "60".to_owned()
        } else {
            (f64::from(settings.hevc_bitrate_bps) / 1_000_000.0).to_string()
        }
        .into(),
    );
    app.set_target_mbps(
        if settings.target_kbps == 0 {
            "10".to_owned()
        } else {
            (f64::from(settings.target_kbps) / 1000.0).to_string()
        }
        .into(),
    );
    app.set_max_fps(settings.max_fps.to_string().into());
    app.set_encoding_description(settings.encoding.description().into());
}

fn read_stream_form(app: &App) -> Result<StreamSettings> {
    if !app.get_compression_level().is_finite()
        || !app.get_jpeg_quality().is_finite()
        || !(0.0..=9.0).contains(&app.get_compression_level())
        || !(0.0..=9.0).contains(&app.get_jpeg_quality())
    {
        return Err(Error::Configuration(
            "Compression and JPEG quality must be between 0 and 9".into(),
        ));
    }
    let encoding = Encoding::from_index(app.get_encoding_index())?;
    let target_kbps = if app.get_manual_bandwidth() && !encoding.is_hevc() {
        let value = app.get_target_mbps().parse::<f64>().map_err(|_| {
            Error::Configuration("Enter a bandwidth target in Mbps, for example 10 or 0.5".into())
        })?;
        if !value.is_finite() || !(0.1..=1000.0).contains(&value) {
            return Err(Error::Configuration(
                "Bandwidth target must be 0.1-1000 Mbps".into(),
            ));
        }
        (value * 1000.0).round() as u32
    } else {
        0
    };
    let settings = StreamSettings {
        encoding,
        virtual_display: mac_display_choices()
            .nth(app.get_mac_display_index() as usize)
            .ok_or_else(|| Error::Configuration("Choose a Mac display".into()))?,
        compression: app.get_compression_level().round() as u8,
        jpeg_quality: app.get_jpeg_quality().round() as u8,
        target_kbps,
        hevc_bitrate_bps: if encoding.is_hevc() && app.get_manual_hevc_bitrate() {
            parse_hevc_bitrate_mbps(&app.get_hevc_mbps())?
        } else {
            0
        },
        max_fps: app
            .get_max_fps()
            .parse::<u16>()
            .map_err(|_| Error::Configuration("Maximum update rate must be 1-120".into()))?,
    };
    settings.validate()?;
    Ok(settings)
}

fn stream_summary(app: &App, settings: StreamSettings) {
    let target = if settings.encoding.is_hevc() && settings.hevc_bitrate_bps != 0 {
        format!(
            "{} HEVC ceiling",
            telemetry::rate(f64::from(settings.hevc_bitrate_bps))
        )
    } else if settings.encoding.is_hevc() {
        "Adaptive video bitrate".into()
    } else if settings.target_kbps == 0 {
        "Automatic (no target)".into()
    } else {
        format!(
            "{} target",
            telemetry::rate(f64::from(settings.target_kbps) * 1000.0)
        )
    };
    app.set_bandwidth_description(
        format!(
            "{}  |  {}  |  Up to {} updates/s",
            settings.encoding.label(),
            target,
            settings.max_fps.min(settings.encoding.fps_ceiling())
        )
        .into(),
    );
}

fn guide(app: &App, size: Option<Extent>) {
    let (width, height) = size.map_or((3840, 2160), |size| (size.width, size.height));
    let baseline = raw_estimate(width, height, 30) * 0.1;
    app.set_estimate_context(format!(
        "Planning illustration, not benchmarks: {width} x {height}, 30 updates/s, 10% of pixels changing each time. Raw is {}. The ranges use the explicit example ratios below; real usage depends on content, the Mac, and motion. Video/noise can exceed them. Idle screens use almost no pixel traffic.",
        telemetry::rate(baseline)
    ).into());
    let rows = Encoding::ALL
        .into_iter()
        .map(|encoding| {
            if encoding.is_hevc() {
                return CodecGuide {
                    name: encoding.label().into(),
                    detail: encoding.description().into(),
                    estimate: "HEVC video is adaptive by default, with an optional custom bitrate ceiling. Use the live traffic meter: static screens and encoder limits can lower the actual rate. 60 FPS generally costs more bandwidth and CPU than 30 FPS; VNC rectangle-compression ratios do not apply.".into(),
                };
            }
            let (low, high) = match encoding {
                Encoding::Auto | Encoding::Zrle => (2.0, 12.0),
                Encoding::Tight => (3.0, 20.0),
                Encoding::TightJpeg => (5.0, 50.0),
                Encoding::Hextile => (1.0, 4.0),
                Encoding::Zlib => (2.0, 6.0),
                Encoding::Rre | Encoding::Corre => (0.5, 4.0),
                Encoding::Raw => (1.0, 1.0),
                Encoding::Hevc30 | Encoding::Hevc60 => unreachable!("handled HEVC guide"),
            };
            CodecGuide {
                name: encoding.label().into(),
                detail: encoding.description().into(),
                estimate: format!(
                    "Illustration: {} - {}, assuming {low}x - {high}x size reduction.",
                    telemetry::rate(baseline / high),
                    telemetry::rate(baseline / low)
                )
                .into(),
            }
        })
        .collect::<Vec<_>>();
    app.set_codec_guide(ModelRc::from(Rc::new(VecModel::from(rows))));
}

fn window_handle(app: &App) -> Result<isize> {
    let provider = app.window().window_handle();
    let handle = provider
        .window_handle()
        .map_err(|error| Error::Consent(error.to_string()))?;
    match handle.as_raw() {
        #[cfg(target_os = "macos")]
        RawWindowHandle::AppKit(handle) => Ok(handle.ns_view.as_ptr() as isize),
        RawWindowHandle::Win32(handle) => Ok(handle.hwnd.get()),
        _ => Err(Error::Consent(
            "A native application window is required".into(),
        )),
    }
}

fn tick_audio(app: &App, shared: &Rc<RefCell<State>>) -> Result<()> {
    let mut state = shared.borrow_mut();
    if state
        .audio_persist_at
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        state.audio_persist_at = None;
        state.persist()?;
    }
    let Some(install) = &state.audio_install else {
        return Ok(());
    };
    let result = match install.result.try_recv() {
        Ok(result) => result,
        Err(mpsc::TryRecvError::Empty) => return Ok(()),
        Err(mpsc::TryRecvError::Disconnected) => Err(Error::Audio {
            code: None,
            message: "Audio installation stopped unexpectedly".into(),
        }),
    };
    let generation = install.generation;
    state.audio_install = None;
    app.set_audio_installing(false);
    let foreground = match generation {
        Some(generation) => state.active.session.is_some() && state.active.generation == generation,
        None => state.active.id().is_none(),
    };

    if let Err(error) = result {
        state.audit.critical(
            "component.audio.install.failed",
            Level::Error,
            maccanvas::audit::error_attributes(&error),
        )?;
        if foreground {
            state.active.audio_status = error.to_string();
            state.active.audio_missing = true;
            app.set_audio_status(state.active.audio_status.as_str().into());
            app.set_audio_codec_missing(true);
            return Err(error);
        }
        if let Some(desktop) = generation.and_then(|g| state.desktop_mut(g)) {
            desktop.audio_status = error.to_string();
            desktop.audio_missing = true;
        }
        return Ok(());
    }

    // The codec is installed once for Windows. Other open Macs can use it
    // on their next connection, or when the user chooses Retry audio.
    let State {
        active, background, ..
    } = &mut *state;
    for desktop in std::iter::once(active).chain(background) {
        if desktop.audio_missing || desktop.id().is_none() || Some(desktop.generation) == generation
        {
            desktop.audio_missing = false;
            desktop.audio_status = if desktop.connected && desktop.streaming.encoding.is_hevc() {
                "Audio codec installed. Retry audio to hear this Mac."
            } else {
                "Audio codec installed."
            }
            .into();
        }
    }
    app.set_audio_codec_missing(false);
    app.set_audio_status(state.active.audio_status.as_str().into());
    let Some(owner) = generation.and_then(|g| state.desktop_mut(g)) else {
        return Ok(());
    };
    if !owner.streaming.encoding.is_hevc() || owner.session.as_ref().is_none_or(Session::is_closed)
    {
        return Ok(());
    }
    if !owner.connected {
        owner.audio_restart = true;
        return Ok(());
    }
    let settings = owner.streaming;
    let id = owner.id().expect("a live desktop has a profile");
    drop(state);
    if foreground {
        apply_streaming(app, shared, settings, true)
    } else {
        desktop_events::restart_background_audio(app, shared, id)
    }
}

#[cfg(windows)]
fn tick_updates(app: &App, state: &Rc<RefCell<State>>) -> Result<()> {
    loop {
        let event = state.borrow().updater.event()?;
        let Some(event) = event else { break };
        let mut state = state.borrow_mut();
        match event {
            updates::Event::Checked(result) => {
                state.updater.checking = false;
                app.set_update_checking(false);
                match result {
                    Ok(Some(release)) => {
                        app.set_update_available(true);
                        app.set_update_version(release.version.to_string().into());
                        app.set_update_status("A new version is available. The download will be verified before installation. Saved Macs and logins stay.".into());
                        app.set_update_banner(true);
                        state.updater.release = Some(release);
                    }
                    Ok(None) => {
                        state.updater.release = None;
                        app.set_update_available(false);
                        app.set_update_banner(false);
                        app.set_update_status(
                            format!("You're up to date ({}).", maccanvas::VERSION).into(),
                        );
                    }
                    Err(error) => {
                        app.set_update_status(
                            format!("Could not check for updates. {error}").into(),
                        );
                        app.set_update_banner(true);
                    }
                }
            }
            updates::Event::Installed(result) => {
                state.updater.installing = false;
                app.set_update_installing(false);
                match result {
                    Ok(executable) => {
                        let mut command = std::process::Command::new(executable);
                        if let Some(directory) = &state.restart_data_directory {
                            command.arg("--data-dir").arg(directory);
                        }
                        match command.spawn() {
                            Ok(_) => slint::quit_event_loop()
                                .map_err(|error| Error::Update(error.to_string()))?,
                            Err(error) => {
                                app.set_update_available(false);
                                state.updater.restart_required = true;
                                app.set_update_restart_required(true);
                                app.set_update_status(format!("The new version is installed, but could not restart: {error}. Close and reopen MacCanvas.").into());
                                app.set_update_banner(true);
                            }
                        }
                    }
                    Err(error) => {
                        if matches!(&error, Error::UpdateRecovery(_)) {
                            state.updater.restart_required = true;
                            app.set_update_restart_required(true);
                        }
                        app.set_update_status(
                            format!("Could not finish the update. {error}").into(),
                        );
                        app.set_update_banner(true);
                    }
                }
            }
        }
    }
    let state = state.borrow();
    if state.installing_update() {
        let size = state
            .updater
            .release
            .as_ref()
            .map_or(1, |release| release.size.max(1));
        let received = state.updater.progress.load(Ordering::Relaxed);
        let fraction = (received as f64 / size as f64).min(1.0);
        app.set_update_progress(fraction as f32);
        app.set_update_status(
            if received < size {
                format!("Downloading {:.0}%...", fraction * 100.0)
            } else {
                "Verifying and replacing the executable...".into()
            }
            .into(),
        );
    }
    Ok(())
}

fn keysym(text: &str) -> Option<u32> {
    use slint::platform::Key;
    let special = [
        (Key::Backspace, 0xff08),
        (Key::Tab, 0xff09),
        (Key::Return, 0xff0d),
        (Key::Escape, 0xff1b),
        (Key::Delete, 0xffff),
        (Key::Home, 0xff50),
        (Key::End, 0xff57),
        (Key::LeftArrow, 0xff51),
        (Key::UpArrow, 0xff52),
        (Key::RightArrow, 0xff53),
        (Key::DownArrow, 0xff54),
        (Key::PageUp, 0xff55),
        (Key::PageDown, 0xff56),
        (Key::Insert, 0xff63),
        (Key::F1, 0xffbe),
        (Key::F2, 0xffbf),
        (Key::F3, 0xffc0),
        (Key::F4, 0xffc1),
        (Key::F5, 0xffc2),
        (Key::F6, 0xffc3),
        (Key::F7, 0xffc4),
        (Key::F8, 0xffc5),
        (Key::F9, 0xffc6),
        (Key::F10, 0xffc7),
        (Key::F11, 0xffc8),
        (Key::F12, 0xffc9),
    ];
    for (key, symbol) in special {
        let character: char = key.into();
        if text == character.to_string() {
            return Some(symbol);
        }
    }
    let mut characters = text.chars();
    let character = characters.next()?;
    if characters.next().is_some() {
        return None;
    }
    let code = character as u32;
    // Slint uses control characters for named keys, including Control itself.
    if character.is_control() || (0xe000..=0xf8ff).contains(&code) {
        return None;
    }
    Some(input::character_keysym(character))
}

pub fn run(
    data_directory: Option<PathBuf>,
    preview_theme: Option<bool>,
    preview_update: bool,
    audit: Scope,
) -> Result<()> {
    #[cfg(windows)]
    let restart_data_directory = data_directory.clone();
    #[cfg(target_os = "macos")]
    let _ = preview_update;
    let directory = match data_directory {
        Some(directory) => directory,
        None => profiles::default_directory()?,
    };
    let path = directory.join("settings.json");
    let settings = Settings::load(&path)?;
    let app = App::new().map_err(|error| Error::Display(error.to_string()))?;
    app.set_mac_client(cfg!(target_os = "macos"));
    app.set_dark_theme(match preview_theme {
        Some(dark) => dark,
        None => theme::system_dark()?,
    });
    app.set_motion_enabled(theme::motion_enabled()?);
    app.set_glass_enabled(theme::glass_enabled()?);
    app.set_capture_cursor_fullscreen(settings.capture_cursor_fullscreen);
    app.set_ctrl_as_command(settings.ctrl_as_command);
    app.set_windows_word_editing(settings.windows_word_editing);
    app.set_require_windows_hello(settings.require_windows_hello);
    app.set_sidebar_open(settings.sidebar_open || settings.profiles.is_empty());
    app.set_show_fps(settings.show_fps);
    app.set_fit_view(settings.fit_view);
    app.set_scroll_speed_position(f32::from(settings.scroll_speed_position));
    app.set_clipboard_shared(settings.clipboard_enabled);
    app.set_auto_clipboard_ssh(settings.auto_clipboard_ssh);
    app.set_auto_clipboard_sync(settings.auto_clipboard_sync);
    app.set_audio_muted(settings.audio.muted);
    app.set_audio_volume(f32::from(settings.audio.volume));
    match maccanvas::audio::codec_available() {
        Ok(path) => app.set_audio_codec_missing(path.is_none()),
        Err(error) => {
            app.set_audio_codec_missing(true);
            app.set_audio_status(error.to_string().into());
            notify(&app, error);
        }
    }
    app.set_editor_open(settings.profiles.is_empty());
    app.set_app_version(maccanvas::VERSION.into());
    app.set_build_date(maccanvas::BUILD_UTC.into());
    app.set_build_revision(maccanvas::REVISION.into());
    app.set_build_target(maccanvas::TARGET.into());
    app.set_build_compiler(maccanvas::RUSTC.into());
    app.set_author_name(maccanvas::AUTHOR.into());
    app.set_log_path(audit.audit().path().to_string_lossy().as_ref().into());
    #[cfg(windows)]
    if let Err(error) = updates::maintain_shortcuts(&audit) {
        notify(
            &app,
            format!("Could not refresh application shortcuts. {error}"),
        );
    }
    #[cfg(windows)]
    let mut updater = Updater::new();
    #[cfg(all(windows, debug_assertions))]
    if preview_update {
        updater.preview_available()?;
    }
    #[cfg(windows)]
    if preview_theme.is_none() && !(cfg!(debug_assertions) && preview_update) {
        updater.check(&audit)?;
    } else {
        app.set_update_status("Checks for updates on every launch.".into());
    }
    #[cfg(windows)]
    app.set_update_checking(updater.checking);
    app.set_traffic(ModelRc::from(Rc::new(VecModel::from(
        vec![TrafficBar::default(); telemetry::HISTORY],
    ))));
    let display_labels = mac_display_choices()
        .map(|choice| match choice {
            None => "Physical display (default)".into(),
            Some([width, height]) => format!("Virtual display · {width} × {height}").into(),
        })
        .collect::<Vec<_>>();
    app.set_mac_display_choices(ModelRc::from(Rc::new(VecModel::from(display_labels))));
    stream_form(&app, settings.streaming);
    stream_summary(&app, settings.streaming);
    guide(&app, None);
    let (events, receiver) = mpsc::channel::<(u64, Event)>();
    let state = Rc::new(RefCell::new(State {
        active: Desktop::new(settings.streaming),
        background: Vec::new(),
        next_generation: 0,
        preview_at: Instant::now(),
        wanted: None,
        draft_id: Uuid::new_v4(),
        settings,
        path,
        #[cfg(windows)]
        restart_data_directory,
        selected: None,
        retired: Vec::new(),
        retired_files: Vec::new(),
        audit,
        audit_reported: false,
        audio_install: None,
        audio_persist_at: None,
        clipboard: native::Watcher::default(),
        pending_clipboard: None,
        gpu_renderer: false,
        renderer: Renderer::new(),
        ticket: 0,
        layout: (0.0, 0.0, 0.0),
        buttons: 0,
        pointer: (0, 0),
        pending_pointer: None,
        scroll: input::ScrollAccumulator::default(),
        scroll_scale: input::ScrollScale::system()?,
        keyboard: keyboard::Keyboard::default(),
        theme_checked: Instant::now(),
        #[cfg(windows)]
        updater,
    }));
    let render_state = state.clone();
    let render_app = app.as_weak();
    #[cfg(windows)]
    let mut shared_gpu: Option<maccanvas::render::gpu::interop::Interop> = None;
    #[cfg(windows)]
    let readback_requested = !maccanvas::render::gpu::direct_sharing_enabled();
    #[cfg(windows)]
    let mut sharing_failed = readback_requested;
    #[cfg(windows)]
    let mut sharing_reported = false;
    #[cfg(windows)]
    let mut fallback_image: Option<(Arc<maccanvas::render::gpu::nvdec::Frame>, slint::Image)> =
        None;
    let mut presented = None;
    #[cfg(windows)]
    let mut render_generation = 0;
    let _ = app.window().set_rendering_notifier(move |phase, api| {
        let Some(app) = render_app.upgrade() else { return };
        match phase {
            slint::RenderingState::RenderingSetup => {
                render_state.borrow_mut().gpu_renderer = matches!(api, slint::GraphicsAPI::NativeOpenGL { .. });
                let _ = render_state.borrow().audit.event("application.renderer.selected", Level::Info,
                    json!({"media.renderer":if matches!(api, slint::GraphicsAPI::NativeOpenGL { .. }) { "opengl" } else { "software" }}));
            }
            slint::RenderingState::BeforeRendering => {
                #[cfg(target_os = "macos")]
                let (generation, number, has_frame) = {
                    let state = render_state.borrow();
                    (state.active.generation, state.active.frame_number, state.active.source_size.is_some())
                };
                #[cfg(windows)]
                let (frame, generation, number, has_frame) = {
                    let state = render_state.borrow();
                    (state.active.gpu_frame.clone(), state.active.generation, state.active.frame_number, state.active.source_size.is_some())
                };
                #[cfg(windows)]
                if generation != render_generation {
                    shared_gpu = None;
                    fallback_image = None;
                    sharing_failed = readback_requested;
                    sharing_reported = false;
                    render_generation = generation;
                }
                #[cfg(windows)]
                if let Some(frame) = frame {
                    if let slint::GraphicsAPI::NativeOpenGL { get_proc_address } = api
                        && shared_gpu.is_none() && !sharing_failed
                    {
                        match unsafe { maccanvas::render::gpu::interop::Interop::new(get_proc_address) } {
                            Ok(interop) => shared_gpu = Some(interop),
                            Err(error) => {
                                sharing_failed = true;
                                let _ = render_state.borrow().audit.event("media.hevc.presentation.fallback", Level::Info,
                                    json!({"media.presentation":"gpu_readback","error.message":error.to_string()}));
                            }
                        }
                    }
                    let direct = if let Some(interop) = shared_gpu.as_mut() {
                        match interop.image(&frame) {
                            Ok(image) => Some(image),
                            Err(error) => {
                                interop.finish();
                                sharing_failed = true;
                                let _ = render_state.borrow().audit.event("media.hevc.presentation.fallback", Level::Info,
                                    json!({"media.presentation":"gpu_readback","error.message":error.to_string()}));
                                None
                            }
                        }
                    } else { None };
                    if let Some(image) = direct {
                        if !sharing_reported {
                            let _ = render_state.borrow().audit.event("media.hevc.presentation.selected", Level::Info,
                                json!({"media.presentation":"d3d11_opengl_shared","media.cpu.readback":false}));
                            sharing_reported = true;
                        }
                        fallback_image = None;
                        app.set_frame_image(image);
                    } else {
                        if sharing_failed { shared_gpu = None; }
                        let unchanged = fallback_image.as_ref().is_some_and(|(previous, _)| Arc::ptr_eq(previous, &frame));
                        if !unchanged {
                            match frame.read_rgba() {
                                Ok(rgba) => {
                                    let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(frame.size.width, frame.size.height);
                                    pixels.make_mut_bytes().copy_from_slice(&rgba);
                                    fallback_image = Some((frame, slint::Image::from_rgba8(pixels)));
                                }
                                Err(error) => notify(&app, error),
                            }
                        }
                        if let Some((_, image)) = &fallback_image {
                            if !sharing_reported {
                                let _ = render_state.borrow().audit.event("media.hevc.presentation.selected", Level::Info,
                                    json!({"media.presentation":"gpu_readback","media.cpu.readback":true}));
                                sharing_reported = true;
                            }
                            app.set_frame_image(image.clone());
                        }
                    }
                }
                presented = has_frame.then_some((generation, number));
            }
            slint::RenderingState::AfterRendering => {
                #[cfg(windows)]
                if let Some(interop) = shared_gpu.as_mut() { interop.finish(); }
                if let Some((generation, number)) = presented.take() {
                    let mut state = render_state.borrow_mut();
                    if state.active.generation == generation && state.active.last_displayed_frame != number {
                        state.active.last_displayed_frame = number;
                        state.active.monitor.displayed();
                    }
                }
            }
            slint::RenderingState::RenderingTeardown => {
                let _ = app.as_weak().upgrade_in_event_loop(|app| {
                    app.set_frame_image(slint::Image::default());
                });
                #[cfg(windows)]
                { shared_gpu = None; fallback_image = None; }
                render_state.borrow_mut().gpu_renderer = false;
            }
            _ => (),
        }
    });
    model(&app, &state.borrow());
    let frame_state = state.clone();
    let frame_app = app.as_weak();
    app.on_video_frame_ready(move || {
        let Some(app) = frame_app.upgrade() else {
            return;
        };
        if let Err(error) = tick_video(&app, &frame_state) {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let connection_state = state.clone();
    let connection_events = events.clone();
    app.on_connect_requested(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = connection_state.borrow_mut();
            let profile = profile_from_form(&app, &state)?;
            let source = if app.get_use_saved() {
                CredentialSource::Saved
            } else {
                let credentials = Credentials::new(
                    app.get_username().to_string(),
                    app.get_password().to_string(),
                );
                credentials.validate(profile.authentication)?;
                CredentialSource::Manual(credentials)
            };
            start_connection(
                &app,
                &mut state,
                profile,
                source,
                app.get_remember_password() && !app.get_use_saved(),
                &connection_events,
            )
        })();
        app.set_password("".into());
        app.set_username("".into());
        match result {
            Ok(()) => {
                app.set_error_text("".into());
            }
            Err(error) => notify(&app, error),
        }
    });
    #[cfg(windows)]
    {
        let weak = app.as_weak();
        let check_state = state.clone();
        app.on_check_updates(move || {
            let Some(app) = weak.upgrade() else { return };
            let mut state = check_state.borrow_mut();
            if state.updater.release.is_some()
                && !state.updater.checking
                && !state.installing_update()
            {
                app.set_update_banner(true);
                return;
            }
            let audit = state.audit.clone();
            if let Err(error) = state.updater.check(&audit) {
                notify(&app, error);
                return;
            }
            app.set_update_checking(state.updater.checking);
            app.set_update_status("Checking the latest official release...".into());
        });
        let weak = app.as_weak();
        let update_state = state.clone();
        app.on_install_update(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = update_state.borrow_mut();
            if state.active.id().is_some() || !state.background.is_empty() || state.active.files.active() || !state.retired_files.is_empty() || state.audio_install.is_some() {
                return Err(Error::Update(
                    "Disconnect from the Mac and wait for SSH cleanup before updating and restarting".into(),
                ));
            }
            state.persist()?;
            let audit = state.audit.clone();
            state.updater.install(&audit)
        })();
        match result {
            Ok(()) => {
                app.set_update_installing(true);
                app.set_update_progress(0.0);
                app.set_update_status("Starting the verified download...".into());
            }
            Err(error) => {
                app.set_update_status(error.to_string().into());
                app.set_update_banner(true);
            }
        }
    });
        let weak = app.as_weak();
        app.on_dismiss_update(move || {
            if let Some(app) = weak.upgrade() {
                app.set_update_banner(false);
            }
        });
    }
    let weak = app.as_weak();
    let about_state = state.clone();
    app.on_about_link(move |index| {
        if let Some(app) = weak.upgrade() {
            let result = (|| -> Result<()> {
                about_state.borrow().audit.event(
                    "ui.about.link_opened",
                    Level::Info,
                    json!({"ui.link.index":index}),
                )?;
                maccanvas::links::open_about_link(index)
            })();
            if let Err(error) = result {
                notify(&app, error);
            }
        }
    });
    let weak = app.as_weak();
    let log_state = state.clone();
    app.on_open_logs(move || {
        if let Some(app) = weak.upgrade() {
            let result = (|| -> Result<()> {
                let state = log_state.borrow();
                let path = state.audit.audit().path();
                let audit = state.audit.clone();
                drop(state);
                let recorded = audit.event("audit.folder.open_requested", Level::Info, json!({}));
                let opened = maccanvas::links::open_directory(
                    path.parent()
                        .ok_or_else(|| Error::Audit("Missing audit directory".into()))?,
                );
                opened.and(recorded)
            })();
            if let Err(error) = result {
                notify(&app, error);
            }
        }
    });
    let weak = app.as_weak();
    let clipboard_state = state.clone();
    app.on_clipboard_changed(move || {
        if let Some(app) = weak.upgrade() {
            let result = (|| -> Result<()> {
                let mut state = clipboard_state.borrow_mut();
                let enabled = app.get_clipboard_shared();
                if let Some(session) = &state.active.session {
                    session.share_clipboard(enabled)?;
                }
                state.settings.clipboard_enabled = enabled;
                state.pending_clipboard = None;
                state.clipboard = native::Watcher::default();
                state.persist()
            })();
            if let Err(error) = result {
                notify(&app, error);
            }
        }
    });
    let weak = app.as_weak();
    let paste_state = state.clone();
    app.on_paste_windows_text(move || {
        if let Some(app) = weak.upgrade() {
            let result = (|| -> Result<()> {
                let mut state = paste_state.borrow_mut();
                paste_windows(&app, &mut state)?;
                state.release()?;
                for command in [
                    Command::Key {
                        keysym: input::COMMAND,
                        down: true,
                    },
                    Command::Key {
                        keysym: u32::from(b'v'),
                        down: true,
                    },
                    Command::Key {
                        keysym: u32::from(b'v'),
                        down: false,
                    },
                    Command::Key {
                        keysym: input::COMMAND,
                        down: false,
                    },
                ] {
                    state.send(command)?;
                }
                app.set_clipboard_open(false);
                app.invoke_focus_canvas();
                Ok(())
            })();
            if let Err(error) = result {
                notify(&app, error);
            }
        }
    });
    let close_state = state.clone();
    app.window().on_close_requested(move || {
        if close_state.borrow().installing_update() || close_state.borrow().audio_install.is_some()
        {
            slint::CloseRequestResponse::KeepWindowShown
        } else {
            slint::CloseRequestResponse::HideWindow
        }
    });
    let weak = app.as_weak();
    let disconnect_state = state.clone();
    app.on_disconnect_requested(move || {
        if let Some(app) = weak.upgrade()
            && let Err(error) = disconnect(&app, &disconnect_state)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let new_state = state.clone();
    app.on_new_machine(move || {
        if let Some(app) = weak.upgrade()
            && let Err(error) = select(&app, &new_state, None, true)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let selected_state = state.clone();
    app.on_select_machine(move |index| {
        if let Some(app) = weak.upgrade() {
            let selected = row_id(&app, index);
            match selected {
                Ok(id) => {
                    if let Err(error) = select(&app, &selected_state, Some(id), true) {
                        notify(&app, error);
                    }
                }
                Err(error) => notify(&app, error),
            }
        }
    });
    let weak = app.as_weak();
    let cards = state.clone();
    app.on_activate_machine(move |row| {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let id = row_id(&app, row)?;
            let (connected, pending) = {
                let state = cards.borrow();
                let desktop = state.desktop(id);
                (desktop.is_some_and(|d| d.connected), desktop.is_some())
            };
            if connected {
                desktops::activate(&app, &cards, id)
            } else {
                select(&app, &cards, Some(id), pending)
            }
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let switcher = state.clone();
    app.on_switch_mac(move |index| {
        let Some(app) = weak.upgrade() else { return };
        let id = usize::try_from(index)
            .ok()
            .and_then(|i| switcher.borrow().connected_profiles().nth(i).map(|p| p.id));
        if let Some(id) = id
            && let Err(error) = desktops::activate(&app, &switcher, id)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    app.on_switch_mac_by_name(move |name| {
        if let Some(app) = weak.upgrade()
            && let Some(index) = app
                .get_connected_macs()
                .iter()
                .position(|label| label == name)
        {
            app.invoke_switch_mac(index as i32);
        }
    });
    let weak = app.as_weak();
    let cancel_state = state.clone();
    app.on_disconnect_selected(move || {
        let id = cancel_state.borrow().editing_id();
        if let Some(app) = weak.upgrade()
            && let Err(error) = desktops::disconnect_machine(&app, &cancel_state, id)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let card_state = state.clone();
    app.on_disconnect_machine(move |profile_id| {
        if let Some(app) = weak.upgrade()
            && let Ok(id) = Uuid::parse_str(profile_id.as_str())
            && let Err(error) = desktops::disconnect_machine(&app, &card_state, id)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let quick_state = state.clone();
    let quick_events = events.clone();
    app.on_quick_connect(move |profile_id| {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let id = Uuid::parse_str(profile_id.as_str())
                .map_err(|_| Error::Configuration("Invalid Mac identifier".into()))?;
            let saved = quick_state
                .borrow()
                .settings
                .profiles
                .iter()
                .find(|profile| profile.id == id && profile.has_saved_credentials)
                .cloned();
            if let Some(profile) = saved {
                start_connection(
                    &app,
                    &mut quick_state.borrow_mut(),
                    profile,
                    CredentialSource::Saved,
                    false,
                    &quick_events,
                )
            } else {
                select(&app, &quick_state, Some(id), true)
            }
        })();
        match result {
            Ok(()) => app.set_error_text("".into()),
            Err(error) => notify(&app, error),
        }
    });
    let weak = app.as_weak();
    let filter_state = state.clone();
    app.on_filter_machines(move || {
        if let Some(app) = weak.upgrade() {
            model(&app, &filter_state.borrow());
        }
    });
    let weak = app.as_weak();
    app.on_quality_changed(move || {
        if let Some(app) = weak.upgrade() {
            match Encoding::from_index(app.get_encoding_index()) {
                Ok(encoding) => {
                    app.set_encoding_description(encoding.description().into());
                    if app.get_quality_open() && encoding.is_hevc() {
                        app.set_max_fps(encoding.fps_ceiling().to_string().into());
                        app.set_manual_bandwidth(false);
                    }
                }
                Err(error) => notify(&app, error),
            }
        }
    });
    let weak = app.as_weak();
    let quality_state = state.clone();
    app.on_apply_streaming(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = read_stream_form(&app)
            .and_then(|settings| apply_streaming(&app, &quality_state, settings, false));
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    app.on_reset_streaming(move || {
        if let Some(app) = weak.upgrade() {
            stream_form(&app, StreamSettings::default());
        }
    });
    let weak = app.as_weak();
    let save_state = state.clone();
    app.on_save_machine(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = save_state.borrow_mut();
            if state.desktop(state.editing_id()).is_some() {
                return Err(Error::Configuration(
                    "Disconnect this Mac before editing it".into(),
                ));
            }
            let profile = profile_from_form(&app, &state)?;
            if let Some(index) = state.selected {
                state.settings.profiles[index] = profile;
            } else {
                state.settings.profiles.push(profile);
                state.selected = Some(state.settings.profiles.len() - 1);
            }
            state.persist()
        })();
        match result {
            Ok(()) => {
                model(&app, &save_state.borrow());
                app.set_status("Machine saved; no password was written to a file".into());
            }
            Err(error) => notify(&app, error),
        }
    });
    let weak = app.as_weak();
    let forget_state = state.clone();
    app.on_forget_login(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = forget_state.borrow_mut();
            let index = state
                .selected
                .ok_or_else(|| Error::Configuration("Select a Mac first".into()))?;
            let id = state.settings.profiles[index].id;
            if state.desktop(id).is_some() {
                return Err(Error::Configuration(
                    "Disconnect this Mac before editing it".into(),
                ));
            }
            (AuditedVault {
                scope: &state.audit,
            })
            .delete(id)?;
            state.settings.profiles[index].has_saved_credentials = false;
            app.set_has_saved(false);
            app.set_use_saved(false);
            model(&app, &state);
            state.persist()
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let delete_state = state.clone();
    app.on_delete_machine(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = delete_state.borrow_mut();
            let index = state
                .selected
                .ok_or_else(|| Error::Configuration("Select a machine first".into()))?;
            let id = state.settings.profiles[index].id;
            if state.desktop(id).is_some() {
                return Err(Error::Configuration(
                    "Disconnect this Mac before removing it".into(),
                ));
            }
            (AuditedVault {
                scope: &state.audit,
            })
            .delete(id)?;
            state.settings.profiles.remove(index);
            state.settings.recent_macs.retain(|recent| *recent != id);
            state.selected = None;
            state
                .audit
                .critical("profile.removed", Level::Info, json!({"profile.id":id}))?;
            state.persist()
        })();
        match result {
            Ok(()) => {
                if let Err(error) = select(&app, &delete_state, None, false) {
                    notify(&app, error);
                }
            }
            Err(error) => notify(&app, error),
        }
    });
    let weak = app.as_weak();
    let preference_state = state.clone();
    app.on_save_preferences(move || {
        if let Some(app) = weak.upgrade()
            && let Err(error) = preferences(&app, &preference_state)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let layout_state = state.clone();
    app.on_canvas_resized(move || {
        if let Some(app) = weak.upgrade()
            && let Err(error) = refresh_layout(&app, &layout_state)
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let refresh_state = state.clone();
    app.on_refresh_desktop(move || {
        if let Some(app) = weak.upgrade() {
            let state = refresh_state.borrow();
            if let Some(size) = state.active.source_size
                && let Err(error) = state.send(Command::Refresh {
                    size,
                    incremental: false,
                })
            {
                notify(&app, error);
            }
        }
    });
    #[cfg(windows)]
    let weak = app.as_weak();
    #[cfg(windows)]
    app.on_fullscreen_pointer_y(move || {
        let Some(app) = weak.upgrade() else {
            return -1.0;
        };
        let mut point = windows::Win32::Foundation::POINT::default();
        // Observe the cursor without intercepting input to the Mac at the screen edge.
        if unsafe { windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut point) }.is_err() {
            return -1.0;
        }
        let window = app.window();
        let origin = window.position();
        let size = window.size();
        let (x, y) = (point.x - origin.x, point.y - origin.y);
        if x < 0 || y < 0 || x as u32 >= size.width || y as u32 >= size.height {
            return -1.0;
        }
        y as f32 / window.scale_factor()
    });
    let weak = app.as_weak();
    #[cfg(target_os = "macos")]
    app.on_fullscreen_pointer_y(maccanvas::macos::pointer_y);
    app.on_fullscreen_requested(move || {
        if let Some(app) = weak.upgrade() {
            let fullscreen = !app.window().is_fullscreen();
            app.set_immersive(fullscreen);
            app.window().set_fullscreen(fullscreen);
        }
    });
    let weak = app.as_weak();
    let release_state = state.clone();
    app.on_release_input(move || {
        if let Some(app) = weak.upgrade()
            && let Err(error) = release_state.borrow_mut().release()
        {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let pointer_state = state.clone();
    app.on_pointer_event(move |x, y, event| {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = pointer_state.borrow_mut();
            let Some(viewport) = state.active.viewport else {
                return Ok(());
            };
            if event.kind == PointerEventKind::Cancel {
                return state.release();
            }
            let button = match event.button {
                PointerEventButton::Left => 1,
                PointerEventButton::Middle => 2,
                PointerEventButton::Right => 4,
                _ => 0,
            };
            let position = viewport.to_remote(x, y, state.buttons != 0);
            if let Some((x, y)) = position {
                if event.kind == PointerEventKind::Move {
                    state.pending_pointer = Some((x, y));
                } else if button != 0 {
                    state.flush_pointer()?;
                    if event.kind == PointerEventKind::Down {
                        state.active.files.cancel_clipboard_paste();
                        state.buttons |= button;
                    }
                    if event.kind == PointerEventKind::Up {
                        state.buttons &= !button;
                    }
                    state.pointer = (x, y);
                    state.send(Command::Pointer {
                        x,
                        y,
                        buttons: state.buttons,
                    })?;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let wheel_state = state.clone();
    app.on_wheel_event(move |x, y, event| {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = wheel_state.borrow_mut();
            let Some(viewport) = state.active.viewport else {
                return Ok(());
            };
            let Some((x, y)) = viewport.to_remote(x, y, false) else {
                return Ok(());
            };
            state.flush_pointer()?;
            state.pointer = (x, y);
            let scale = if state
                .active
                .session
                .as_ref()
                .is_some_and(Session::uses_hevc)
            {
                state.scroll_scale.for_macos()
            } else {
                state.scroll_scale
            };
            let multiplier = app.get_scroll_multiplier();
            state.scroll.add(
                event.delta_x * multiplier,
                event.delta_y * multiplier,
                scale,
            )?;
            state.flush_scroll()
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let key_state = state.clone();
    app.on_keyboard_event(move |event, down| {
        let Some(app) = weak.upgrade() else {
            return false;
        };
        if !app.get_connected() || app.get_modal_open() {
            return false;
        }
        let result = (|| -> Result<()> {
            let mut state = key_state.borrow_mut();
            let key = keysym(event.text.as_str()).map(|symbol| {
                let identifier = if symbol <= 255 {
                    char::from_u32(symbol)
                        .unwrap_or('\0')
                        .to_ascii_lowercase()
                        .to_string()
                } else {
                    event.text.to_string()
                };
                (identifier, symbol)
            });
            // A key held through a desktop switch can still auto-repeat locally.
            if down
                && event.repeat
                && !key
                    .as_ref()
                    .is_some_and(|(id, _)| state.keyboard.is_held(id))
            {
                return Ok(());
            }
            state.flush_pointer()?;
            let command_chord = (event.modifiers.meta
                || (event.modifiers.control && app.get_ctrl_as_command()))
                && !event.modifiers.alt;
            let paste = command_chord && matches!(event.text.as_str(), "v" | "V");
            if down && key.is_some() {
                if paste
                    && !event.modifiers.shift
                    && state.settings.auto_clipboard_sync
                    && state.active.files.wait_to_paste()
                {
                    return Ok(());
                }
                state.active.files.cancel_clipboard_paste();
            }
            if down
                && !event.repeat
                && command_chord
                && matches!(event.text.as_str(), "c" | "C" | "x" | "X")
            {
                files_ui::remote_copy(&mut state.active.files);
            }
            if down
                && app.get_clipboard_shared()
                && !(state.settings.auto_clipboard_sync && app.get_files_connected())
                && paste
            {
                paste_windows(&app, &mut state)?;
            }
            let State {
                active,
                keyboard,
                settings,
                ..
            } = &mut *state;
            let session = active
                .session
                .as_ref()
                .ok_or_else(|| Error::Protocol("No active connection".into()))?;
            keyboard.forward(
                key,
                down,
                [
                    event.modifiers.shift,
                    event.modifiers.control,
                    event.modifiers.alt,
                    event.modifiers.meta,
                ],
                settings,
                |command| session.send(command),
            )
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
        true
    });
    let weak = app.as_weak();
    let audio_state = state.clone();
    app.on_audio_changed(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let volume = app.get_audio_volume();
            if !volume.is_finite() || !(0.0..=100.0).contains(&volume) {
                return Err(Error::Configuration(
                    "Audio volume must be between 0 and 100".into(),
                ));
            }
            let settings = maccanvas::audio::Settings {
                muted: app.get_audio_muted(),
                volume: volume.round() as u8,
            };
            settings.validate()?;
            let mut state = audio_state.borrow_mut();
            state.settings.audio = settings;
            state.audio_persist_at = Some(Instant::now() + Duration::from_millis(300));
            if let Some(session) = &state.active.session
                && session.uses_hevc()
            {
                session.send(Command::Audio(settings))?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    #[cfg(windows)]
    let weak = app.as_weak();
    #[cfg(windows)]
    let install_audio_state = state.clone();
    #[cfg(windows)]
    app.on_audio_install(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            let mut state = install_audio_state.borrow_mut();
            if state.audio_install.is_some() || state.installing_update() {
                return Err(Error::Configuration(
                    "Wait for the current installation to finish".into(),
                ));
            }
            let scope = state.audit.clone();
            scope.critical(
                "component.audio.install.requested",
                Level::Info,
                json!({
                    "artifact.hash.sha256":audio_codec_tool::SHA256,
                    "artifact.size":audio_codec_tool::size(),
                }),
            )?;
            let (sender, receiver) = mpsc::channel();
            let _worker = std::thread::Builder::new()
                .name("maccanvas-audio-install".into())
                .spawn(move || {
                    let result = maccanvas::audio::install_codec(&scope);
                    if sender.send(result).is_err() {
                        eprintln!("MacCanvas audio installer window closed");
                    }
                })?;
            state.audio_install = Some(AudioInstall {
                generation: state
                    .active
                    .session
                    .as_ref()
                    .map(|_| state.active.generation),
                result: receiver,
            });
            state.active.audio_status = "Downloading and verifying the audio codec...".into();
            app.set_audio_installing(true);
            app.set_audio_status(state.active.audio_status.as_str().into());
            Ok(())
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    let weak = app.as_weak();
    let retry_audio_state = state.clone();
    app.on_audio_retry(move || {
        let Some(app) = weak.upgrade() else { return };
        let result = (|| -> Result<()> {
            if !app.get_connected() || !app.get_hevc_active() {
                return Err(Error::Configuration(
                    "Connect with HEVC before retrying audio".into(),
                ));
            }
            let settings = retry_audio_state.borrow().active.streaming;
            apply_streaming(&app, &retry_audio_state, settings, true)
        })();
        if let Err(error) = result {
            notify(&app, error);
        }
    });
    files_ui::wire(&app, state.clone());
    let timer = slint::Timer::default();
    let weak = app.as_weak();
    let timer_state = state.clone();
    #[cfg(windows)]
    let cursor_capture = cursor_capture::CursorCapture::default();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(16),
        move || {
            let Some(app) = weak.upgrade() else { return };
            #[cfg(windows)]
            if let Err(error) = cursor_capture.sync(&app) {
                notify(&app, error);
            }
            #[cfg(windows)]
            if let Err(error) = tick_updates(&app, &timer_state) {
                app.set_update_status(error.to_string().into());
                app.set_update_banner(true);
            }
            if let Err(error) = tick_audio(&app, &timer_state) {
                notify(&app, error);
            }
            for (generation, event) in receiver.try_iter() {
                if let Err(error) = desktop_events::route(&app, &timer_state, generation, event) {
                    notify(&app, error);
                }
            }
            let result = (|| -> Result<()> {
                {
                    let mut state = timer_state.borrow_mut();
                    while let Some(i) = state.retired_files.iter().position(files_ui::Files::finished) { state.retired_files.remove(i).finish()?; }
                    while let Some(index) = state.retired.iter().position(Session::is_finished) {
                        if let Err(error) = state.retired.remove(index).finish() {
                            notify(&app, error);
                        }
                    }
                    if let Some(error) = state.audit.audit().failure()
                        && !state.audit_reported
                    {
                        state.audit_reported = true;
                        for desk in &mut state.background {
                            if let Some(session) = &desk.session { let _ = session.close(); }
                            desk.reconnect = None;
                            desk.connection_credentials = None;
                            desk.files.retire();
                        }
                        let closed = state.active.session.as_ref().map(Session::close).transpose();
                        state.active.reconnect = None;
                        state.active.reconnect_attempt = 0;
                        state.active.connection_credentials = None;
                        app.set_connecting(false);
                        state.active.files.stop(&app);
                        let mut message = format!("Security logging failed. Connections are disabled until MacCanvas is restarted. {error}");
                        if let Err(error) = closed { message.push_str(&format!(" Socket cleanup also reported: {error}")); }
                        app.set_audit_error(message.clone().into());
                        notify(&app, Error::Audit(message));
                    }
                }
                desktop_events::tick_reconnect(&app, &timer_state, &events)?;
                desktops::previews(&app, &timer_state)?;
                tick_clipboard(&app, &mut timer_state.borrow_mut())?;
                files_ui::tick(&app,&mut timer_state.borrow_mut())?;
                tick_video(&app, &timer_state)?;
                if app.get_connected() {
                    let mut state = timer_state.borrow_mut();
                    state.flush_pointer()?;
                    state.flush_scroll()?;
                }
                let mut state = timer_state.borrow_mut();
                let now = Instant::now();
                if now.saturating_duration_since(state.theme_checked) >= Duration::from_secs(1) {
                    app.set_dark_theme(match preview_theme {
                        Some(dark) => dark,
                        None => theme::system_dark()?,
                    });
                    app.set_motion_enabled(theme::motion_enabled()?);
                    app.set_glass_enabled(theme::glass_enabled()?);
                    state.scroll_scale = input::ScrollScale::system()?;
                    state.theme_checked = now;
                    app.set_pulse(!app.get_pulse());
                }
                if let Some(counters) = state
                    .active.session
                    .as_ref()
                    .map(|session| session.counters.clone())
                {
                    app.set_active_encoding(
                        if let Some(decoder) = match counters.decoder.load(Ordering::Relaxed) {
                            1 => Some("NVIDIA NVDEC"),
                            2 => Some("D3D11"),
                            _ => None,
                        } {
                            format!("{} | {decoder}", encoding_name(counters.encoding.load(Ordering::Relaxed))).into()
                        } else {
                            encoding_name(counters.encoding.load(Ordering::Relaxed)).into()
                        },
                    );
                    let (ssh_received,ssh_sent) = state.active.files.network();
                    let combined = telemetry::Counters::default();
                    combined.received.store(counters.received.load(Ordering::Relaxed).saturating_add(ssh_received),Ordering::Relaxed);
                    combined.sent.store(counters.sent.load(Ordering::Relaxed).saturating_add(ssh_sent),Ordering::Relaxed);
                    if let Some(sample) = state.active.monitor.sample(&combined, now) {
                        app.set_download_rate(telemetry::rate(sample.download_bps).into());
                        app.set_upload_rate(telemetry::rate(sample.upload_bps).into());
                        app.set_fps_text(format!("{:.0} FPS", sample.fps).into());
                        let bars = state
                            .active.monitor
                            .bars()
                            .into_iter()
                            .map(|(download, upload)| TrafficBar { download, upload })
                            .collect::<Vec<_>>();
                        app.set_traffic(ModelRc::from(Rc::new(VecModel::from(bars))));
                        if now.saturating_duration_since(state.active.network_logged) >= Duration::from_secs(60) {
                            if state.active.session.is_some() {
                                state.audit.event("application.network.summary", Level::Info, json!({
                                    "network.protocol.name":"rfb+ssh",
                                    "vnc.session.generation":state.active.generation,
                                    "network.io.received":combined.received.load(Ordering::Relaxed),
                                    "network.io.sent":combined.sent.load(Ordering::Relaxed),
                                    "network.receive.bits_per_second":sample.download_bps,
                                    "network.send.bits_per_second":sample.upload_bps,
                                    "rfb.displayed.fps":sample.fps, "rfb.encoding":counters.encoding.load(Ordering::Relaxed),
                                }))?;
                            }
                            state.active.network_logged = now;
                        }
                    }
                }
                Ok(())
            })();
            if let Err(error) = result {
                notify(&app, error);
            }
        },
    );
    app.run()
        .map_err(|error| Error::Display(error.to_string()))?;
    drop(timer);
    let save_audio = state.borrow_mut().audio_persist_at.take().is_some();
    if save_audio {
        state.borrow().persist()?;
    }
    state.borrow_mut().active.files.stop(&app);
    if let Some(session) = state.borrow_mut().active.session.take() {
        session.finish()?;
    }
    state.borrow_mut().active.files.finish()?;
    let background = std::mem::take(&mut state.borrow_mut().background);
    for desk in &background {
        if let Some(session) = &desk.session {
            session.close()?;
        }
    }
    for mut desk in background {
        if let Some(session) = desk.session.take() {
            session.finish()?;
        }
        desk.files.finish()?;
    }
    for mut files in std::mem::take(&mut state.borrow_mut().retired_files) {
        files.finish()?;
    }
    for session in std::mem::take(&mut state.borrow_mut().retired) {
        session.finish()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolbar_keeps_the_last_action_visible_when_resizing_with_a_long_mac_name() {
        use slint::{
            LogicalPosition, PhysicalSize, Rgb8Pixel, SharedString,
            platform::{
                Platform, PointerEventButton, WindowAdapter, WindowEvent,
                software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
            },
        };
        use std::cell::Cell;

        struct Headless(Rc<MinimalSoftwareWindow>);
        impl Platform for Headless {
            fn create_window_adapter(
                &self,
            ) -> std::result::Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(self.0.clone())
            }
        }

        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(Headless(window.clone()))).unwrap();
        let app = App::new().unwrap();
        app.set_connected(true);
        app.set_editor_open(false);
        app.set_motion_enabled(false);
        app.set_connected_macs(ModelRc::new(VecModel::from(vec![
            SharedString::from("Long named Watchdog Mac in the studio recording room"),
            SharedString::from("Mac mini"),
        ])));
        app.set_active_mac_index(0);
        let disconnects = Rc::new(Cell::new(0));
        let clicked = disconnects.clone();
        app.on_disconnect_requested(move || clicked.set(clicked.get() + 1));
        app.show().unwrap();

        for (index, width) in [720, 820, 919, 920, 1179, 1180, 1240, 720]
            .into_iter()
            .enumerate()
        {
            let height = 560;
            window.set_size(PhysicalSize::new(width, height));
            window.request_redraw();
            let mut pixels = SharedPixelBuffer::<Rgb8Pixel>::new(width, height);
            assert!(window.draw_if_needed(|renderer| {
                renderer.render(pixels.make_mut_slice(), width as usize);
            }));
            let y = if width < 1180 { 28 } else { 35 };
            let disconnect_fill = Rgb8Pixel::new(186, 41, 56);
            let red: Vec<_> = (width / 2..width)
                .filter(|x| pixels.as_slice()[(y * width + x) as usize] == disconnect_fill)
                .collect();
            let left = *red
                .first()
                .unwrap_or_else(|| panic!("No Disconnect button at {width}px"));
            let right = *red.last().unwrap();
            assert!(
                red.len() >= 60 && right <= width - 16,
                "Clipped Disconnect button at {width}px: {left}..={right}"
            );

            let y = if width < 1180 { 40.0 } else { 46.0 };
            let position = LogicalPosition::new((left + right) as f32 / 2.0, y);
            app.window()
                .dispatch_event(WindowEvent::PointerMoved { position });
            app.window().dispatch_event(WindowEvent::PointerPressed {
                position,
                button: PointerEventButton::Left,
            });
            app.window().dispatch_event(WindowEvent::PointerReleased {
                position,
                button: PointerEventButton::Left,
            });
            app.window().dispatch_event(WindowEvent::PointerExited);
            assert_eq!(
                disconnects.get(),
                index + 1,
                "Disconnect could not be clicked at {width}px"
            );
        }
    }

    #[test]
    fn named_modifiers_never_become_shortcut_letters() {
        use slint::platform::Key;
        for key in [
            Key::Control,
            Key::ControlR,
            Key::Shift,
            Key::ShiftR,
            Key::Alt,
            Key::AltGr,
            Key::Meta,
            Key::MetaR,
            Key::CapsLock,
        ] {
            let character: char = key.into();
            assert_eq!(keysym(&character.to_string()), None, "{key:?}");
        }
    }

    #[test]
    fn shortcut_letters_and_named_navigation_keys_keep_their_keysyms() {
        use slint::platform::Key;
        for character in ['f', 'c', 'v', 'F', 'C', 'V'] {
            assert_eq!(keysym(&character.to_string()), Some(character as u32));
        }
        for (key, symbol) in [
            (Key::Return, 0xff0d),
            (Key::Tab, 0xff09),
            (Key::Backspace, 0xff08),
            (Key::Escape, 0xff1b),
            (Key::LeftArrow, 0xff51),
            (Key::F1, 0xffbe),
        ] {
            let character: char = key.into();
            assert_eq!(keysym(&character.to_string()), Some(symbol));
        }
    }

    #[test]
    fn continuous_reconnect_backoff_is_capped_but_never_exhausted() {
        for (attempt, seconds) in [(1, 1), (2, 2), (3, 4), (4, 8), (5, 16), (6, 30)] {
            assert_eq!(reconnect_delay(attempt), Duration::from_secs(seconds));
        }
        for attempt in [7, 100, u32::MAX] {
            assert_eq!(reconnect_delay(attempt), Duration::from_secs(30));
        }
    }
}
