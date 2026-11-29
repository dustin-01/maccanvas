use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use flate2::{Compression, write::ZlibEncoder};
use plist::{Dictionary, Value};
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey, pkcs8::EncodePublicKey};
use serde_json::json;
use uuid::Uuid;

use crate::{
    audit::Audit,
    auth::Credentials,
    credentials::CredentialSource,
    input::Command,
    profiles::{AuthMode, Profile},
    session::{Event, Request, Session},
    streaming::{Encoding, StreamSettings},
};

use super::crypto::{Records, SrtpSender};

static PEER_TEST: Mutex<()> = Mutex::new(());

const SAMPLE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/crates/native-hevc/tests/data/pattern444.hevc"
));
const SAMPLE_4K: &[u8] = include_bytes!("../../crates/native-hevc/tests/data/quadrants444_4k.hevc");

fn read_u32(stream: &mut impl Read) -> u32 {
    let mut bytes = [0; 4];
    stream.read_exact(&mut bytes).unwrap();
    u32::from_be_bytes(bytes)
}

fn read_record(stream: &mut TcpStream, cipher: &mut Records) -> Vec<u8> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).unwrap();
    let mut data = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut data).unwrap();
    cipher.decrypt(&data).unwrap().to_vec()
}

fn nals(data: &[u8]) -> Vec<&[u8]> {
    let mut offsets = Vec::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let length = if data[index..].starts_with(&[0, 0, 0, 1]) {
            4
        } else if data[index..].starts_with(&[0, 0, 1]) {
            3
        } else {
            index += 1;
            continue;
        };
        offsets.push((index, index + length));
        index += length;
    }
    offsets
        .iter()
        .enumerate()
        .map(|(index, (_, begin))| {
            &data[*begin..offsets.get(index + 1).map_or(data.len(), |(end, _)| *end)]
        })
        .collect()
}

fn media_payloads(sample: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (don, nal) in nals(sample).into_iter().enumerate() {
        assert!(nal.len() >= 2);
        if nal.len() < 1000 {
            let mut payload = nal[..2].to_vec();
            payload.extend_from_slice(&(don as u16).to_be_bytes());
            payload.extend_from_slice(&nal[2..]);
            out.push(payload);
        } else {
            let chunks: Vec<_> = nal[2..].chunks(900).collect();
            for (index, chunk) in chunks.iter().enumerate() {
                let mut payload = vec![
                    (nal[0] & 0x81) | (49 << 1),
                    nal[1],
                    ((nal[0] >> 1) & 63)
                        | if index == 0 { 128 } else { 0 }
                        | if index + 1 == chunks.len() { 64 } else { 0 },
                ];
                payload.extend_from_slice(&(don as u16).to_be_bytes());
                payload.extend_from_slice(chunk);
                out.push(payload);
            }
        }
    }
    out
}

fn send_picture(
    socket: &UdpSocket,
    peer: SocketAddr,
    encryption: &mut SrtpSender,
    sample: &[u8],
    timestamp: u32,
) {
    let payloads = media_payloads(sample);
    for (index, payload) in payloads.iter().enumerate() {
        let wire = encryption
            .packet(payload, timestamp, 100, index + 1 == payloads.len())
            .unwrap();
        socket.send_to(&wire, peer).unwrap();
    }
}

fn layout_rectangle(scaled: [u16; 2], backing: [u16; 2]) -> Vec<u8> {
    let mut rectangle = vec![0; 8];
    rectangle.extend_from_slice(&1105_i32.to_be_bytes());
    rectangle.extend_from_slice(&20_u16.to_be_bytes());
    rectangle.extend_from_slice(&1_u16.to_be_bytes());
    for dimension in scaled.into_iter().chain(backing) {
        rectangle.extend_from_slice(&dimension.to_be_bytes());
    }
    rectangle.extend_from_slice(&[0; 10]);
    rectangle
}

fn media_answer() -> Vec<u8> {
    let mut encoded = ZlibEncoder::new(Vec::new(), Compression::default());
    encoded
        .write_all(&[0x2a, 6, 0x20, 64, 0x28, 48, 0x30, 1])
        .unwrap();
    let mut dictionary = Dictionary::new();
    dictionary.insert(
        "avcMediaStreamNegotiatorMediaBlob".into(),
        Value::Data(encoded.finish().unwrap()),
    );
    let mut plist = Vec::new();
    Value::Dictionary(dictionary)
        .to_writer_binary(&mut plist)
        .unwrap();
    let mut combined = super::offers::Offers::new(false, 0).unwrap().audio;
    combined.extend_from_slice(&[17; 92]);
    combined.extend_from_slice(&plist);
    plist = combined;
    let mut message = vec![0, 0, 0, 3];
    message.extend_from_slice(&layout_rectangle([32, 24], [64, 48]));
    message.extend_from_slice(&[0; 8]);
    message.extend_from_slice(&1010_i32.to_be_bytes());
    message.extend_from_slice(&(plist.len() as u16).to_be_bytes());
    message.extend_from_slice(&plist);
    let mut cursor = ZlibEncoder::new(Vec::new(), Compression::default());
    cursor.write_all(&[3, 2, 1, 0, 255]).unwrap();
    let cursor = cursor.finish().unwrap();
    message.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 1]);
    message.extend_from_slice(&1104_i32.to_be_bytes());
    message.extend_from_slice(&1000_u32.to_be_bytes());
    message.extend_from_slice(&(cursor.len() as u32).to_be_bytes());
    message.extend_from_slice(&cursor);
    message
}

#[test]
fn encrypted_apple_peer_decodes_real_hevc_and_preserves_input_and_hello_gates() {
    let _peer_test = PEER_TEST.lock().unwrap();
    encrypted_apple_peer(
        TcpListener::bind(("127.0.0.2", 0)).unwrap(),
        false,
        None,
        None,
    );
}

#[test]
fn two_hevc_macs_share_ports_and_an_unexpected_disconnect_requests_reconnect() {
    let _peer_test = PEER_TEST.lock().unwrap();
    let first = TcpListener::bind(("127.0.0.2", 0)).unwrap();
    let second = TcpListener::bind(("127.0.0.3", first.local_addr().unwrap().port())).unwrap();
    let (first_ready, wait_first) = mpsc::channel();
    let (second_ready, wait_second) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(|| encrypted_apple_peer(first, false, None, Some((first_ready, wait_second))));
        encrypted_apple_peer(
            second,
            true,
            Some([2560, 1440]),
            Some((second_ready, wait_first)),
        );
    });
}

fn encrypted_apple_peer(
    listener: TcpListener,
    drop_connection: bool,
    virtual_display: Option<[u16; 2]>,
    other_session: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
) {
    let directory = tempfile::tempdir().unwrap();
    let mut audit = Audit::start(directory.path().join("audit")).unwrap();
    let address = listener.local_addr().unwrap();
    let port = address.port();
    assert!(port < 65535);
    let video_socket = UdpSocket::bind((address.ip(), port + 1)).unwrap();
    let control_socket = UdpSocket::bind(address).unwrap();
    let (observed, received) = mpsc::channel();
    let (shutdown, shutdown_requested) = mpsc::channel();
    let private = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).unwrap();
    let public = private.to_public_key().to_public_key_der().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, peer) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        socket.write_all(b"RFB 003.889\n").unwrap();
        let mut banner = [0; 12];
        socket.read_exact(&mut banner).unwrap();
        assert_eq!(&banner, b"RFB 003.889\n");
        socket.write_all(&[1, 33]).unwrap();
        let mut initial = [0; 15];
        socket.read_exact(&mut initial).unwrap();
        assert_eq!(
            &initial,
            b"\x21\x00\x00\x00\x0a\x01\x00RSA1\x00\x00\x00\x00"
        );
        let mut key_packet = vec![0, 0];
        key_packet.extend_from_slice(&(public.as_ref().len() as u32).to_be_bytes());
        key_packet.extend_from_slice(public.as_ref());
        socket
            .write_all(&(key_packet.len() as u32).to_be_bytes())
            .unwrap();
        socket.write_all(&key_packet).unwrap();
        let size = read_u32(&mut socket) as usize;
        assert_eq!(size, 394);
        let mut response = vec![0; size];
        socket.read_exact(&mut response).unwrap();
        let shared = private.decrypt(Pkcs1v15Encrypt, &response[138..]).unwrap();
        let wrap: [u8; 16] = shared.try_into().unwrap();
        let mut plaintext = response[8..136].to_vec();
        let aes = aes::Aes128::new((&wrap).into());
        for block in plaintext.as_chunks_mut::<16>().0 {
            aes.decrypt_block(block.into());
        }
        assert_eq!(
            plaintext[..64].split(|byte| *byte == 0).next().unwrap(),
            b"fixture"
        );
        assert_eq!(
            plaintext[64..].split(|byte| *byte == 0).next().unwrap(),
            b"FixtureOnly"
        );
        socket.write_all(&[0; 8]).unwrap();
        let mut init = [0];
        socket.read_exact(&mut init).unwrap();
        assert_eq!(init, [0xc1]);
        let mut info = Vec::new();
        // A 6K physical screen can host a smaller virtual desktop.
        let physical: [u16; 2] = if virtual_display.is_some() {
            [6016, 3384]
        } else {
            [64, 48]
        };
        for dimension in physical {
            info.extend_from_slice(&dimension.to_be_bytes());
        }
        info.extend_from_slice(&crate::protocol::PIXEL_FORMAT);
        let name = "HEVC \u{2019} fixture";
        let mut extended_name = vec![0; 22];
        extended_name[5..11].copy_from_slice(&[0x02, 0x80, 0xff, 0x81, 0x7f, 0xfe]);
        extended_name.extend_from_slice(name.as_bytes());
        info.extend_from_slice(&(extended_name.len() as u32).to_be_bytes());
        info.extend_from_slice(&extended_name);
        socket.write_all(&info).unwrap();
        let mut prelude = [0; 78];
        socket.read_exact(&mut prelude).unwrap();
        assert_eq!(&prelude[..4], &[0x21, 0, 0, 62]);
        if let Some(preferred) = virtual_display {
            let mut header = [0; 4];
            socket.read_exact(&mut header).unwrap();
            assert_eq!(&header[..2], &[0x1d, 0]);
            let mut body = vec![0; usize::from(u16::from_be_bytes([header[2], header[3]]))];
            socket.read_exact(&mut body).unwrap();
            assert_eq!(&body[..8], &[0, 1, 0, 1, 0, 0, 0, 0]);
            let descriptor = &body[8..];
            let count = crate::streaming::VIRTUAL_DISPLAY_RESOLUTIONS.len();
            assert_eq!(descriptor.len(), 0x9c + count * 28);
            assert_eq!(&descriptor[..2], &(descriptor.len() as u16).to_be_bytes());
            assert_eq!(&descriptor[0x9a..0x9c], &(count as u16).to_be_bytes());
            assert_eq!(&descriptor[0x92..0x96], &[0; 4]);
            assert_eq!(read_u32(&mut &descriptor[0x8a..]), 3840);
            assert_eq!(read_u32(&mut &descriptor[0x8e..]), 2160);
            let mut sizes = Vec::new();
            for mut mode in descriptor[0x9c..].chunks_exact(28) {
                let backing = [read_u32(&mut mode), read_u32(&mut mode)];
                let logical = [read_u32(&mut mode), read_u32(&mut mode)];
                assert_eq!(backing, logical);
                assert_eq!(&mode[..8], &60.0_f64.to_be_bytes());
                assert_eq!(&mode[8..], &[0; 4]);
                sizes.push(logical);
            }
            assert_eq!(sizes[0], preferred.map(u32::from));
            for mode in crate::streaming::VIRTUAL_DISPLAY_RESOLUTIONS {
                assert!(sizes.contains(&mode.map(u32::from)));
            }
        }
        let mut encodings = [0; 4];
        socket.read_exact(&mut encodings).unwrap();
        assert_eq!(&encodings[..2], &[2, 0]);
        let mut methods =
            vec![0; usize::from(u16::from_be_bytes([encodings[2], encodings[3]])) * 4];
        socket.read_exact(&mut methods).unwrap();
        let mut rekey = [0; 36];
        rekey[3] = 1;
        rekey[4..20].fill(21);
        rekey[20..36].fill(31);
        for block in rekey[4..].as_chunks_mut::<16>().0 {
            aes.encrypt_block(block.into());
        }
        let mut record = vec![0, 0, 0, 1];
        record.extend_from_slice(&[0; 8]);
        record.extend_from_slice(&1103_i32.to_be_bytes());
        record.extend_from_slice(&rekey);
        socket.write_all(&record).unwrap();
        let mut cipher = Records::new(&wrap, &rekey).unwrap();
        let mut toggle = [0; 8];
        socket.read_exact(&mut toggle).unwrap();
        assert_eq!(toggle, [0x12, 0, 0, 2, 0, 1, 0, 0]);
        assert_eq!(read_record(&mut socket, &mut cipher)[0], 2);
        let offer = read_record(&mut socket, &mut cipher);
        assert_eq!(offer[0], 0x1c);
        let audio_key: [u8; 46] = offer[0x52..0x80].try_into().unwrap();
        let audio_length = usize::from(u16::from_be_bytes([offer[10], offer[11]]));
        let video_offset = 0x80 + audio_length;
        let media_key: [u8; 46] = offer[video_offset + 46..video_offset + 92]
            .try_into()
            .unwrap();
        socket
            .write_all(&cipher.encrypt(&media_answer()).unwrap())
            .unwrap();
        let video_peer = SocketAddr::new(peer.ip(), port + 1);
        let mut encryption = SrtpSender::new(&media_key, 0x1234);
        send_picture(&video_socket, video_peer, &mut encryption, SAMPLE, 123456);
        let mut audio_sender = SrtpSender::new(&audio_key, 0x5678);
        let mut audio = &include_bytes!("../../tests/data/apple-aac-eld-stereo.aaceld")[..];
        let mut timestamp = 0u32;
        while !audio.is_empty() {
            let size = usize::from(u16::from_be_bytes([audio[0], audio[1]]));
            let wire = audio_sender
                .packet(&audio[2..size + 2], timestamp, 101, false)
                .unwrap();
            control_socket.send_to(&wire, (peer.ip(), port)).unwrap();
            audio = &audio[size + 2..];
            timestamp += 900;
        }
        let mut pointer = false;
        let mut key = false;
        let mut wheel = Vec::new();
        while !(pointer && key && wheel.len() == 10) {
            let message = read_record(&mut socket, &mut cipher);
            match message.first() {
                Some(0x10) => {
                    assert_eq!(message.len(), 18);
                    let mut block: [u8; 16] = message[2..].try_into().unwrap();
                    aes::Aes128::new((&[21; 16]).into()).decrypt_block((&mut block).into());
                    assert_eq!(block[10], 0xff);
                    assert_eq!(&block[12..], &[0, 32, 0, 24]);
                    if pointer {
                        wheel.push(block[11]);
                    } else {
                        assert_eq!(block[11], 2);
                        pointer = true;
                    }
                }
                Some(4) => {
                    assert_eq!(message, [4, 0, 0, 0, 0, 0, 0xff, 0xeb]);
                    key = true;
                }
                _ => (),
            }
        }
        assert_eq!(wheel, [10, 2, 10, 2, 10, 2, 34, 2, 34, 2]);
        if virtual_display.is_some() {
            let mut resize = vec![0, 0, 0, 1];
            resize.extend_from_slice(&layout_rectangle([3840, 2160], [3840, 2160]));
            socket.write_all(&cipher.encrypt(&resize).unwrap()).unwrap();
            // Wait until the client has processed the host's new layout.
            while read_record(&mut socket, &mut cipher)[0] != 0x1c {}
            // Delayed pixels at the old size can cross the TCP layout update.
            // The same RTP stream continues with a new 4K intra picture.
            send_picture(&video_socket, video_peer, &mut encryption, SAMPLE, 126456);
            send_picture(
                &video_socket,
                video_peer,
                &mut encryption,
                SAMPLE_4K,
                129456,
            );
        }
        video_socket.set_nonblocking(true).unwrap();
        let mut keepalive = [0; 4];
        loop {
            match video_socket.recv_from(&mut keepalive) {
                Ok(_) => (),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("Cannot drain startup video keepalives: {error}"),
            }
        }
        video_socket.set_nonblocking(false).unwrap();
        video_socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        for _ in 0..2 {
            let (length, sender) = video_socket.recv_from(&mut keepalive).unwrap();
            assert_eq!(sender, std::net::SocketAddr::new(peer.ip(), port + 1));
            assert_eq!(&keepalive[..length], &[0]);
        }
        observed.send(()).unwrap();
        if drop_connection {
            shutdown_requested
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
        }
        // Keep the peer alive through Session::finish. A pending heartbeat can
        // satisfy a one-byte read before the client initiates its shutdown.
        shutdown_requested
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
    });
    let (events, receiver) = mpsc::channel();
    let frames = Arc::new(Mutex::new(None));
    let session = Session::start(
        Request {
            profile: Profile {
                secondary_host: String::new(),
                id: Uuid::new_v4(),
                name: "HEVC test".into(),
                host: address.ip().to_string(),
                port,
                authentication: AuthMode::MacLogin,
                has_saved_credentials: false,
            },
            credentials: CredentialSource::Manual(Credentials::new(
                "fixture".into(),
                "FixtureOnly".into(),
            )),
            streaming: StreamSettings {
                encoding: Encoding::Hevc30,
                hevc_bitrate_bps: 125_500_000,
                virtual_display,
                ..Default::default()
            },
            audio: crate::audio::Settings {
                muted: true,
                ..Default::default()
            },
            remember: false,
            require_windows_hello: true,
            window: 0,
            generation: 1,
            audit: audit.audit().scope(json!({"test.fixture":"hevc"})),
            clipboard: true,
        },
        events,
        frames.clone(),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut cursor_seen = false;
    loop {
        match receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap()
            .1
        {
            Event::Cursor {
                update: super::cursor::Update::Image(cursor),
                point_scale,
            } => {
                assert_eq!(cursor.rgba, [1, 2, 3, 255]);
                assert_eq!(point_scale, 2.0);
                cursor_seen = true;
            }
            Event::Connected {
                server_name,
                credentials_saved,
                ..
            } => {
                assert_eq!(server_name, "HEVC \u{2019} fixture");
                assert!(!credentials_saved);
                break;
            }
            Event::Error(error) => panic!("HEVC fixture failed: {error}"),
            _ => (),
        }
    }
    assert!(
        cursor_seen,
        "The initial cursor must survive negotiation and reach the UI event queue"
    );
    let frame = loop {
        if let Some(frame) = frames.lock().unwrap().clone() {
            break frame;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!((frame.size.width, frame.size.height), (64, 48));
    if let Some((ready, other)) = other_session {
        // Both Macs must deliver authenticated video on the same pair of ports
        // before either session can proceed to its input and shutdown checks.
        ready.send(()).unwrap();
        other.recv_timeout(Duration::from_secs(15)).unwrap();
    }
    assert_eq!(&frame.rgba[..4], &[0, 42, 0, 255]);
    assert_eq!(
        session
            .counters
            .encoding
            .load(std::sync::atomic::Ordering::Relaxed),
        super::COUNTER_ENCODING
    );
    assert!(session.share_clipboard(true).is_err());
    let preview_notified = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if virtual_display.is_some() {
        session.set_foreground(false);
        let published = frames.clone();
        let notified = preview_notified.clone();
        session
            .set_frame_notifier(Arc::new(move || {
                if published
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|frame| frame.size.width == 3840)
                {
                    notified.store(true, std::sync::atomic::Ordering::Release);
                }
            }))
            .unwrap();
    }
    let live_settings = StreamSettings {
        encoding: Encoding::Hevc30,
        hevc_bitrate_bps: 125_500_000,
        virtual_display,
        max_fps: 20,
        ..Default::default()
    };
    assert!(!session.requires_reconnect(live_settings));
    session.send(Command::Configure(live_settings)).unwrap();
    let changed_bitrate = StreamSettings {
        hevc_bitrate_bps: 125_500_001,
        ..live_settings
    };
    assert!(session.requires_reconnect(changed_bitrate));
    assert!(session.send(Command::Configure(changed_bitrate)).is_err());
    assert!(
        session
            .send(Command::Configure(StreamSettings {
                encoding: Encoding::Auto,
                ..Default::default()
            }))
            .is_err()
    );
    session
        .send(Command::Pointer {
            x: 32,
            y: 24,
            buttons: 4,
        })
        .unwrap();
    session
        .send(Command::Scroll {
            x: 32,
            y: 24,
            buttons: 4,
            steps: crate::input::ScrollSteps::new(2, 3).unwrap(),
        })
        .unwrap();
    session
        .send(Command::Key {
            keysym: 0xffeb,
            down: false,
        })
        .unwrap();
    received.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!session.is_closed());
    if virtual_display.is_some() {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(frame) = frames.lock().unwrap().as_ref()
                && (frame.size.width, frame.size.height) == (3840, 2160)
            {
                assert!(frame.rgba[0] >= 253);
                assert!(frame.rgba[1] <= 1 && frame.rgba[2] <= 1);
                break;
            }
            assert!(
                !session.is_closed() && Instant::now() < deadline,
                "The host's 4K mode change must produce a new image within the same session"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
    let audio_deadline = Instant::now() + Duration::from_secs(5);
    while !std::fs::read_to_string(audit.audit().path())
        .unwrap()
        .contains("media.audio.first_frame")
    {
        assert!(
            Instant::now() < audio_deadline,
            "Encrypted native Apple audio did not decode"
        );
        thread::sleep(Duration::from_millis(5));
    }
    if drop_connection {
        shutdown.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut failure_reported = false;
        loop {
            match receiver
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .unwrap()
                .1
            {
                Event::Error(_) => failure_reported = true,
                Event::Disconnected { reconnect } => {
                    assert!(reconnect);
                    assert!(failure_reported);
                    assert!(session.is_closed());
                    break;
                }
                _ => (),
            }
        }
    }
    session.finish().unwrap();
    assert!(
        !preview_notified.load(std::sync::atomic::Ordering::Acquire),
        "A background preview must not wake the foreground renderer"
    );
    shutdown.send(()).unwrap();
    if !drop_connection {
        assert!(
            receiver
                .try_iter()
                .any(|(_, event)| { matches!(event, Event::Disconnected { reconnect: false }) })
        );
    }
    server.join().unwrap();
    audit.shutdown().unwrap();
    let log = std::fs::read_to_string(audit.audit().path()).unwrap();
    assert!(log.contains("media.hevc.first_frame"));
    assert!(log.contains("media.audio.first_frame"));
    #[cfg(windows)]
    assert!(log.contains("media.audio.codec.process.closed"));
    assert!(!log.contains("FixtureOnly"));
    crate::audit::verify(&[audit.audit().path()]).unwrap();
}

#[test]
fn static_desktop_metadata_never_arms_the_picture_watchdog() {
    let now = Instant::now();
    let mut watchdog = super::VideoWatchdog::default();
    for tick in 0..=240 {
        let at = now + Duration::from_millis(tick * 500);
        watchdog.packet(at);
        assert_eq!(watchdog.action(at), super::VideoAction::Wait);
    }
    assert_eq!(
        watchdog.action(now + Duration::from_secs(3600)),
        super::VideoAction::Wait
    );
}

#[test]
fn video_resuming_after_a_long_idle_gets_a_full_recovery_window() {
    let now = Instant::now();
    let mut watchdog = super::VideoWatchdog::default();
    watchdog.packet(now);
    watchdog.expect_picture(now);
    watchdog.decoded();
    let resumed = now + Duration::from_secs(3600);
    for tick in 0..=62 {
        let at = resumed + Duration::from_millis(tick * 500);
        watchdog.packet(at);
        watchdog.expect_picture(at);
        let expected = match tick {
            0..=20 => super::VideoAction::Wait,
            21..=60 => super::VideoAction::Recover,
            _ => super::VideoAction::Reconnect,
        };
        assert_eq!(watchdog.action(at), expected, "tick {tick}");
    }
    watchdog.decoded();
    assert_eq!(
        watchdog.action(resumed + Duration::from_secs(31)),
        super::VideoAction::Wait
    );
}

#[test]
fn a_quiet_encoder_suspends_recovery_and_resuming_video_restarts_its_grace_period() {
    let now = Instant::now();
    let mut watchdog = super::VideoWatchdog::default();
    watchdog.packet(now);
    watchdog.expect_picture(now);
    for tick in 1..=22 {
        watchdog.packet(now + Duration::from_millis(tick * 500));
    }
    assert_eq!(
        watchdog.action(now + Duration::from_secs(11)),
        super::VideoAction::Recover
    );
    assert_eq!(
        watchdog.action(now + Duration::from_secs(12)),
        super::VideoAction::Wait
    );
    let resumed = now + Duration::from_secs(3600);
    watchdog.packet(resumed);
    assert_eq!(watchdog.action(resumed), super::VideoAction::Wait);
}
