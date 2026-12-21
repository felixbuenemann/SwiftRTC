//! Local-only SwiftRTC test peer: real ICE/DTLS/SRTP, Opus/H.264 echo, and SCTP events.
//! Signaling listens on SWIFTRTC_PEER_PORT (default 18775) and UDP on the next port.
//! No API key or external service. Never bind this diagnostic to a public interface.
use std::io::{Read, Write};
use std::collections::HashSet;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use str0m::change::SdpOffer;
use str0m::format::{Codec, CodecExtra, FormatParams};
use str0m::media::{Frequency, KeyframeRequestKind};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("SWIFTRTC_PEER_PORT").ok().and_then(|value| value.parse().ok()).unwrap_or(18775);
    let udp = UdpSocket::bind(("127.0.0.1", port + 1))?;
    udp.set_nonblocking(true)?;
    let local: SocketAddr = udp.local_addr()?;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let (offers, requests) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut request = Vec::new();
            let mut buffer = [0; 4096];
            let parsed = loop {
                let Ok(n) = stream.read(&mut buffer) else {
                    break None;
                };
                if n == 0 {
                    break None;
                }
                request.extend_from_slice(&buffer[..n]);
                if request.len() > 131072 {
                    break None;
                }
                if let Some(end) = request.windows(4).position(|v| v == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&request[..end]);
                    let length = headers.lines().find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())
                            .flatten()
                    });
                    if let Some(length) = length
                        && request.len() >= end + 4 + length
                    {
                        break String::from_utf8(request[end + 4..end + 4 + length].to_vec()).ok();
                    }
                }
            };
            let Some(offer) = parsed else { continue };
            let (reply, answer) = mpsc::channel::<String>();
            if offers.send((offer, reply)).is_err() {
                break;
            }
            if let Ok(body) = answer.recv_timeout(Duration::from_secs(5)) {
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
            }
        }
    });
    println!("SwiftRTC local WebRTC peer ready on 127.0.0.1:{} (signaling), :{} (UDP)", port, port + 1);
    let mut rtc: Option<Rtc> = None;
    let mut event_channel = None;
    let mut meeting_channel = None;
    let require_offered_port = std::env::var("SWIFTRTC_PEER_REQUIRE_OFFER_PORT").as_deref() == Ok("1");
    let mut offered_port: Option<u16> = None;
    let mut buffer = [0; 2048];
    let mut media_packets = 0_u64;
    // Test-only network loss: reproducible per RTP sequence, including retransmits.
    let loss_percent: u64 = std::env::var("SWIFTRTC_PEER_AUDIO_LOSS").ok()
        .and_then(|v| v.parse().ok()).filter(|v| *v <= 20).unwrap_or(0);
    let incoming_loss: u64 = std::env::var("SWIFTRTC_PEER_IN_AUDIO_LOSS").ok()
        .and_then(|v| v.parse().ok()).filter(|v| *v <= 20).unwrap_or(0);
    let mut incoming_seed: u64 = 0x41ab42;
    let mut incoming_seen: u64 = 0;
    let mut incoming_drops = HashSet::<u16>::new();
    let mut loss_seed: u64 = 0x91ab42;
    let mut audio_seen: u64 = 0;
    let mut dropped_sequences = HashSet::<u16>::new();
    let telephone_rate = if std::env::var("SWIFTRTC_PEER_TELEPHONE_EVENT_RATE").as_deref() == Ok("8000") {
        Frequency::EIGHT_KHZ
    } else {
        Frequency::FORTY_EIGHT_KHZ
    };
    loop {
        if let Ok((offer, reply)) = requests.try_recv() {
            offered_port = offer.lines().find_map(|line| line.strip_prefix("m=audio ")?.split_whitespace().next()?.parse().ok());
            let mut config = Rtc::builder()
                .clear_codecs()
                .enable_opus(true, std::env::var("SWIFTRTC_PEER_RED").as_deref() == Ok("1"))
                .enable_h264(true)
                .set_ice_lite(false)
                .set_reordering_size_video(4)
                .set_reordering_timeout_video(Some(Duration::from_millis(80)))
                .set_reordering_size_audio(4)
                .set_reordering_timeout_audio(Some(Duration::from_millis(80)));
            for payload in config.codec_config().iter_mut() {
                if payload.spec().codec == Codec::Opus {
                    payload.set_fb_nack(true);
                }
            }
            config.codec_config().add_config(
                126.into(), None, Codec::Tele, telephone_rate, Some(1),
                FormatParams { telephone_event_max: Some(11), ..Default::default() },
            );
            let mut peer = config.build(Instant::now());
            peer.add_local_candidate(Candidate::host(local, Protocol::Udp)?);
            let answer = peer
                .sdp_api()
                .accept_offer(SdpOffer::from_sdp_string(&offer)?)?;
            let mut answer_sdp = answer.to_sdp_string();
            if std::env::var("SWIFTRTC_PEER_REJECT_VIDEO").as_deref() == Ok("1") {
                // Keep the live peer's audio/ICE state; reject video in the emitted test answer.
                answer_sdp = answer_sdp.lines().map(|line| {
                    if let Some(rest) = line.strip_prefix("m=video ") {
                        if let Some((_, tail)) = rest.split_once(' ') { return format!("m=video 0 {tail}"); }
                    }
                    line.to_owned()
                }).collect::<Vec<_>>().join("\r\n") + "\r\n";
            }
            let _ = reply.send(answer_sdp);
            rtc = Some(peer);
            event_channel = None;
            meeting_channel = None;
            media_packets = 0; audio_seen = 0; loss_seed = 0x91ab42; dropped_sequences.clear();
            incoming_seen = 0; incoming_seed = 0x41ab42; incoming_drops.clear();
            println!("Accepted offer");
        }
        if let Some(peer) = rtc.as_mut() {
            while let Ok((size, source)) = udp.recv_from(&mut buffer) {
                if require_offered_port && offered_port != Some(source.port()) { continue; }
                if incoming_loss > 0 && size >= 12 && buffer[0] & 0xc0 == 0x80 && [111, 97].contains(&(buffer[1] & 0x7f)) {
                    let sequence = u16::from_be_bytes([buffer[2], buffer[3]]);
                    if incoming_drops.contains(&sequence) { continue; }
                    incoming_seen += 1;
                    incoming_seed = incoming_seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    if incoming_seen > 5 && (incoming_seed >> 32) % 100 < incoming_loss {
                        incoming_drops.insert(sequence); continue;
                    }
                }
                if let Ok(packet) = Receive::new(Protocol::Udp, source, local, &buffer[..size]) {
                    let input = Input::Receive(Instant::now(), packet);
                    if peer.accepts(&input) {
                        peer.handle_input(input)?;
                    }
                }
            }
            peer.handle_input(Input::Timeout(Instant::now()))?;
            loop {
                match peer.poll_output()? {
                    Output::Timeout(_) => break,
                    Output::Transmit(packet) => {
                        // This fixture binds 127.0.0.1 and cannot send via other interfaces.
                        if require_offered_port && !packet.destination.ip().is_loopback() { continue; }
                        let data = &packet.contents;
                        if loss_percent > 0 && data.len() >= 12 && data[0] & 0xc0 == 0x80 && [111, 97].contains(&(data[1] & 0x7f)) {
                            let sequence = u16::from_be_bytes([data[2], data[3]]);
                            if dropped_sequences.contains(&sequence) { continue; }
                            audio_seen += 1;
                            loss_seed = loss_seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                            let burst = (50..=52).contains(&audio_seen);
                            if audio_seen > 5 && (burst || (loss_seed >> 32) % 100 < loss_percent) {
                                dropped_sequences.insert(sequence); continue;
                            }
                        }
                        udp.send_to(data, packet.destination)?;
                    }
                    Output::Event(Event::Connected) => println!("Secure test peer connected"),
                    Output::Event(Event::ChannelOpen(id, label)) if label == "main-channel" => {
                        meeting_channel = Some(id);
                    }
                    // Any other label is the application's event channel.
                    Output::Event(Event::ChannelOpen(id, label)) => {
                        event_channel = Some(id);
                        peer.channel(id).unwrap().write(
                            false,
                            br#"{"type":"session.started","session":{"id":"local-loopback"}}"#,
                        )?;
                        println!("{} channel open", label);
                    }
                    Output::Event(Event::MediaData(media)) if media.params.spec().codec == Codec::Tele => {
                        if let (Some(id), CodecExtra::Tele(event)) = (event_channel, media.codec_extra) {
                            let report = format!(
                                r#"{{"type":"test.telephone-event","digit":{},"end":{},"durationMs":{}}}"#,
                                event.event, event.end, event.duration.as_millis()
                            );
                            peer.channel(id).unwrap().write(false, report.as_bytes())?;
                        }
                    }
                    Output::Event(Event::ChannelData(data)) => {
                        if meeting_channel == Some(data.id) && data.binary && data.data.get(2) == Some(&0x98) {
                            peer.channel(data.id).unwrap().write(true, &data.data)?;
                        } else if event_channel == Some(data.id) && data.data.windows(13).any(|v| v == b"session.close") {
                            peer.channel(data.id).unwrap().write(false,br#"{"type":"session.closed","reason":"close_requested","usage":{"seconds":0}}"#)?;
                            println!(
                                "Graceful close acknowledged; received {media_packets} media packets"
                            );
                        }
                    }
                    Output::Event(Event::MediaData(media))
                        if [Codec::Opus, Codec::H264].contains(&media.params.spec().codec) =>
                    {
                        // Diagnostic-only peer: request missing Opus on the main
                        // SSRC so the custom client's exact-byte repair is tested.
                        if let Some(stream) = peer.direct_api().stream_rx_by_mid(media.mid, None) {
                            stream.suppress_nack(false);
                            if media.params.spec().codec == Codec::H264 { stream.request_keyframe(KeyframeRequestKind::Pli); }
                        }
                        media_packets += 1;
                        let codec = media.params.spec().codec;
                        let writer = peer.writer(media.mid).unwrap();
                        let pt = writer
                            .payload_params()
                            .find(|v| v.spec().codec == codec)
                            .unwrap()
                            .pt();
                        writer.write(pt, Instant::now(), media.time, media.data)?;
                    }
                    _ => {}
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
