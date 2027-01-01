//! Frames handed over faster than the radio sends them wait in its queue, and
//! past about 6 kB it drops them without saying.

/// What one 480-byte frame puts on air over an open Reticulum link: the
/// sender's packets, and the other side's answers, as measured between two
/// `rnsd` at the radio's packet size.
const SENDER_PACKETS: [u32; 3] = [195, 483, 211];
const ANSWER_PACKETS: [u32; 2] = [115, 83];
const FRAME_BYTES: f64 = 480.0;

const CHANNEL_SHARE: f64 = 0.5;

pub(crate) struct FrameRates {
    pub on_air_bytes_per_sec: f64,
    pub shared_channel_bytes_per_sec: f64,
}

pub(crate) fn frame_rates(spreading_factor: u8, bandwidth_hz: u64, coding_rate: u8) -> FrameRates {
    let seconds = |packets: &[u32]| -> f64 {
        packets
            .iter()
            .map(|&size| packet_seconds(size, spreading_factor, bandwidth_hz, coding_rate))
            .sum()
    };
    let sending = seconds(&SENDER_PACKETS);
    FrameRates {
        on_air_bytes_per_sec: FRAME_BYTES / sending,
        shared_channel_bytes_per_sec: CHANNEL_SHARE * FRAME_BYTES
            / (sending + seconds(&ANSWER_PACKETS)),
    }
}

/// A Reticulum packet crosses the air as LoRa packets of up to 254 of its
/// bytes, each with one header byte (RNode firmware).
fn packet_seconds(size: u32, spreading_factor: u8, bandwidth_hz: u64, coding_rate: u8) -> f64 {
    (0..size)
        .step_by(254)
        .map(|at| {
            let payload = (size - at).min(254) + 1;
            lora_packet_seconds(payload, spreading_factor, bandwidth_hz, coding_rate)
        })
        .sum()
}

/// Semtech's time-on-air formula, with the preamble RNode firmware uses.
fn lora_packet_seconds(
    payload: u32,
    spreading_factor: u8,
    bandwidth_hz: u64,
    coding_rate: u8,
) -> f64 {
    let sf = f64::from(spreading_factor);
    let symbol = 2f64.powf(sf) / bandwidth_hz as f64;
    let preamble = (0.024 / symbol).ceil().max(18.0);
    let low_rate = if symbol > 0.016 { 1.0 } else { 0.0 };
    let coded = ((8.0 * f64::from(payload) - 4.0 * sf + 44.0) / (4.0 * (sf - 2.0 * low_rate)))
        .ceil()
        .max(0.0);
    (preamble + 4.25 + 8.0 + coded * f64::from(coding_rate)) * symbol
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_airtime_script_computes_the_same_rates() {
        let script = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../scripts/radio-airtime.py"
        );
        let Ok(out) = std::process::Command::new("python3")
            .args(["-B", script, "--rates"])
            .output()
        else {
            eprintln!("skipped: no python3 on PATH to run the airtime script");
            return;
        };
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rows = String::from_utf8(out.stdout).unwrap();
        assert_eq!(rows.lines().count(), 6 * 3 * 4, "{rows}");
        for row in rows.lines() {
            let mut fields = row.split_whitespace();
            let mut next = || fields.next().unwrap();
            let (sf, bw, cr) = (
                next().parse().unwrap(),
                next().parse().unwrap(),
                next().parse().unwrap(),
            );
            let rates = frame_rates(sf, bw, cr);
            let close =
                |ours: f64, theirs: &str| (ours - theirs.parse::<f64>().unwrap()).abs() < 1e-9;
            assert!(close(rates.on_air_bytes_per_sec, next()), "{row}");
            assert!(close(rates.shared_channel_bytes_per_sec, next()), "{row}");
        }
    }
}
