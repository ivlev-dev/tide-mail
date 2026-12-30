use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const BUCKETS: [f64; 10] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];

pub struct Metrics {
    started: Instant,
    http_total: AtomicU64,
    http_2xx: AtomicU64,
    http_3xx: AtomicU64,
    http_4xx: AtomicU64,
    http_5xx: AtomicU64,
    http_duration_sum_us: AtomicU64,
    http_duration_count: AtomicU64,
    http_buckets: [AtomicU64; BUCKETS.len()],
    smtp_messages: AtomicU64,
    smtp_rejected: AtomicU64,
    sync_frames: AtomicU64,
    outbound_delivered: AtomicU64,
    outbound_failed: AtomicU64,
    av_clean: AtomicU64,
    av_infected: AtomicU64,
    av_unavailable: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            http_total: AtomicU64::new(0),
            http_2xx: AtomicU64::new(0),
            http_3xx: AtomicU64::new(0),
            http_4xx: AtomicU64::new(0),
            http_5xx: AtomicU64::new(0),
            http_duration_sum_us: AtomicU64::new(0),
            http_duration_count: AtomicU64::new(0),
            http_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            smtp_messages: AtomicU64::new(0),
            smtp_rejected: AtomicU64::new(0),
            sync_frames: AtomicU64::new(0),
            outbound_delivered: AtomicU64::new(0),
            outbound_failed: AtomicU64::new(0),
            av_clean: AtomicU64::new(0),
            av_infected: AtomicU64::new(0),
            av_unavailable: AtomicU64::new(0),
        }
    }

    pub fn record_http(&self, status: u16, duration: Duration) {
        self.http_total.fetch_add(1, Ordering::Relaxed);
        match status / 100 {
            2 => self.http_2xx.fetch_add(1, Ordering::Relaxed),
            3 => self.http_3xx.fetch_add(1, Ordering::Relaxed),
            4 => self.http_4xx.fetch_add(1, Ordering::Relaxed),
            _ => self.http_5xx.fetch_add(1, Ordering::Relaxed),
        };
        let seconds = duration.as_secs_f64();
        self.http_duration_sum_us
            .fetch_add(duration.as_micros() as u64, Ordering::Relaxed);
        self.http_duration_count.fetch_add(1, Ordering::Relaxed);
        for (index, bucket) in BUCKETS.iter().enumerate() {
            if seconds <= *bucket {
                self.http_buckets[index].fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn record_smtp(&self, accepted: bool) {
        if accepted {
            self.smtp_messages.fetch_add(1, Ordering::Relaxed);
        } else {
            self.smtp_rejected.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_sync_frame(&self) {
        self.sync_frames.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_outbound(&self, delivered: bool) {
        if delivered {
            self.outbound_delivered.fetch_add(1, Ordering::Relaxed);
        } else {
            self.outbound_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_av(&self, outcome: &str) {
        let counter = match outcome {
            "clean" => &self.av_clean,
            "infected" => &self.av_infected,
            _ => &self.av_unavailable,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render(&self, messages: usize, accounts: usize, outbound: usize, scan: usize) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("# HELP tide_uptime_seconds Process uptime.\n");
        out.push_str("# TYPE tide_uptime_seconds gauge\n");
        out.push_str(&format!(
            "tide_uptime_seconds {}\n",
            self.started.elapsed().as_secs_f64()
        ));
        out.push_str("# TYPE tide_http_requests_total counter\n");
        out.push_str(&format!(
            "tide_http_requests_total {}\n",
            self.http_total.load(Ordering::Relaxed)
        ));
        for (name, value) in [
            ("2xx", &self.http_2xx),
            ("3xx", &self.http_3xx),
            ("4xx", &self.http_4xx),
            ("5xx", &self.http_5xx),
        ] {
            out.push_str(&format!(
                "tide_http_responses_total{{class=\"{name}\"}} {}\n",
                value.load(Ordering::Relaxed)
            ));
        }
        out.push_str("# TYPE tide_http_request_duration_seconds histogram\n");
        for (index, bucket) in BUCKETS.iter().enumerate() {
            out.push_str(&format!(
                "tide_http_request_duration_seconds_bucket{{le=\"{bucket}\"}} {}\n",
                self.http_buckets[index].load(Ordering::Relaxed)
            ));
        }
        out.push_str(&format!(
            "tide_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
            self.http_duration_count.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "tide_http_request_duration_seconds_sum {}\n",
            self.http_duration_sum_us.load(Ordering::Relaxed) as f64 / 1_000_000.0
        ));
        out.push_str(&format!(
            "tide_http_request_duration_seconds_count {}\n",
            self.http_duration_count.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_smtp_messages_total counter\n");
        out.push_str(&format!(
            "tide_smtp_messages_total {}\n",
            self.smtp_messages.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_smtp_rejected_total counter\n");
        out.push_str(&format!(
            "tide_smtp_rejected_total {}\n",
            self.smtp_rejected.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_sync_frames_total counter\n");
        out.push_str(&format!(
            "tide_sync_frames_total {}\n",
            self.sync_frames.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_messages gauge\n");
        out.push_str(&format!("tide_messages {messages}\n"));
        out.push_str("# TYPE tide_accounts gauge\n");
        out.push_str(&format!("tide_accounts {accounts}\n"));
        out.push_str("# TYPE tide_outbound_delivered_total counter\n");
        out.push_str(&format!(
            "tide_outbound_delivered_total {}\n",
            self.outbound_delivered.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_outbound_failed_total counter\n");
        out.push_str(&format!(
            "tide_outbound_failed_total {}\n",
            self.outbound_failed.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_av_clean_total counter\n");
        out.push_str(&format!(
            "tide_av_clean_total {}\n",
            self.av_clean.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_av_infected_total counter\n");
        out.push_str(&format!(
            "tide_av_infected_total {}\n",
            self.av_infected.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_av_unavailable_total counter\n");
        out.push_str(&format!(
            "tide_av_unavailable_total {}\n",
            self.av_unavailable.load(Ordering::Relaxed)
        ));
        out.push_str("# TYPE tide_outbound_queue gauge\n");
        out.push_str(&format!("tide_outbound_queue {outbound}\n"));
        out.push_str("# TYPE tide_scan_queue gauge\n");
        out.push_str(&format!("tide_scan_queue {scan}\n"));
        out.push_str("# TYPE tide_process_resident_memory_bytes gauge\n");
        out.push_str(&format!(
            "tide_process_resident_memory_bytes {}\n",
            resident_memory()
        ));
        out
    }
}

fn resident_memory() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            return value
                .trim()
                .trim_end_matches(" kB")
                .parse::<u64>()
                .unwrap_or(0)
                * 1024;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_outbound_and_av_counters() {
        let metrics = Metrics::new();
        metrics.record_outbound(true);
        metrics.record_outbound(false);
        metrics.record_av("clean");
        metrics.record_av("infected");
        metrics.record_av("unavailable");
        let rendered = metrics.render(0, 0, 0, 0);
        assert!(rendered.contains("tide_outbound_delivered_total 1"));
        assert!(rendered.contains("tide_outbound_failed_total 1"));
        assert!(rendered.contains("tide_av_clean_total 1"));
        assert!(rendered.contains("tide_av_infected_total 1"));
        assert!(rendered.contains("tide_av_unavailable_total 1"));
    }
}
