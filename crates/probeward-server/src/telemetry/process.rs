//! Process CPU time and memory, under the OpenTelemetry names for them. Read from `/proc`, so
//! only on Linux; elsewhere (a Windows probe) these metrics are left out rather than guessed.

use super::metrics::{Batch, Def, kv};

const CPU: Def = Def {
    name: "process.cpu.time",
    unit: "s",
    description: "Total CPU seconds spent by the process, by mode",
};
const MEMORY: Def = Def {
    name: "process.memory.usage",
    unit: "By",
    description: "Resident memory of the process",
};
const VIRTUAL: Def = Def {
    name: "process.memory.virtual",
    unit: "By",
    description: "Virtual memory of the process",
};
const THREADS: Def = Def {
    name: "process.thread.count",
    unit: "{thread}",
    description: "Threads of the process",
};

pub struct Figures {
    pub user_secs: f64,
    pub system_secs: f64,
    pub resident: u64,
    pub virtual_size: u64,
    pub threads: u64,
}

/// Parse `/proc/self/stat`. The command name is in parentheses and may contain spaces, so the
/// fields are counted from the last `)`.
pub fn parse_stat(stat: &str, statm: &str, page: u64, ticks: u64) -> Option<Figures> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // After the name: state is field 0, utime 11, stime 12, num_threads 17.
    let ticks = ticks.max(1) as f64;
    let m: Vec<u64> = statm
        .split_whitespace()
        .filter_map(|x| x.parse().ok())
        .collect();
    Some(Figures {
        user_secs: f.get(11)?.parse::<f64>().ok()? / ticks,
        system_secs: f.get(12)?.parse::<f64>().ok()? / ticks,
        threads: f.get(17)?.parse().ok()?,
        virtual_size: m.first().copied()? * page,
        resident: m.get(1).copied()? * page,
    })
}

#[cfg(target_os = "linux")]
pub fn read() -> Option<Figures> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    parse_stat(
        &stat,
        &statm,
        rustix::param::page_size() as u64,
        rustix::param::clock_ticks_per_second(),
    )
}

#[cfg(not(target_os = "linux"))]
pub fn read() -> Option<Figures> {
    None
}

pub fn gather(b: &mut Batch) {
    let Some(f) = read() else {
        return;
    };
    b.sum(&CPU, vec![kv("cpu.mode", "user")], f.user_secs);
    b.sum(&CPU, vec![kv("cpu.mode", "system")], f.system_secs);
    b.gauge(&MEMORY, vec![], f.resident);
    b.gauge(&VIRTUAL, vec![], f.virtual_size);
    b.gauge(&THREADS, vec![], f.threads);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_name_with_spaces_and_brackets_does_not_shift_the_fields() {
        let stat = "123 (my (odd) name) S 1 2 3 4 5 6 7 8 9 10 250 50 0 0 20 0 7 0 100 2048 40";
        let f = parse_stat(stat, "500 40 1 2 3 4 5", 4096, 100).expect("parsed");
        assert_eq!(f.user_secs, 2.5);
        assert_eq!(f.system_secs, 0.5);
        assert_eq!(f.threads, 7);
        assert_eq!(f.resident, 40 * 4096);
        assert_eq!(f.virtual_size, 500 * 4096);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_can_be_read() {
        let f = read().expect("/proc is there");
        assert!(f.resident > 0 && f.threads >= 1);
    }
}
